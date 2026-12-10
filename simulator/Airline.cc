// ============================================================================
//  Airline : the airline system / boarding gate.
//  It receives the ticket + the airport's ElGamal signature and checks them using ONLY the
//  airport's PUBLIC key (p, g, Y) - it never sees the airport's private key X.
//  Textbook check:  g^H = 2^10 = 12   and   Y^r * r^s = 18^13 * 13^6 = 2 * 6 = 12  (mod 23).
// ============================================================================
#include <omnetpp.h>

#include "Protocol.h"

using namespace omnetpp;

class Airline : public cSimpleModule {
  private:
    crypto::Group G = {0, 0, 0};
    crypto::u64 airportY = 0;      // airport's ElGamal PUBLIC key
    bool spec = true;
    bool haveParams = false;
    int approved = 0, denied = 0;

  protected:
    virtual void initialize() override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
    void markColor(const char *color) {
        getDisplayString().setTagArg("i", 1, color);
        getDisplayString().setTagArg("i", 2, "50");
    }
    void reply(bool ok, const std::string &reason) {
        ok ? ++approved : ++denied;
        bubble(ok ? "APPROVED TO BOARD" : "BOARDING DENIED");
        markColor(ok ? "green" : "red");
        auto *r = new CryptoMsg("12. BOARDING_RESULT", MSG_BOARDING_RESULT);
        r->put("result", ok ? "APPROVED" : "DENIED");
        r->put("reason", reason);
        send(r, "toPassenger$o");
    }
};

Define_Module(Airline);

void Airline::initialize() {
    spec = useSpecNumbers(this);
    banner("AIRLINE", "STEP 0: waiting for the airport's PUBLIC parameters (p, g, Y)");
    bubble("Gate online");
}

void Airline::handleMessage(cMessage *msg) {
    auto *m = check_and_cast<CryptoMsg *>(msg);
    switch (m->getKind()) {
        case MSG_AIRPORT_PARAMS: {
            G.p = m->getU("p"); G.q = m->getU("q"); G.g = m->getU("g");
            airportY = m->getU("elgamalY");
            haveParams = true;
            say("AIRLINE", "Received the airport's PUBLIC ElGamal key.");
            detail("p = " + std::to_string(G.p) + "   g = " + std::to_string(G.g) + "   Y = " + std::to_string(airportY));
            break;
        }
        case MSG_BOARDING_REQUEST: {
            banner("AIRLINE", "STEP 7: verifying the airport's ElGamal signature");
            std::string name = m->get("name"), no = m->get("passportNumber"), flight = m->get("flight"),
                        dest = m->get("destination"), seat = m->get("seat");
            crypto::ElGamalSig sg = {m->getU("sigR"), m->getU("sigS"), 0, 0};
            say("AIRLINE", "Ticket presented: " + name + " / " + no + " / " + flight + " to " + dest + " / seat " + seat);
            if (!haveParams) { reply(false, "Airline has no airport public key."); break; }

            // The airline rebuilds the ticket text from what it received and hashes it itself.
            std::string canon = ticketCanonical(name, no, flight, dest, seat);
            crypto::u64 H = ticketHashOf(spec, canon, G);
            // g^H mod p  versus  Y^r * r^s mod p   (public values only)
            crypto::u64 lhs = 0, rhs = 0;
            bool ok = crypto::elgamalVerify(G, airportY, H, sg, lhs, rhs);
            crypto::u64 yr = crypto::powmod(airportY, sg.r, G.p), rs = crypto::powmod(sg.r, sg.s, G.p);
            std::string P = std::to_string(G.p);
            detail("ticket text = \"" + canon + "\"");
            detail("H = hash of the received ticket = " + std::to_string(H));
            detail("Left side:  g^H mod p = " + std::to_string(G.g) + "^" + std::to_string(H) + " mod " + P + " = " + std::to_string(lhs));
            detail("Right side: Y^r * r^s mod p = " + std::to_string(airportY) + "^" + std::to_string(sg.r) + " * " +
                   std::to_string(sg.r) + "^" + std::to_string(sg.s) + " mod " + P);
            detail("            = " + std::to_string(yr) + " * " + std::to_string(rs) + " mod " + P + " = " + std::to_string(rhs));
            detail("Uses only the PUBLIC key (p, g, Y): the airport's private key X is never needed.");
            if (!ok) {
                say("AIRLINE", "Signature INVALID: " + std::to_string(lhs) + " != " + std::to_string(rhs) + " -> ticket modified or forged.");
                banner("AIRLINE", "FINAL DECISION: BOARDING DENIED");
                reply(false, "Ticket signature is INVALID (ElGamal check failed): the ticket was modified or forged.");
                break;
            }
            say("AIRLINE", "Signature VALID: " + std::to_string(lhs) + " = " + std::to_string(rhs) + " -> the airport really signed this ticket.");
            banner("AIRLINE", "FINAL DECISION: " + name + " is APPROVED TO BOARD");
            EV << "\n"
               << "      +--------------------------------------------------+\n"
               << "      |  CRYPTOAIR  -  BOARDING PASS                     |\n"
               << "      +--------------------------------------------------+\n"
               << "      |  Passenger: " << name << "\n"
               << "      |  Passport : " << no << "\n"
               << "      |  Flight   : " << flight << "   To: " << dest << "   Seat: " << seat << "\n"
               << "      |  Signature: ElGamal (r=" << sg.r << ", s=" << sg.s << ")  verified by the airline\n"
               << "      +--------------------------------------------------+\n";
            reply(true, "All verification stages passed: passport (RSA), identity (Schnorr ZKP), ticket (ElGamal).");
            break;
        }
        default: break;
    }
    delete msg;
}

void Airline::finish() {
    EV << "\n";
    say("AIRLINE", "Finished. Approved: " + std::to_string(approved) + "   Denied: " + std::to_string(denied));
}
