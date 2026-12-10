// ============================================================================
//  Passenger : gets a passport from the government, then goes through the e-Gate.
//  Holds a Schnorr secret key x (never sent) and the public key y = g^x mod p.
//  Textbook mode: x = 4, y = 2^4 mod 23 = 16, r = 3.  The ticket is checked by the AIRLINE, not here.
// ============================================================================
#include <omnetpp.h>

#include "Protocol.h"

using namespace omnetpp;

class Passenger : public cSimpleModule {
  private:
    crypto::Rng *rng = nullptr;
    crypto::Group G = {0, 0, 0};
    crypto::u64 airportY = 0;      // airport's ElGamal public key
    crypto::u64 x = 0, y = 0;      // Schnorr secret / public key
    crypto::u64 r = 0;             // one-time ZKP secret
    // passport as received from the government
    std::string name, nationality, passportNo, expiry;
    crypto::u64 signature = 0;
    bool havePassport = false;
    bool spec = true;              // textbook numbers of the project brief?
    // ticket as received from the airport
    std::string tName, tPassport, tFlight, tDest, tSeat;
    crypto::u64 tSigR = 0, tSigS = 0;

  public:
    virtual ~Passenger() { delete rng; }

  protected:
    virtual void initialize() override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
    void markColor(const char *color) {
        getDisplayString().setTagArg("i", 1, color);
        getDisplayString().setTagArg("i", 2, "50");
    }
};

Define_Module(Passenger);

void Passenger::initialize() {
    spec = useSpecNumbers(this);
    rng = new crypto::Rng((crypto::u64)par("seed").intValue() * 104729 + 7);
    banner("PASSENGER", "STEP 0: waiting for the airport's public parameters");
}

void Passenger::handleMessage(cMessage *msg) {
    // ---- self message: the passenger walks to the airport e-Gate
    if (msg->isSelfMessage() && std::string(msg->getName()) == "walkToBoarding") {
        // ---- the passenger presents the ticket at the AIRLINE boarding gate
        std::string seat = tSeat;
        if (par("tamperTicket").boolValue()) {
            banner("PASSENGER", "!! ATTACK: editing the ticket after the airport signed it");
            seat = "1A";
            detail("Seat " + tSeat + "  ->  " + seat + "   (signature is NOT updated)");
        }
        banner("PASSENGER", "STEP 7: presenting the ticket at the boarding gate (airline)");
        auto *b = new CryptoMsg("11. BOARDING_REQUEST (ticket + signature)", MSG_BOARDING_REQUEST);
        b->put("name", tName); b->put("passportNumber", tPassport); b->put("flight", tFlight);
        b->put("destination", tDest); b->put("seat", seat);
        b->put("sigR", tSigR); b->put("sigS", tSigS);
        say("PASSENGER", "Showing ticket " + tFlight + " / seat " + seat + " with the airport's signature (" +
                             std::to_string(tSigR) + ", " + std::to_string(tSigS) + ").");
        send(b, "toAirline$o");
        delete msg;
        return;
    }
    if (msg->isSelfMessage()) {
        std::string no = passportNo;
        if (par("tamperPassport").boolValue()) {
            banner("PASSENGER", "!! ATTACK: editing the passport number after it was signed");
            no[no.size() - 1] = (no[no.size() - 1] == '9') ? '0' : (char)(no[no.size() - 1] + 1);
            detail("Passport number " + passportNo + "  ->  " + no + "   (signature is NOT updated)");
        }
        banner("PASSENGER", "STEP 3: arriving at the e-Gate, presenting the passport");
        auto *m = new CryptoMsg("5. CHECKIN_REQUEST (passport + signature)", MSG_CHECKIN_REQUEST);
        m->put("name", name);
        m->put("nationality", nationality);
        m->put("passportNumber", no);
        m->put("expiry", expiry);
        m->put("holderY", y);
        m->put("signature", signature);
        m->put("flight", par("flight").stdstringValue());
        m->put("destination", par("destination").stdstringValue());
        say("PASSENGER", "Sending passport data + government signature + flight " + par("flight").stdstringValue());
        send(m, "toAirport$o");
        delete msg;
        return;
    }

    auto *m = check_and_cast<CryptoMsg *>(msg);
    switch (m->getKind()) {
        case MSG_AIRPORT_PARAMS: {
            G.p = m->getU("p"); G.q = m->getU("q"); G.g = m->getU("g");
            airportY = m->getU("elgamalY");
            say("PASSENGER", "Received public group parameters and the airport's ElGamal public key.");
            detail("p = " + std::to_string(G.p) + "   q = " + std::to_string(G.q) + "   g = " + std::to_string(G.g));
            detail("airport ElGamal public key Y = " + std::to_string(airportY));

            // Schnorr key pair
            x = spec ? crypto::edu::X_SECRET : rng->range(1, G.q - 1);   // textbook: x = 4
            y = crypto::powmod(G.g, x, G.p);
            banner("PASSENGER", "STEP 0b: Schnorr key pair (proof of ownership)");
            detail("secret key x = " + std::to_string(x) + "   (NEVER leaves the passenger)");
            detail("public key y = g^x mod p = " + std::to_string(G.g) + "^" + std::to_string(x) + " mod " + std::to_string(G.p) + " = " + std::to_string(y) + "   (goes inside the passport)");
            bubble("Keys ready");

            // ask the government for a passport
            banner("PASSENGER", "STEP 1: asking the government to issue a passport");
            name = par("fullName").stdstringValue();
            nationality = par("nationality").stdstringValue();
            passportNo = par("passportNumber").stdstringValue();
            expiry = par("expiryDate").stdstringValue();
            auto *req = new CryptoMsg("3. ISSUE_REQUEST", MSG_ISSUE_REQUEST);
            req->put("name", name);
            req->put("nationality", nationality);
            req->put("passportNumber", passportNo);
            req->put("expiry", expiry);
            req->put("holderY", y);
            say("PASSENGER", "Sending my details + public key y to the government.");
            send(req, "toGovernment$o");
            break;
        }
        case MSG_ISSUE_RESPONSE: {
            signature = m->getU("signature");
            havePassport = true;
            banner("PASSENGER", "STEP 2b: passport received");
            detail("Government RSA signature S = " + std::to_string(signature));
            bubble("Got my passport!");
            say("PASSENGER", "Heading to the airport...");
            scheduleAt(simTime() + 2.0, new cMessage("walkToGate"));
            break;
        }
        case MSG_ZKP_START: {
            banner("PASSENGER", "STEP 5a: ZKP commitment");
            r = spec ? crypto::edu::R_COMMIT : rng->range(1, G.q - 1);   // textbook: r = 3
            crypto::u64 t = crypto::powmod(G.g, r, G.p);
            detail("random one-time r = " + std::to_string(r) + "   (kept secret)");
            detail("commitment t = g^r mod p = " + std::to_string(G.g) + "^" + std::to_string(r) + " mod " + std::to_string(G.p) + " = " + std::to_string(t));
            auto *c = new CryptoMsg("7. ZKP_COMMIT (t)", MSG_ZKP_COMMIT);
            c->put("t", t);
            send(c, "toAirport$o");
            break;
        }
        case MSG_ZKP_CHALLENGE: {
            crypto::u64 c = m->getU("c");
            banner("PASSENGER", "STEP 5c: ZKP response");
            detail("challenge from airport c = " + std::to_string(c));
            crypto::u64 secret = x;
            if (par("impostor").boolValue()) {
                secret = (x % (G.q - 1)) + 1;   // a wrong guess: always different from the real x
                say("PASSENGER", "!! IMPOSTOR: I have the passport but I do NOT know x, guessing a fake one.");
            }
            crypto::u64 s = (r + crypto::mulmod(c, secret, G.q)) % G.q;
            detail("response s = (r + c*x) mod q = (" + std::to_string(r) + " + " + std::to_string(c) + "*" + std::to_string(secret) + ") mod " + std::to_string(G.q) + " = " + std::to_string(s) + "   (only s is sent, x stays here)");
            auto *resp = new CryptoMsg("9. ZKP_RESPONSE (s)", MSG_ZKP_RESPONSE);
            resp->put("s", s);
            send(resp, "toAirport$o");
            break;
        }
        case MSG_TICKET: {
            banner("PASSENGER", "STEP 6b: ticket received from the airport");
            tName = m->get("name"); tPassport = m->get("passportNumber"); tFlight = m->get("flight");
            tDest = m->get("destination"); tSeat = m->get("seat");
            tSigR = m->getU("sigR"); tSigS = m->getU("sigS");
            detail("Ticket: " + tName + " / " + tPassport + " / " + tFlight + " to " + tDest + " / seat " + tSeat);
            detail("Airport ElGamal signature (r, s) = (" + std::to_string(tSigR) + ", " + std::to_string(tSigS) + ")");
            say("PASSENGER", "Going to the boarding gate. The AIRLINE will verify the airport's signature.");
            bubble("Got my ticket");
            scheduleAt(simTime() + 2.0, new cMessage("walkToBoarding"));
            break;
        }
        case MSG_BOARDING_RESULT: {
            bool ok = m->get("result") == "APPROVED";
            banner("PASSENGER", ok ? "RESULT: APPROVED TO BOARD" : "RESULT: BOARDING DENIED");
            say("PASSENGER", "Boarding gate says: " + m->get("reason"));
            bubble(ok ? "APPROVED TO BOARD" : "BOARDING DENIED");
            markColor(ok ? "green" : "red");
            break;
        }
        case MSG_ACCESS_DENIED: {
            banner("PASSENGER", "RESULT: ACCESS DENIED");
            say("PASSENGER", "Airport says: " + m->get("reason"));
            bubble("ACCESS DENIED");
            markColor("red");
            break;
        }
        default: break;
    }
    delete msg;
}

void Passenger::finish() {
    EV << "\n";
    say("PASSENGER", "Finished.");
}
