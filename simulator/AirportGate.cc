// ============================================================================
//  AirportGate : the electronic gate.
//   - checks the passport is genuine   (expiry + Government RSA signature)
//   - checks the person owns it        (Schnorr zero-knowledge proof)
//   - if everything is OK it signs the boarding pass with ElGamal
//  The airport only SIGNS the ticket. Checking that signature is the airline's job (Airline.cc).
// ============================================================================
#include <omnetpp.h>

#include "Protocol.h"

using namespace omnetpp;

class AirportGate : public cSimpleModule {
  private:
    crypto::Rng *rng = nullptr;
    crypto::Group G = {0, 0, 0};
    crypto::u64 elgX = 0, elgY = 0;     // ElGamal key pair (x secret)
    crypto::u64 govE = 0, govN = 0;     // government public key
    // current passenger session
    std::string name, nat, passportNo, expiry, flight, destination;
    crypto::u64 holderY = 0, sig = 0, t = 0, c = 0;
    bool spec = true;                   // textbook numbers of the project brief?
    int granted = 0, denied = 0;

  public:
    virtual ~AirportGate() { delete rng; }

  protected:
    virtual void initialize() override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
    void deny(const std::string &why);
    void markColor(const char *color) {
        getDisplayString().setTagArg("i", 1, color);
        getDisplayString().setTagArg("i", 2, "50");
    }
};

Define_Module(AirportGate);

void AirportGate::initialize() {
    spec = useSpecNumbers(this);
    rng = new crypto::Rng((crypto::u64)par("seed").intValue() * 15485863 + 3);
    G = spec ? crypto::edu::group() : crypto::makeGroup(*rng);       // textbook: p = 23, q = 11, g = 2
    elgX = spec ? crypto::edu::EG_X : rng->range(2, G.p - 2);        // textbook: X = 6
    elgY = crypto::powmod(G.g, elgX, G.p);

    banner("AIRPORT", "STEP 0: public group + ElGamal key generation");
    detail("prime p = " + std::to_string(G.p));
    detail("prime q = " + std::to_string(G.q) + "   (q divides p-1)");
    detail("generator g (order q) = " + std::to_string(G.g));
    detail("ElGamal secret key X = " + std::to_string(elgX) + "   (stays secret)");
    detail("ElGamal public key Y = g^X mod p = " + std::to_string(elgY));
    bubble("Gate online");

    // public parameters go to the passenger (Schnorr group) AND to the airline (ElGamal verification)
    auto *m = new CryptoMsg("2. AIRPORT_PARAMS (p,q,g,Y)", MSG_AIRPORT_PARAMS);
    m->put("p", G.p); m->put("q", G.q); m->put("g", G.g); m->put("elgamalY", elgY);
    auto *m2 = m->dup();
    send(m, "toPassenger$o");
    send(m2, "toAirline$o");
}

void AirportGate::deny(const std::string &why) {
    ++denied;
    say("AIRPORT", "REJECTED: " + why);
    bubble("REJECTED");
    markColor("red");
    auto *d = new CryptoMsg("10. ACCESS_DENIED", MSG_ACCESS_DENIED);
    d->put("reason", why);
    send(d, "toPassenger$o");
}

void AirportGate::handleMessage(cMessage *msg) {
    auto *m = check_and_cast<CryptoMsg *>(msg);
    switch (m->getKind()) {
        case MSG_GOV_PUBKEY: {
            govE = m->getU("e");
            govN = m->getU("n");
            say("AIRPORT", "Received the Government's RSA PUBLIC key (trusted).");
            detail("e = " + std::to_string(govE) + "   n = " + std::to_string(govN));
            break;
        }
        case MSG_CHECKIN_REQUEST: {
            name = m->get("name"); nat = m->get("nationality"); passportNo = m->get("passportNumber");
            expiry = m->get("expiry"); flight = m->get("flight"); destination = m->get("destination");
            holderY = m->getU("holderY"); sig = m->getU("signature");

            banner("AIRPORT", "STEP 4: is the passport genuine?");
            say("AIRPORT", "Passport presented: " + name + " / " + passportNo + " / expires " + expiry);

            // 4a. expiry
            std::string today = par("currentDate").stdstringValue();
            detail("4a) expiry check: today = " + today + ", expiry = " + expiry);
            if (expiry < today) { deny("Passport expired on " + expiry + "."); break; }
            detail("     -> passport is still valid");

            // 4b. RSA signature
            std::string canon = passportCanonical(name, nat, passportNo, expiry, holderY);
            crypto::u64 h = passportHashOf(spec, canon, govN);             // hash of the RECEIVED data
            crypto::u64 recovered = crypto::rsaRecover(sig, govE, govN);   // H' = S^e mod n
            detail("4b) RSA check against the Government public key (e, n) = (" + std::to_string(govE) + ", " + std::to_string(govN) + ")");
            detail("     text rebuilt from the presented data = \"" + canon + "\"");
            detail("     H  = hash of the received data       = " + std::to_string(h));
            detail("     H' = S^e mod n = " + std::to_string(sig) + "^" + std::to_string(govE) + " mod " +
                   std::to_string(govN) + " = " + std::to_string(recovered));
            if (h != recovered) {
                deny("Passport is FORGED: the Government signature does not match the data (RSA check failed).");
                break;
            }
            detail("     -> H == H' (" + std::to_string(h) + " = " + std::to_string(recovered) + ") : the Government really signed exactly this data");

            // 4c. public key sanity: y must be in the subgroup of order q
            bool inSub = holderY > 1 && holderY < G.p && crypto::powmod(holderY, G.q, G.p) == 1;
            detail("4c) holder public key y is a valid group element (y^q mod p == 1): " + std::string(inSub ? "yes" : "NO"));
            if (!inSub) { deny("Invalid holder public key inside the passport."); break; }

            say("AIRPORT", "Passport is GENUINE. But is this person its real owner?");
            auto *s = new CryptoMsg("6. ZKP_START", MSG_ZKP_START);
            banner("AIRPORT", "STEP 5: zero-knowledge proof of ownership (Schnorr)");
            say("AIRPORT", "Asking the passenger to prove knowledge of the secret x behind y = " + std::to_string(holderY));
            send(s, "toPassenger$o");
            break;
        }
        case MSG_ZKP_COMMIT: {
            t = m->getU("t");
            c = spec ? crypto::edu::C_CHALLENGE : rng->range(1, G.q - 1);   // textbook: c = 5
            banner("AIRPORT", "STEP 5b: ZKP challenge");
            detail("commitment received t = " + std::to_string(t));
            detail("random challenge c = " + std::to_string(c));
            auto *ch = new CryptoMsg("8. ZKP_CHALLENGE (c)", MSG_ZKP_CHALLENGE);
            ch->put("c", c);
            send(ch, "toPassenger$o");
            break;
        }
        case MSG_ZKP_RESPONSE: {
            crypto::u64 s = m->getU("s"), lhs, rhs;
            banner("AIRPORT", "STEP 5d: verifying the ZKP");
            bool ok = crypto::schnorrVerify(G, holderY, t, c, s, lhs, rhs);
            detail("response s = " + std::to_string(s));
            detail("g^s mod p        = " + std::to_string(G.g) + "^" + std::to_string(s) + " mod " + std::to_string(G.p) + " = " + std::to_string(lhs));
            detail("t * y^c mod p    = " + std::to_string(t) + " * " + std::to_string(holderY) + "^" + std::to_string(c) +
                   " mod " + std::to_string(G.p) + " = " + std::to_string(rhs));
            if (!ok) { deny("Ownership proof FAILED (Schnorr ZKP): this person does not hold the passport's secret key."); break; }
            say("AIRPORT", "g^s == t*y^c  ->  the person owns the passport (secret x was never revealed).");

            // ---- STEP 6: boarding pass + ElGamal signature
            banner("AIRPORT", "STEP 6: issuing the flight ticket (ElGamal signature)");
            // The ticket data is exactly what the airline will re-build and check: no extra unsigned fields.
            std::string seat = par("seat").stdstringValue();
            std::string canon = ticketCanonical(name, passportNo, flight, destination, seat);
            crypto::u64 H = ticketHashOf(spec, canon, G);        // textbook: Adam's ticket -> assumed H = 10
            bool kOk = true;
            crypto::ElGamalSig sg = spec ? crypto::elgamalSignWithK(G, elgX, H, crypto::edu::EG_K, kOk)  // textbook: k = 7
                                         : crypto::elgamalSign(G, elgX, H, *rng);
            if (!kOk) { deny("Internal error: ElGamal nonce k is not invertible mod p-1."); break; }
            std::string P1 = std::to_string(G.p - 1);
            detail("ticket text = \"" + canon + "\"");
            detail(std::string(spec ? "H = assumed educational hash of the ticket = " : "H = hash(text) mod (p-1) = ") + std::to_string(H));
            detail("nonce k = " + std::to_string(sg.k) + "   (coprime to p-1 = " + P1 + ", kept secret)");
            detail("r = g^k mod p = " + std::to_string(G.g) + "^" + std::to_string(sg.k) + " mod " + std::to_string(G.p) + " = " + std::to_string(sg.r));
            detail("k^-1 mod (p-1) = " + std::to_string(sg.k) + "^-1 mod " + P1 + " = " + std::to_string(sg.kinv));
            detail("s = (H - X*r) * k^-1 mod (p-1) = (" + std::to_string(H) + " - " + std::to_string(elgX) + "*" + std::to_string(sg.r) +
                   ") * " + std::to_string(sg.kinv) + " mod " + P1 + " = " + std::to_string(sg.s));
            detail("signature (r, s) = (" + std::to_string(sg.r) + ", " + std::to_string(sg.s) + ")");
            ++granted;
            say("AIRPORT", "Passport + identity accepted. Ticket signed (ElGamal) and handed to the passenger.");
            say("AIRPORT", "The AIRLINE (boarding gate) must now verify this signature with the airport's PUBLIC key.");
            bubble("Ticket signed");
            markColor("green");

            auto *tk = new CryptoMsg("10. TICKET (ElGamal signed)", MSG_TICKET);
            tk->put("name", name); tk->put("passportNumber", passportNo);
            tk->put("flight", flight); tk->put("destination", destination); tk->put("seat", seat);
            tk->put("sigR", sg.r); tk->put("sigS", sg.s);
            send(tk, "toPassenger$o");
            break;
        }
        default: break;
    }
    delete msg;
}

void AirportGate::finish() {
    EV << "\n";
    say("AIRPORT", "Finished. Granted: " + std::to_string(granted) + "   Denied: " + std::to_string(denied));
}
