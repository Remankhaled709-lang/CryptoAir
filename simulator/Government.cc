// ============================================================================
//  Government : issues passports and signs them with RSA.
//  Textbook mode (specNumbers = true):  p = 5, q = 11, n = 55, e = 3, d = 27,
//  and Adam's passport has the assumed hash H = 19  ->  S = 19^27 mod 55 = 24.
// ============================================================================
#include <omnetpp.h>

#include <set>

#include "Protocol.h"

using namespace omnetpp;

class Government : public cSimpleModule {
  private:
    crypto::RsaKey key;
    bool spec = true;
    std::set<std::string> registry;  // passport numbers already issued
    int issued = 0;

  protected:
    virtual void initialize() override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
};

Define_Module(Government);

void Government::initialize() {
    spec = useSpecNumbers(this);
    banner("GOVERNMENT", "STEP 0: RSA key generation");
    if (spec) {
        key = crypto::edu::rsaKey();  // p = 5, q = 11  ->  n = 55, phi = 40, e = 3, d = 27
        say("GOVERNMENT", "Textbook numbers: p = 5, q = 11 (tiny on purpose, NOT secure).");
    } else {
        crypto::Rng rng((crypto::u64)par("seed").intValue() * 7919 + 1);
        key = crypto::rsaKeygen(rng);
    }
    detail("p = " + std::to_string(key.p) + "   q = " + std::to_string(key.q) + "   (secret primes)");
    detail("n = p*q = " + std::to_string(key.n));
    detail("phi(n) = (p-1)(q-1) = " + std::to_string(key.phi));
    detail("public exponent  e = " + std::to_string(key.e));
    detail("private exponent d = e^-1 mod phi(n) = " + std::to_string(key.d) + "   (stays secret)");
    say("GOVERNMENT", "Publishing the PUBLIC key (e, n) = (" + std::to_string(key.e) + ", " + std::to_string(key.n) + ") to the airport.");
    bubble("RSA keys ready");

    auto *m = new CryptoMsg("1. GOV_PUBKEY (e,n)", MSG_GOV_PUBKEY);
    m->put("e", key.e);
    m->put("n", key.n);
    send(m, "toAirport$o");
}

void Government::handleMessage(cMessage *msg) {
    auto *m = dynamic_cast<CryptoMsg *>(msg);
    if (m && m->getKind() == MSG_ISSUE_REQUEST) {
        std::string name = m->get("name"), nat = m->get("nationality"), no = m->get("passportNumber"),
                    expiry = m->get("expiry");
        crypto::u64 y = m->getU("holderY");

        banner("GOVERNMENT", "STEP 2: issuing a passport (RSA signature)");
        say("GOVERNMENT", "Request received from citizen: " + name + " / " + no);
        std::string canon = passportCanonical(name, nat, no, expiry, y);
        detail("Passport text   = \"" + canon + "\"");
        detail("SHA-256(text)   = " + crypto::Sha256::hexOf(canon));
        // H: assumed hash 19 for Adam's reference passport (textbook mode), otherwise SHA-256 mod n.
        crypto::u64 h = passportHashOf(spec, canon, key.n);
        detail(std::string(spec ? "H = assumed educational hash of the passport = "
                                : "H = first 64 bits of the hash, mod n = ") + std::to_string(h));
        // RSA signature:  S = H^d mod n
        crypto::u64 sig = crypto::rsaSign(key, h);
        detail("signature S = H^d mod n = " + std::to_string(h) + "^" + std::to_string(key.d) + " mod " +
               std::to_string(key.n) + " = " + std::to_string(sig));
        registry.insert(no);
        ++issued;
        say("GOVERNMENT", "Passport " + no + " registered (" + std::to_string(registry.size()) + " in registry). Sending it back.");
        bubble("Passport signed (RSA)");

        auto *r = new CryptoMsg("4. ISSUE_RESPONSE (signed passport)", MSG_ISSUE_RESPONSE);
        r->put("name", name);
        r->put("nationality", nat);
        r->put("passportNumber", no);
        r->put("expiry", expiry);
        r->put("holderY", y);
        r->put("signature", sig);
        send(r, "toPassenger$o");
    }
    delete msg;
}

void Government::finish() {
    EV << "\n";
    say("GOVERNMENT", "Finished. Passports issued: " + std::to_string(issued));
}
