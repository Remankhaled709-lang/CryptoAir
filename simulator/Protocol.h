// ============================================================================
//  Protocol.h - message type shared by all modules + logging helpers
// ============================================================================
#pragma once
#include <omnetpp.h>

#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>

#include "Crypto.h"

using namespace omnetpp;

// One kind per protocol step (visible as the message colour/name in Qtenv)
enum MsgKind {
    MSG_GOV_PUBKEY = 1,       // Government -> Airport   : RSA public key (e, n)
    MSG_AIRPORT_PARAMS,       // Airport    -> Passenger : group (p,q,g) + ElGamal public key
    MSG_ISSUE_REQUEST,        // Passenger  -> Government: "please issue my passport"
    MSG_ISSUE_RESPONSE,       // Government -> Passenger : signed passport
    MSG_CHECKIN_REQUEST,      // Passenger  -> Airport   : passport + signature at the e-Gate
    MSG_ZKP_START,            // Airport    -> Passenger : "prove you own this passport"
    MSG_ZKP_COMMIT,           // Passenger  -> Airport   : Schnorr commitment t
    MSG_ZKP_CHALLENGE,        // Airport    -> Passenger : random challenge c
    MSG_ZKP_RESPONSE,         // Passenger  -> Airport   : response s
    MSG_TICKET,               // Airport    -> Passenger : boarding pass + ElGamal signature
    MSG_ACCESS_DENIED,        // Airport    -> Passenger : rejected (with reason)
    MSG_BOARDING_REQUEST,     // Passenger  -> Airline   : ticket + airport signature at the boarding gate
    MSG_BOARDING_RESULT       // Airline    -> Passenger : APPROVED / DENIED
};

// Generic message: a key/value dictionary (portable on every OMNeT++ version).
class CryptoMsg : public cMessage {
  public:
    std::map<std::string, std::string> f;

    CryptoMsg(const char *name = nullptr, short kind = 0) : cMessage(name, kind) {}
    CryptoMsg(const CryptoMsg &o) : cMessage(o), f(o.f) {}
    CryptoMsg *dup() const override { return new CryptoMsg(*this); }

    // text shown in the Qtenv inspector / tooltip so you can SEE the message contents
    std::string str() const override {
        std::string s;
        for (auto &kv : f) s += kv.first + "=" + kv.second + "  ";
        return s;
    }

    void put(const std::string &k, const std::string &v) { f[k] = v; }
    void put(const std::string &k, const char *v) { f[k] = v; }
    void put(const std::string &k, crypto::u64 v) { f[k] = std::to_string(v); }
    std::string get(const std::string &k) const {
        auto it = f.find(k);
        return it == f.end() ? std::string() : it->second;
    }
    crypto::u64 getU(const std::string &k) const { return std::strtoull(get(k).c_str(), nullptr, 10); }
};

// true  = use the textbook numbers of the project brief (p=5, q=11, H=19 ...)  [default]
// false = random ~62-bit keys + real SHA-256 hashes.   Set with  *.specNumbers  in omnetpp.ini.
inline bool useSpecNumbers(cModule *m) { return m->getParentModule()->par("specNumbers").boolValue(); }

// The exact text that the government signs (also re-built by the airport to verify).
inline std::string passportCanonical(const std::string &name, const std::string &nat, const std::string &no,
                                     const std::string &expiry, crypto::u64 holderY) {
    return "PASSPORT|" + name + "|" + nat + "|" + no + "|" + expiry + "|" + std::to_string(holderY);
}

// The exact text that the airport signs (also re-built by the airline to verify).
inline std::string ticketCanonical(const std::string &pax, const std::string &passportNo, const std::string &flight,
                                   const std::string &dest, const std::string &seat) {
    return "TICKET|" + pax + "|" + passportNo + "|" + flight + "|" + dest + "|" + seat;
}
// H of a passport / ticket text.  Textbook mode -> assumed hashes (19 / 10) for Adam's documents.
inline crypto::u64 passportHashOf(bool spec, const std::string &text, crypto::u64 n) {
    return spec ? crypto::edu::passportHash(text, n) : crypto::rsaHash(text, n);
}
inline crypto::u64 ticketHashOf(bool spec, const std::string &text, const crypto::Group &G) {
    return spec ? crypto::edu::ticketHash(text, G) : crypto::hashToU64(text) % (G.p - 1);
}

// ---------------------------------------------------------------- logging
inline void say(const char *who, const std::string &text) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "[t=%7.3fs] [%-10s] ", simTime().dbl(), who);
    EV << buf << text << "\n";
}
inline void detail(const std::string &text) { EV << "                          > " << text << "\n"; }
inline void banner(const char *who, const std::string &title) {
    EV << "\n";
    say(who, "=== " + title + " ===");
}
