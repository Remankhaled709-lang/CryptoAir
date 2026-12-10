// Stand-alone test of Crypto.h (no OMNeT++ needed):  g++ -std=c++17 crypto_selftest.cpp -o selftest && ./selftest
#include <cstdio>
#include "Crypto.h"
#include "Protocol_text.h"
using namespace crypto;
int main() {
    int fails = 0;
    auto check = [&](bool ok, const char *what) { printf("[%s] %s\n", ok ? "PASS" : "FAIL", what); if (!ok) ++fails; };
    check(Sha256::hexOf("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256('abc')");
    check(Sha256::hexOf("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256('')");
    Rng rng(42);
    bool rsaOk = true, tamperOk = true, zkOk = true, zkBad = true, egOk = true, egBad = true;
    for (int i = 0; i < 200; ++i) {
        RsaKey k = rsaKeygen(rng);
        u64 h = rsaHash("Salma Adel|C5520194", k.n), s = rsaSign(k, h);
        rsaOk &= (rsaRecover(s, k.e, k.n) == h);
        tamperOk &= (rsaRecover(s, k.e, k.n) != rsaHash("Salma Adel|C5520195", k.n));
        Group G = makeGroup(rng);
        u64 x = rng.range(1, G.q - 1), y = powmod(G.g, x, G.p);
        u64 r = rng.range(1, G.q - 1), t = powmod(G.g, r, G.p), c = rng.range(1, G.q - 1);
        u64 resp = (r + mulmod(c, x, G.q)) % G.q, l, rr;
        zkOk &= schnorrVerify(G, y, t, c, resp, l, rr);
        u64 fakeX = (x % (G.q - 1)) + 1;  // different secret
        u64 badResp = (r + mulmod(c, fakeX == x ? x + 1 : fakeX, G.q)) % G.q;
        zkBad &= !schnorrVerify(G, y, t, c, badResp, l, rr);
        u64 ax = rng.range(2, G.p - 2), ay = powmod(G.g, ax, G.p);
        u64 H = hashToU64("TICKET|BP-1") % (G.p - 1);
        ElGamalSig sg = elgamalSign(G, ax, H, rng);
        egOk &= elgamalVerify(G, ay, H, sg, l, rr);
        egBad &= !elgamalVerify(G, ay, (H + 1) % (G.p - 1), sg, l, rr);
    }
    check(rsaOk, "RSA sign/verify (200 random keys)");
    check(tamperOk, "RSA detects tampered passport data");
    check(zkOk, "Schnorr ZKP accepts the real holder");
    check(zkBad, "Schnorr ZKP rejects an impostor");
    check(egOk, "ElGamal signature verifies");
    check(egBad, "ElGamal rejects a modified ticket");

    // ---- the exact textbook numbers of the project brief (Adam) ----------------------------
    RsaKey k = edu::rsaKey();
    check(k.n == 55 && k.phi == 40 && k.e == 3 && k.d == 27, "RSA keys: n=55, phi=40, e=3, d=27");
    u64 S = rsaSign(k, edu::H_PASSPORT);
    check(S == 24, "STEP 1: S = 19^27 mod 55 = 24");
    check(rsaRecover(S, k.e, k.n) == 19, "STEP 2: H' = 24^3 mod 55 = 19");
    check(edu::passportHash(edu::genuinePassport(), k.n) == 19, "STEP 2: Adam's passport hashes to the assumed H = 19");
    Group G = edu::group();
    u64 y = powmod(G.g, edu::X_SECRET, G.p), t = powmod(G.g, edu::R_COMMIT, G.p);
    u64 s = (edu::R_COMMIT + mulmod(edu::C_CHALLENGE, edu::X_SECRET, G.q)) % G.q, l, rr;
    check(y == 16 && t == 8 && s == 1, "STEP 3: y=16, t=8, s=(3+5*4) mod 11=1");
    check(schnorrVerify(G, y, t, edu::C_CHALLENGE, s, l, rr) && l == 2 && rr == 2, "STEP 3: g^s = 2 = t*y^c");
    check(!schnorrVerify(G, y, t, edu::C_CHALLENGE, (s + 1) % G.q, l, rr), "STEP 3: a wrong response is rejected");
    u64 Y = powmod(G.g, edu::EG_X, G.p);
    bool ok = false;
    ElGamalSig sg = elgamalSignWithK(G, edu::EG_X, edu::H_TICKET, edu::EG_K, ok);
    check(ok && Y == 18 && sg.r == 13 && sg.kinv == 19 && sg.s == 6, "STEP 4: Y=18, r=13, k^-1=19, s=6");
    check(elgamalVerify(G, Y, edu::H_TICKET, sg, l, rr) && l == 12 && rr == 12, "STEP 5: 2^10 = 12 = 18^13 * 13^6 (mod 23)");
    check(edu::ticketHash(edu::genuineTicket(), G) == 10, "STEP 5: Adam's ticket hashes to the assumed H = 10");
    // tampering: any other passport / ticket text must change the hash
    bool pOk = true, tOk = true;
    const char *seats[] = {"1A", "2B", "22A", "22E", "30F"};
    for (const char *st : seats) {
        std::string tk = ticketCanonical("Adam", "A5520194", "CP 322", "London", st);
        u64 H = edu::ticketHash(tk, G);
        tOk &= !elgamalVerify(G, Y, H, sg, l, rr);
    }
    const char *nos[] = {"A5520195", "A5520193", "B5520194", "A5520190"};
    for (const char *no : nos)
        pOk &= (edu::passportHash(passportCanonical("Adam", "Egyptian", no, "2031-06-20", 16), k.n) != 19);
    check(pOk, "modified passport -> H differs from 19 (RSA check fails)");
    check(tOk, "modified ticket -> ElGamal check fails");
    return fails;
}
