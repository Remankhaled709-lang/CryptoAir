// ============================================================================
//  Crypto.h  -  small, dependency-free crypto toolkit (EDUCATIONAL SIZES)
//  RSA signature (government), Schnorr zero-knowledge proof (holder),
//  ElGamal digital signature (airport), SHA-256 (hashing).
//  NOTE: keys are ~62 bits so every number fits in 64-bit integers and can be
//  read in the simulation log. This is for learning/demo, NOT real security.
// ============================================================================
#pragma once
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <random>
#include <sstream>
#include <string>

namespace crypto {

typedef uint64_t u64;
typedef unsigned __int128 u128;

// ---------------------------------------------------------------- modular math
inline u64 mulmod(u64 a, u64 b, u64 m) { return (u64)((u128)a * b % m); }

inline u64 powmod(u64 b, u64 e, u64 m) {
    u64 r = 1 % m;
    b %= m;
    while (e) {
        if (e & 1) r = mulmod(r, b, m);
        b = mulmod(b, b, m);
        e >>= 1;
    }
    return r;
}

inline u64 gcd(u64 a, u64 b) {
    while (b) { u64 t = a % b; a = b; b = t; }
    return a;
}

// modular inverse via extended Euclid; returns false if gcd(a,m) != 1
inline bool modinv(u64 a, u64 m, u64 &out) {
    __int128 t = 0, nt = 1, r = (__int128)m, nr = (__int128)(a % m);
    while (nr != 0) {
        __int128 q = r / nr, tmp;
        tmp = t - q * nt; t = nt; nt = tmp;
        tmp = r - q * nr; r = nr; nr = tmp;
    }
    if (r != 1) return false;
    if (t < 0) t += (__int128)m;
    out = (u64)t;
    return true;
}

// ---------------------------------------------------------------- randomness
struct Rng {
    std::mt19937_64 eng;
    explicit Rng(u64 seed) : eng(seed) {}
    u64 range(u64 lo, u64 hi) {  // inclusive
        return std::uniform_int_distribution<u64>(lo, hi)(eng);
    }
};

// deterministic Miller-Rabin, correct for all 64-bit numbers
inline bool isPrime(u64 n) {
    if (n < 2) return false;
    static const u64 small[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37};
    for (u64 p : small) {
        if (n == p) return true;
        if (n % p == 0) return false;
    }
    u64 d = n - 1;
    int s = 0;
    while ((d & 1) == 0) { d >>= 1; ++s; }
    for (u64 a : small) {
        u64 x = powmod(a, d, n);
        if (x == 1 || x == n - 1) continue;
        bool composite = true;
        for (int i = 1; i < s; ++i) {
            x = mulmod(x, x, n);
            if (x == n - 1) { composite = false; break; }
        }
        if (composite) return false;
    }
    return true;
}

inline u64 randomPrime(int bits, Rng &rng) {
    for (;;) {
        u64 c = rng.range(1ULL << (bits - 1), (1ULL << bits) - 1) | 1ULL;
        if (isPrime(c)) return c;
    }
}

// ---------------------------------------------------------------- SHA-256
class Sha256 {
  public:
    static std::string digest(const std::string &msg) {
        static const uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                         0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        std::string data = msg;
        uint64_t bitLen = (uint64_t)msg.size() * 8;
        data.push_back((char)0x80);
        while (data.size() % 64 != 56) data.push_back((char)0);
        for (int i = 7; i >= 0; --i) data.push_back((char)((bitLen >> (8 * i)) & 0xff));
        for (size_t off = 0; off < data.size(); off += 64) {
            uint32_t w[64];
            for (int i = 0; i < 16; ++i)
                w[i] = ((uint32_t)(uint8_t)data[off + 4 * i] << 24) | ((uint32_t)(uint8_t)data[off + 4 * i + 1] << 16) |
                       ((uint32_t)(uint8_t)data[off + 4 * i + 2] << 8) | (uint32_t)(uint8_t)data[off + 4 * i + 3];
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                uint32_t ch = (e & f) ^ (~e & g);
                uint32_t t1 = hh + S1 + ch + K[i] + w[i];
                uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t t2 = S0 + mj;
                hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }
        std::string out(32, '\0');
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 4; ++j) out[4 * i + j] = (char)((h[i] >> (24 - 8 * j)) & 0xff);
        return out;
    }
    static std::string hex(const std::string &raw) {
        std::ostringstream os;
        for (unsigned char ch : raw) os << std::hex << std::setw(2) << std::setfill('0') << (int)ch;
        return os.str();
    }
    static std::string hexOf(const std::string &msg) { return hex(digest(msg)); }

  private:
    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
};

// first 8 bytes of SHA-256 as a 64-bit number (then reduced mod something)
inline u64 hashToU64(const std::string &msg) {
    std::string d = Sha256::digest(msg);
    u64 v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | (unsigned char)d[i];
    return v;
}

inline std::string hex64(u64 v) {
    std::ostringstream os;
    os << std::hex << std::setw(16) << std::setfill('0') << v;
    return os.str();
}

// ---------------------------------------------------------------- RSA (government)
struct RsaKey { u64 n, e, d, p, q, phi; };

inline RsaKey rsaKeygen(Rng &rng, int bits = 31) {
    for (;;) {
        u64 p = randomPrime(bits, rng), q = randomPrime(bits, rng);
        if (p == q) continue;
        u64 phi = (p - 1) * (q - 1), e = 65537, d;
        if (gcd(e, phi) != 1) continue;
        if (!modinv(e, phi, d)) continue;
        RsaKey k = {p * q, e, d, p, q, phi};
        return k;
    }
}
inline u64 rsaHash(const std::string &msg, u64 n) { return hashToU64(msg) % n; }
inline u64 rsaSign(const RsaKey &k, u64 h) { return powmod(h, k.d, k.n); }
inline u64 rsaRecover(u64 sig, u64 e, u64 n) { return powmod(sig, e, n); }

// ---------------------------------------------------------------- group (p, q, g)
// p = k*q + 1 prime, g has prime order q. Shared by Schnorr (passenger) and ElGamal (airport).
struct Group { u64 p, q, g; };

inline Group makeGroup(Rng &rng) {
    u64 q = randomPrime(30, rng);
    for (;;) {
        u64 k = rng.range(1ULL << 29, 1ULL << 31) * 2;
        u128 pp = (u128)q * k + 1;
        if (pp >= (1ULL << 62)) continue;
        u64 p = (u64)pp;
        if (!isPrime(p)) continue;
        u64 h = rng.range(2, p - 2);
        u64 g = powmod(h, (p - 1) / q, p);
        if (g == 1) continue;
        Group G = {p, q, g};
        return G;
    }
}

// ---------------------------------------------------------------- Schnorr ZKP (holder proves knowledge of x)
inline bool schnorrVerify(const Group &G, u64 y, u64 t, u64 c, u64 s, u64 &lhs, u64 &rhs) {
    lhs = powmod(G.g, s, G.p);                          // g^s
    rhs = mulmod(t, powmod(y, c, G.p), G.p);            // t * y^c
    return lhs == rhs;
}

// ---------------------------------------------------------------- ElGamal signature (airport)
struct ElGamalSig { u64 r, s, k, kinv; };   // k, kinv are only kept so the log can show them

inline ElGamalSig elgamalSign(const Group &G, u64 x, u64 H, Rng &rng) {
    u64 pm1 = G.p - 1;
    for (;;) {
        u64 k = rng.range(2, pm1 - 1), kinv;
        if (gcd(k, pm1) != 1 || !modinv(k, pm1, kinv)) continue;
        u64 r = powmod(G.g, k, G.p);
        u64 xr = mulmod(x, r, pm1);
        u64 diff = (H % pm1 + pm1 - xr) % pm1;
        u64 s = mulmod(diff, kinv, pm1);
        if (s == 0) continue;
        ElGamalSig sig = {r, s, k, kinv};
        return sig;
    }
}

// Same signature, but with a nonce k chosen by the caller (used for the textbook numbers, k = 7).
// ok = false when k is not invertible mod (p-1).
inline ElGamalSig elgamalSignWithK(const Group &G, u64 x, u64 H, u64 k, bool &ok) {
    u64 pm1 = G.p - 1, kinv = 0;
    ok = (k >= 2 && k < pm1 && gcd(k, pm1) == 1 && modinv(k, pm1, kinv));
    ElGamalSig sig = {0, 0, k, kinv};
    if (!ok) return sig;
    sig.r = powmod(G.g, k, G.p);                              // r = g^k mod p
    u64 diff = (H % pm1 + pm1 - mulmod(x, sig.r, pm1)) % pm1;  // (H - X*r) mod (p-1)
    sig.s = mulmod(diff, kinv, pm1);                          // s = (H - X*r) * k^-1 mod (p-1)
    return sig;
}
inline bool elgamalVerify(const Group &G, u64 y, u64 H, const ElGamalSig &sig, u64 &lhs, u64 &rhs) {
    lhs = powmod(G.g, H % (G.p - 1), G.p);
    rhs = 0;
    if (sig.r == 0 || sig.r >= G.p) return false;
    rhs = mulmod(powmod(y, sig.r, G.p), powmod(sig.r, sig.s, G.p), G.p);
    return lhs == rhs;
}

// ============================================================================
//  EDUCATIONAL (TEXTBOOK) NUMBERS - exactly the values of the project brief.
//  Used when the network parameter  specNumbers = true  (the default).
//  Tiny numbers on purpose, so every step can be checked by hand. NOT secure.
// ============================================================================
namespace edu {
// RSA (government):  n = 5*11 = 55, phi = 40, e = 3, d = 27  (e*d = 81 = 1 mod 40)
const u64 RSA_P = 5, RSA_Q = 11, RSA_E = 3, RSA_D = 27;
// Schnorr ZKP (passenger <-> airport):  p = 23, q = 11, g = 2,  x = 4  ->  y = 2^4 mod 23 = 16
const u64 P = 23, Q = 11, G = 2, X_SECRET = 4, R_COMMIT = 3, C_CHALLENGE = 5;
// ElGamal (airport):  same p, g;  X = 6  ->  Y = 2^6 mod 23 = 18;  nonce k = 7
const u64 EG_X = 6, EG_K = 7;
// "assumed" hashes of the brief (a real hash of 64 bits would be reduced mod 55 / mod 22)
const u64 H_PASSPORT = 19, H_TICKET = 10;
// the reference documents those assumed hashes belong to (Adam)
inline std::string genuinePassport() { return "PASSPORT|Adam|Egyptian|A5520194|2031-06-20|16"; }
inline std::string genuineTicket()   { return "TICKET|Adam|A5520194|CP 322|London|22D"; }

inline RsaKey rsaKey() {
    RsaKey k = {RSA_P * RSA_Q, RSA_E, RSA_D, RSA_P, RSA_Q, (RSA_P - 1) * (RSA_Q - 1)};
    return k;
}
inline Group group() { Group g = {P, Q, G}; return g; }

// Passport hash H in [0, n-1].  Adam's reference passport -> the assumed H = 19.
// Any OTHER text -> SHA-256 reduced mod n, and never 19, so changing even one letter of
// Adam's passport is guaranteed to change H (with n = 55 a real hash could collide by luck).
inline u64 passportHash(const std::string &text, u64 n) {
    if (text == genuinePassport()) return H_PASSPORT;
    u64 h = hashToU64(text) % n;
    if (h == H_PASSPORT) h = (h + 1) % n;
    return h;
}
// Ticket hash H in [0, p-2].  Adam's reference ticket -> H = 10.  Any other text -> a hash whose
// g^H differs from g^10 (g = 2 has order 11 mod 23, so H and H+11 would look identical).
inline u64 ticketHash(const std::string &text, const Group &G_) {
    if (text == genuineTicket()) return H_TICKET;
    u64 h = hashToU64(text) % (G_.p - 1);
    while (powmod(G_.g, h, G_.p) == powmod(G_.g, H_TICKET, G_.p)) h = (h + 1) % (G_.p - 1);
    return h;
}
}  // namespace edu

}  // namespace crypto
