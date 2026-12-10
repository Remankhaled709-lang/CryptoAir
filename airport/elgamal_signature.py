"""Member 3: Airport ElGamal Digital Signature (reusing Member 1's government.euclidean)."""
import hashlib
import json
import secrets
from dataclasses import dataclass

from government.euclidean import gcd, mod_inverse


@dataclass
class ElGamalPublicKey:
    p: int
    g: int
    y: int  # y = g^a mod p


@dataclass
class ElGamalKeyPair:
    public_key: ElGamalPublicKey
    private_a: int


def _is_probable_prime(n: int, rounds: int = 20) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29)
    if n in small:
        return True
    if any(n % sp == 0 for sp in small):
        return False
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_elgamal_keys(bits: int = 48) -> ElGamalKeyPair:
    """Generate Airport ElGamal keys (P, G, private a, public Y = G^a mod P)."""
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        if _is_probable_prime(q):
            p = 2 * q + 1
            if _is_probable_prime(p):
                break
    while True:
        g = secrets.randbelow(p - 3) + 2
        if pow(g, 2, p) != 1 and pow(g, q, p) != 1:
            break
    a = secrets.randbelow(p - 3) + 2
    y = pow(g, a, p)
    return ElGamalKeyPair(public_key=ElGamalPublicKey(p=p, g=g, y=y), private_a=a)


def hash_message(payload: dict, p: int) -> int:
    """Deterministic SHA-256 hash mapped into [1, P - 2]."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = int.from_bytes(hashlib.sha256(canonical).digest(), "big")
    return (digest % (p - 2)) + 1


def sign_challenge(payload: dict, keypair: ElGamalKeyPair) -> dict:
    """Sign payload m with ElGamal: R = G^k mod P, S = k^(-1)*(H(m) - a*R) mod (P-1)."""
    p = keypair.public_key.p
    g = keypair.public_key.g
    a = keypair.private_a
    h_m = hash_message(payload, p)
    while True:
        k = secrets.randbelow(p - 3) + 2
        if gcd(k, p - 1) == 1:
            break
    r_sig = pow(g, k, p)
    k_inv = mod_inverse(k, p - 1)
    s_sig = (k_inv * (h_m - a * r_sig)) % (p - 1)
    return {"R": r_sig, "S": s_sig, "H_m": h_m}


def verify_elgamal_signature(payload: dict, signature: dict, trusted_pub: ElGamalPublicKey) -> dict:
    """Verify ElGamal signature: G^H(m) == Y^R * R^S (mod P)."""
    p, g, y = trusted_pub.p, trusted_pub.g, trusted_pub.y
    r_sig = int(signature["R"])
    s_sig = int(signature["S"])
    if not (1 <= r_sig < p) or not (0 <= s_sig < p - 1):
        return {"valid": False, "lhs": None, "rhs": None, "reason": "Signature values out of range."}
    h_m = hash_message(payload, p)
    lhs = pow(g, h_m, p)
    rhs = (pow(y, r_sig, p) * pow(r_sig, s_sig, p)) % p
    valid = lhs == rhs
    return {
        "valid": valid,
        "lhs": lhs,
        "rhs": rhs,
        "reason": "Valid ElGamal signature: G^H(m) == Y^R * R^S (mod P)"
        if valid
        else "ElGamal FAILED: Untrusted airport terminal key!",
    }


def canonical_boarding_pass_payload(boarding_pass: dict) -> dict:
    """Extract canonical signable fields from a boarding pass dictionary."""
    return {
        "boarding_pass_id": str(boarding_pass.get("boarding_pass_id", "")),
        "booking_ref": str(boarding_pass.get("booking_ref", "")),
        "passenger_name": str(boarding_pass.get("passenger_name", "")),
        "passport_number": str(boarding_pass.get("passport_number", "")),
        "flight_number": str(boarding_pass.get("flight_number", "")),
        "origin": str(boarding_pass.get("origin", "")),
        "destination": str(boarding_pass.get("destination", "")),
        "departure_date": str(boarding_pass.get("departure_date", "")),
        "clearance_status": str(boarding_pass.get("clearance_status", "")),
        "issued_at": str(boarding_pass.get("issued_at", "")),
    }


def sign_boarding_pass(boarding_pass: dict, keypair: ElGamalKeyPair) -> dict:
    """Sign canonical boarding pass data using Airport ElGamal Private Key (never exposed)."""
    payload = canonical_boarding_pass_payload(boarding_pass)
    sig = sign_challenge(payload, keypair)
    return {
        "algorithm": "ElGamal-SHA256",
        "terminal_public_key": {
            "p": str(keypair.public_key.p),
            "g": str(keypair.public_key.g),
            "y": str(keypair.public_key.y),
        },
        "R": str(sig["R"]),
        "S": str(sig["S"]),
        "H_m": str(sig["H_m"]),
    }


def verify_boarding_pass(boarding_pass: dict, signature_bundle: dict, trusted_pub: ElGamalPublicKey) -> dict:
    """Verify ElGamal digital signature on boarding pass data; detects any modification or forgery."""
    try:
        payload = canonical_boarding_pass_payload(boarding_pass)
        sig_obj = {
            "R": int(signature_bundle["R"]),
            "S": int(signature_bundle["S"]),
        }
        check = verify_elgamal_signature(payload, sig_obj, trusted_pub)
        return {
            "valid": bool(check["valid"]),
            "lhs": str(check["lhs"]) if check["lhs"] is not None else "N/A",
            "rhs": str(check["rhs"]) if check["rhs"] is not None else "N/A",
            "reason": check["reason"],
        }
    except (KeyError, TypeError, ValueError) as exc:
        return {
            "valid": False,
            "lhs": "N/A",
            "rhs": "N/A",
            "reason": f"Invalid boarding pass signature structure: {exc}",
        }
