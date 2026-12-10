"""Member 2: Citizen Schnorr Zero-Knowledge Proof (ZKP) Engine."""
import secrets

# Standard Schnorr group parameters (p = 2q + 1, g^q = 1 mod p)
DEFAULT_P = 23
DEFAULT_Q = 11
DEFAULT_G = 2


def generate_schnorr_keypair(p: int = DEFAULT_P, q: int = DEFAULT_Q, g: int = DEFAULT_G) -> dict:
    """Generate a citizen secret key x in [1, q-1] and public key y = g^x mod p."""
    x = secrets.randbelow(q - 1) + 1
    y = pow(g, x, p)
    return {"p": p, "q": q, "g": g, "x": x, "y": y}


def create_commitment(p: int = DEFAULT_P, q: int = DEFAULT_Q, g: int = DEFAULT_G) -> tuple[int, int]:
    """Citizen chooses fresh nonce r in [1, q-1] and computes commitment t = g^r mod p."""
    r = secrets.randbelow(q - 1) + 1
    t = pow(g, r, p)
    return r, t


def compute_response(r: int, challenge_c: int, secret_x: int, q: int = DEFAULT_Q) -> int:
    """Citizen computes Schnorr proof response s = (r + c * x) mod q."""
    return (r + challenge_c * secret_x) % q


def verify_schnorr_proof(
    public_y: int,
    commitment_t: int,
    challenge_c: int,
    response_s: int,
    p: int = DEFAULT_P,
    g: int = DEFAULT_G,
) -> dict:
    """Airport verifies g^s == t * y^c (mod p) without ever learning secret_x."""
    lhs = pow(g, response_s, p)
    rhs = (commitment_t * pow(public_y, challenge_c, p)) % p
    valid = lhs == rhs
    return {
        "valid": valid,
        "lhs": lhs,
        "rhs": rhs,
        "message": (
            f"Holder proved secret key: g^s == t*y^c == {lhs} (mod {p})"
            if valid
            else f"Schnorr proof failed (LHS={lhs} != RHS={rhs}) — holder does not own private key"
        ),
    }
