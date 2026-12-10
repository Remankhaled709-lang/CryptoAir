"""Educational Digital Passport, Schnorr ZKP & ElGamal Flight Ticket Workflow.

Note: Numerical parameters below (small primes p, q, n, exponents e, d, X, nonces r, k)
are intentionally small for educational demonstration and reproducibility.
"""
import datetime

import hashlib
from government.euclidean import gcd, mod_inverse

EDU_RSA_P = 5
EDU_RSA_Q = 11
EDU_RSA_N = EDU_RSA_P * EDU_RSA_Q                # 55
EDU_RSA_PHI = (EDU_RSA_P - 1) * (EDU_RSA_Q - 1)  # 40
EDU_RSA_E = 3
EDU_RSA_D = 27
EDU_RSA_HASH_DEFAULT = 19
EDU_RSA_SIG_DEFAULT = 24

EDU_SCHNORR_P = 23
EDU_SCHNORR_G = 2
EDU_SCHNORR_Q = 11
EDU_SCHNORR_COMMIT_R = 3
EDU_SCHNORR_CHALLENGE_C = 5

EDU_ELGAMAL_P = 23
EDU_ELGAMAL_G = 2
EDU_ELGAMAL_PRIVATE_X = 6
EDU_ELGAMAL_PUBLIC_Y = pow(EDU_ELGAMAL_G, EDU_ELGAMAL_PRIVATE_X, EDU_ELGAMAL_P)  # 18
EDU_ELGAMAL_HASH_DEFAULT = 10
EDU_ELGAMAL_NONCE_K = 7


def generate_educational_rsa_keys(p: int = EDU_RSA_P, q: int = EDU_RSA_Q, e: int = EDU_RSA_E) -> dict:
    """Compute RSA modulus n, Euler totient phi(n), public key (e, n), and private key (d, n)."""
    if gcd(e, (p - 1) * (q - 1)) != 1:
        raise ValueError("Public exponent e must be coprime to phi(n).")
    n = p * q
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    return {
        "p": p,
        "q": q,
        "n": n,
        "phi_n": phi,
        "e": e,
        "d": d,
        "public_key": {"e": e, "n": n},
        "private_key": {"d": d, "n": n},
    }


def compute_passport_hash_edu(passport_info: dict, modulus_n: int = EDU_RSA_N) -> int:
    """Compute educational passport hash H in [1, n-1]; uses H=19 for Adam's reference passport."""
    pnum = str(passport_info.get("passport_number", "")).strip().upper()
    name = str(passport_info.get("full_name", "") or passport_info.get("name", "")).strip().lower()
    nat = str(passport_info.get("nationality", "")).strip().lower()
    exp = str(passport_info.get("expiry_date", "")).strip()
    schnorr_y = str(passport_info.get("schnorr_public_y", "") or passport_info.get("holder_public_y", "")).strip()
    if pnum == "A5520194" and name in ("adam", "adham") and nat == "egyptian" and exp == "2031-06-20" and schnorr_y == "16":
        return EDU_RSA_HASH_DEFAULT
    canonical = f"{name}|{nat}|{pnum}|{exp}|{schnorr_y}".encode("utf-8")
    digest_int = int.from_bytes(hashlib.sha256(canonical).digest(), "big")
    return (digest_int % (modulus_n - 1)) + 1


def sign_passport_rsa_edu(hash_h: int, d: int = EDU_RSA_D, n: int = EDU_RSA_N) -> dict:
    """Government signs passport hash: S = H^d mod n."""
    h_mod = hash_h % n
    sig_s = pow(h_mod, d, n)
    return {
        "H": h_mod,
        "d": d,
        "n": n,
        "S": sig_s,
        "formula": f"S = {h_mod}^{d} mod {n} = {sig_s}",
    }


def verify_passport_rsa_edu(
    passport_info: dict,
    signature_s: int,
    e: int = EDU_RSA_E,
    n: int = EDU_RSA_N,
    override_hash_h: int | None = None,
) -> dict:
    """Airport verifies RSA passport signature: H' = S^e mod n and compares with H."""
    h_actual = compute_passport_hash_edu(passport_info, n) if override_hash_h is None else int(override_hash_h)
    s_int = int(signature_s)
    h_recovered = pow(s_int, e, n)
    valid = (h_actual % n) == h_recovered
    return {
        "valid": valid,
        "hash_H": h_actual % n,
        "recovered_H_prime": h_recovered,
        "signature_S": s_int,
        "public_key": {"e": e, "n": n},
        "formula": f"H' = {s_int}^{e} mod {n} = {h_recovered} vs H = {h_actual % n}",
        "message": (
            f"RSA passport signature valid (H = {h_actual % n}, H' = {h_recovered})."
            if valid
            else f"RSA passport verification failed: hash H = {h_actual % n} != recovered H' = {h_recovered} (possible tampering or invalid signature)."
        ),
    }


def schnorr_commitment(
    secret_x: int,
    r: int | None = None,
    p: int = EDU_SCHNORR_P,
    g: int = EDU_SCHNORR_G,
    q: int = EDU_SCHNORR_Q,
) -> dict:
    """Step 3.1: Citizen selects r and computes commitment t = g^r mod p (and public y = g^x mod p)."""
    x_int = int(secret_x)
    r_val = EDU_SCHNORR_COMMIT_R if r is None else int(r)
    y_pub = pow(g, x_int, p)
    t_commit = pow(g, r_val, p)
    return {
        "p": p,
        "g": g,
        "q": q,
        "public_y": y_pub,
        "r": r_val,
        "commitment_t": t_commit,
        "formula_y": f"y = {g}^{x_int} mod {p} = {y_pub}",
        "formula_t": f"t = {g}^{r_val} mod {p} = {t_commit}",
    }


def schnorr_challenge(c: int | None = None, q: int = EDU_SCHNORR_Q) -> dict:
    """Step 3.2: Airport generates challenge c."""
    c_val = EDU_SCHNORR_CHALLENGE_C if c is None else int(c)
    return {"challenge_c": c_val, "q": q}


def schnorr_response(r: int, challenge_c: int, secret_x: int, q: int = EDU_SCHNORR_Q) -> dict:
    """Step 3.3: Citizen computes response s = (r + c * x) mod q without transmitting secret_x."""
    s_val = (int(r) + int(challenge_c) * int(secret_x)) % q
    return {
        "response_s": s_val,
        "q": q,
        "formula": f"s = ({int(r)} + {int(challenge_c)} * [secret_x]) mod {q} = {s_val}",
    }


def schnorr_verify(
    public_y: int,
    commitment_t: int,
    challenge_c: int,
    response_s: int,
    p: int = EDU_SCHNORR_P,
    g: int = EDU_SCHNORR_G,
) -> dict:
    """Step 3.4: Airport verifies g^s mod p == (t * y^c) mod p without knowing secret x."""
    lhs = pow(g, int(response_s), p)
    rhs = (int(commitment_t) * pow(int(public_y), int(challenge_c), p)) % p
    valid = lhs == rhs
    return {
        "valid": valid,
        "lhs": lhs,
        "rhs": rhs,
        "formula": f"LHS: {g}^{int(response_s)} mod {p} = {lhs} | RHS: {int(commitment_t)} * {int(public_y)}^{int(challenge_c)} mod {p} = {rhs}",
        "message": (
            f"Schnorr identity proof valid: {lhs} == {rhs} (mod {p})."
            if valid
            else f"Schnorr identity proof rejected: LHS ({lhs}) != RHS ({rhs}) (mod {p})."
        ),
    }


def generate_educational_elgamal_keys(
    private_x: int = EDU_ELGAMAL_PRIVATE_X,
    p: int = EDU_ELGAMAL_P,
    g: int = EDU_ELGAMAL_G,
) -> dict:
    """Generate ElGamal keypair with Y = g^X mod p."""
    x_int = int(private_x)
    y_pub = pow(g, x_int, p)
    return {
        "p": p,
        "g": g,
        "private_X": x_int,
        "public_Y": y_pub,
        "formula_Y": f"Y = {g}^{x_int} mod {p} = {y_pub}",
    }


def compute_ticket_hash_edu(ticket_info: dict, p: int = EDU_ELGAMAL_P) -> int:
    """Compute educational ticket hash H; uses H=10 for Adam's reference CP 322 ticket to London."""
    pax = str(ticket_info.get("passenger", "") or ticket_info.get("passenger_name", "")).strip().lower()
    pnum = str(ticket_info.get("passport_number", "")).strip().upper()
    flight = str(ticket_info.get("flight_number", "") or ticket_info.get("flight", "")).strip().upper()
    dest = str(ticket_info.get("destination", "")).strip().lower()
    seat = str(ticket_info.get("seat", "22D")).strip().upper()
    if pax in ("adam", "adham") and pnum == "A5520194" and flight == "CP 322" and dest == "london" and seat == "22D":
        return EDU_ELGAMAL_HASH_DEFAULT
    canonical = f"{pax}|{pnum}|{flight}|{dest}|{seat}".encode("utf-8")
    digest_int = int.from_bytes(hashlib.sha256(canonical).digest(), "big")
    return (digest_int % (p - 2)) + 1


def sign_ticket_elgamal_edu(
    ticket_info: dict,
    private_x: int = EDU_ELGAMAL_PRIVATE_X,
    k: int | None = None,
    p: int = EDU_ELGAMAL_P,
    g: int = EDU_ELGAMAL_G,
    override_hash_h: int | None = None,
) -> dict:
    """Step 4: Airport signs ticket with ElGamal: r = g^k mod p, s = (H - X*r)*k^-1 mod (p-1)."""
    h_val = compute_ticket_hash_edu(ticket_info, p) if override_hash_h is None else int(override_hash_h)
    k_val = EDU_ELGAMAL_NONCE_K if k is None else int(k)
    x_val = int(private_x)
    order = p - 1
    if gcd(k_val, order) != 1:
        raise ValueError("ElGamal nonce k must be coprime to (p - 1).")
    r_sig = pow(g, k_val, p)
    k_inv = mod_inverse(k_val, order)
    s_sig = ((h_val - x_val * r_sig) * k_inv) % order
    y_pub = pow(g, x_val, p)
    return {
        "H": h_val,
        "k": k_val,
        "k_inv": k_inv,
        "r": r_sig,
        "s": s_sig,
        "signature": (r_sig, s_sig),
        "public_Y": y_pub,
        "p": p,
        "g": g,
        "formula_r": f"r = {g}^{k_val} mod {p} = {r_sig}",
        "formula_k_inv": f"{k_val}^-1 mod {order} = {k_inv}",
        "formula_s": f"s = ({h_val} - {x_val} * {r_sig}) * {k_inv} mod {order} = {s_sig}",
    }


def verify_ticket_elgamal_airline(
    ticket_info: dict,
    r_sig: int,
    s_sig: int,
    public_Y: int = EDU_ELGAMAL_PUBLIC_Y,
    p: int = EDU_ELGAMAL_P,
    g: int = EDU_ELGAMAL_G,
    override_hash_h: int | None = None,
) -> dict:
    """Step 5: Airline system verifies ElGamal signature using public Y only: g^H mod p == (Y^r * r^s) mod p."""
    h_val = compute_ticket_hash_edu(ticket_info, p) if override_hash_h is None else int(override_hash_h)
    r_int = int(r_sig)
    s_int = int(s_sig)
    y_int = int(public_Y)
    lhs = pow(g, h_val, p)
    y_pow_r = pow(y_int, r_int, p)
    r_pow_s = pow(r_int, s_int, p)
    rhs = (y_pow_r * r_pow_s) % p
    valid = lhs == rhs
    return {
        "valid": valid,
        "H": h_val,
        "lhs": lhs,
        "rhs": rhs,
        "y_pow_r": y_pow_r,
        "r_pow_s": r_pow_s,
        "signature": (r_int, s_int),
        "public_Y": y_int,
        "formula": f"LHS: {g}^{h_val} mod {p} = {lhs} | RHS: ({y_pow_r} * {r_pow_s}) mod {p} = {rhs}",
        "message": (
            f"Airline ElGamal ticket signature valid ({lhs} == {rhs} mod {p})."
            if valid
            else f"Airline ElGamal ticket signature INVALID: LHS ({lhs}) != RHS ({rhs}) (ticket tampered or signature forged)."
        ),
    }


def run_complete_passport_and_flight_workflow(
    passport_info: dict,
    holder_secret_x: int,
    ticket_info: dict,
    rsa_signature_s: int | None = None,
    simulate_impostor_x: int | None = None,
    tampered_passport: dict | None = None,
    tampered_ticket: dict | None = None,
) -> dict:
    """Run Steps 1 through 5 as one unified workflow and return full stage trace."""
    rsa_keys = generate_educational_rsa_keys()
    h_passport = compute_passport_hash_edu(passport_info, rsa_keys["n"])
    s_passport = (
        sign_passport_rsa_edu(h_passport, rsa_keys["d"], rsa_keys["n"])["S"]
        if rsa_signature_s is None
        else int(rsa_signature_s)
    )

    passport_to_check = tampered_passport if tampered_passport is not None else passport_info
    rsa_check = verify_passport_rsa_edu(
        passport_to_check,
        signature_s=s_passport,
        e=rsa_keys["e"],
        n=rsa_keys["n"],
        override_hash_h=compute_passport_hash_edu(passport_to_check, rsa_keys["n"]),
    )

    comm = schnorr_commitment(secret_x=holder_secret_x)
    chal = schnorr_challenge()
    effective_x = simulate_impostor_x if simulate_impostor_x is not None else holder_secret_x
    resp = schnorr_response(comm["r"], chal["challenge_c"], effective_x)
    schnorr_check = schnorr_verify(
        public_y=comm["public_y"],
        commitment_t=comm["commitment_t"],
        challenge_c=chal["challenge_c"],
        response_s=resp["response_s"],
    )

    elgamal_keys = generate_educational_elgamal_keys()
    ticket_sig = sign_ticket_elgamal_edu(ticket_info, private_x=elgamal_keys["private_X"])
    ticket_to_check = tampered_ticket if tampered_ticket is not None else ticket_info
    airline_check = verify_ticket_elgamal_airline(
        ticket_to_check,
        r_sig=ticket_sig["r"],
        s_sig=ticket_sig["s"],
        public_Y=elgamal_keys["public_Y"],
        override_hash_h=compute_ticket_hash_edu(ticket_to_check),
    )

    approved = bool(rsa_check["valid"] and schnorr_check["valid"] and airline_check["valid"])
    steps = [
        {
            "step": 1,
            "stage": "Government RSA Passport Issuance",
            "actor": "Government",
            "ok": True,
            "summary": f"Issued passport for {passport_info.get('full_name')} ({passport_info.get('passport_number')}) with RSA signature S = {s_passport}.",
            "math": f"p={rsa_keys['p']}, q={rsa_keys['q']}, n={rsa_keys['n']}, phi(n)={rsa_keys['phi_n']}, e={rsa_keys['e']}, d={rsa_keys['d']}, H={h_passport}, S={s_passport}",
        },
        {
            "step": 2,
            "stage": "Airport RSA Passport Verification",
            "actor": "Airport",
            "ok": rsa_check["valid"],
            "summary": rsa_check["message"],
            "math": rsa_check["formula"],
        },
        {
            "step": 3,
            "stage": "Schnorr Zero-Knowledge Identity Proof",
            "actor": "Passenger & Airport",
            "ok": schnorr_check["valid"],
            "summary": schnorr_check["message"],
            "math": f"{comm['formula_y']} | {comm['formula_t']} | c={chal['challenge_c']} | s={resp['response_s']} | {schnorr_check['formula']}",
        },
        {
            "step": 4,
            "stage": "Airport ElGamal Ticket Signing",
            "actor": "Airport",
            "ok": True,
            "summary": f"Signed ticket {ticket_info.get('flight_number')} -> {ticket_info.get('destination')} with ElGamal (r, s) = ({ticket_sig['r']}, {ticket_sig['s']}).",
            "math": f"Y={elgamal_keys['public_Y']} | {ticket_sig['formula_r']} | {ticket_sig['formula_k_inv']} | {ticket_sig['formula_s']}",
        },
        {
            "step": 5,
            "stage": "Airline ElGamal Signature Verification & Boarding",
            "actor": "Airline System / Boarding Gate",
            "ok": airline_check["valid"] and approved,
            "summary": (
                "All verification stages passed — passenger approved to board."
                if approved
                else "Boarding denied — one or more cryptographic checks failed."
            ),
            "math": airline_check["formula"],
        },
    ]

    return {
        "approved": approved,
        "rsa": {"keys": rsa_keys, "hash_H": h_passport, "signature_S": s_passport, "verification": rsa_check},
        "schnorr": {"commitment": comm, "challenge": chal, "response": resp, "verification": schnorr_check},
        "elgamal": {"keys": elgamal_keys, "signing": ticket_sig, "airline_verification": airline_check},
        "steps": steps,
    }


# =============================================================================
# Educational report builder (used by the "Steps" page of the web UI)
# =============================================================================
# This turns the real calculations above into a per-person, step-by-step report
# with every number. PRIVATE values (RSA p, q, phi(n), d; Schnorr secret x and
# nonce r; ElGamal private X and nonce k) are masked unless reveal_secrets=True,
# because the project rule is "never expose private keys in the user interface".
# Set EDU_REVEAL_SECRETS = True in server.py ONLY for a classroom walkthrough.
# =============================================================================

HIDDEN = "🔒 hidden (private)"


def _tamper_passport(passport_info: dict, n: int = EDU_RSA_N) -> tuple[dict, str]:
    """Return a modified copy of the passport whose hash really differs (mod n)."""
    original_h = compute_passport_hash_edu(passport_info, n) % n
    candidates = [
        ("expiry_date", "2035-06-20"), ("expiry_date", "2040-01-01"),
        ("nationality", "French"), ("nationality", "German"),
    ]
    for field, value in candidates:
        modified = dict(passport_info, **{field: value})
        if compute_passport_hash_edu(modified, n) % n != original_h:
            return modified, f"{field}: {passport_info.get(field)} -> {value}"
    raise RuntimeError("could not build a tampered passport")


def _tamper_ticket(ticket_info: dict, p: int = EDU_ELGAMAL_P, g: int = EDU_ELGAMAL_G) -> tuple[dict, str]:
    """Return a modified ticket whose g^H mod p really differs (so the check must fail)."""
    original = pow(g, compute_ticket_hash_edu(ticket_info, p), p)
    for seat in ("1A", "2B", "3C", "9F", "30A"):
        modified = dict(ticket_info, seat=seat)
        if pow(g, compute_ticket_hash_edu(modified, p), p) != original:
            return modified, f"seat: {ticket_info.get('seat')} -> {seat}"
    raise RuntimeError("could not build a tampered ticket")


def build_educational_report(
    passport_info: dict,
    secret_x: int,
    ticket_info: dict,
    mode: str = "valid",
    reveal_secrets: bool = False,
) -> dict:
    """Run the 5 cryptographic steps for ONE person and describe each with its numbers.

    mode: "valid" | "tampered_passport" | "tampered_ticket" | "impostor"
    """
    if mode not in ("valid", "tampered_passport", "tampered_ticket", "impostor"):
        raise ValueError("Unknown test mode.")

    def priv(value):  # mask a private number unless the classroom flag is on
        return value if reveal_secrets else HIDDEN

    stages: list[dict] = []
    blocked_reason = None

    # ---- STEP 1: Government signs the passport (RSA) ------------------------
    rsa_keys = generate_educational_rsa_keys()                      # p,q -> n, phi, d
    n, e = rsa_keys["n"], rsa_keys["e"]
    h_issued = compute_passport_hash_edu(passport_info, n)          # H of what the government issued
    signed = sign_passport_rsa_edu(h_issued, rsa_keys["d"], n)      # S = H^d mod n
    s_rsa = signed["S"]
    d_txt = rsa_keys["d"] if reveal_secrets else "d"
    stages.append({
        "number": 1, "title": "Government issues the passport (RSA signature)", "actor": "Government",
        "status": "ok",
        "message": f"Government signed the passport hash with its private key. Signature S = {s_rsa}.",
        "params": [
            {"label": "Full name", "value": passport_info["full_name"]},
            {"label": "Nationality", "value": passport_info["nationality"]},
            {"label": "Passport number", "value": passport_info["passport_number"]},
            {"label": "Expiry date", "value": passport_info["expiry_date"]},
            {"label": "Schnorr public key y", "value": passport_info["schnorr_public_y"]},
            {"label": "p , q", "value": f"{rsa_keys['p']} , {rsa_keys['q']}" if reveal_secrets else HIDDEN},
            {"label": "n = p × q", "value": n},
            {"label": "φ(n) = (p-1)(q-1)", "value": rsa_keys["phi_n"] if reveal_secrets else HIDDEN},
            {"label": "Public key (e, n)", "value": f"({e}, {n})"},
            {"label": "Private exponent d", "value": priv(rsa_keys["d"])},
            {"label": "Passport hash H", "value": h_issued},
            {"label": "Signature S", "value": s_rsa},
        ],
        "equations": [
            "Hash of the passport data:  H = " + str(h_issued),
            f"S = H^d mod n = {h_issued}^{d_txt} mod {n} = {s_rsa}",
        ],
    })

    # ---- STEP 2: Airport verifies the passport (RSA) ------------------------
    received = passport_info
    change_note = None
    if mode == "tampered_passport":
        received, change_note = _tamper_passport(passport_info, n)
    h_received = compute_passport_hash_edu(received, n)
    rsa_check = verify_passport_rsa_edu(received, s_rsa, e=e, n=n, override_hash_h=h_received)
    expiry_str = str(received.get("expiry_date") or "")
    try:
        is_expired = datetime.date.fromisoformat(expiry_str[:10]) < datetime.date.today()
    except ValueError:
        is_expired = False
    step2_ok = rsa_check["valid"] and not is_expired
    if not rsa_check["valid"]:
        step2_msg = (f"Passport REJECTED: H = {rsa_check['hash_H']} but H' = {rsa_check['recovered_H_prime']} — the data was modified.")
    elif is_expired:
        step2_msg = (f"Passport REJECTED: the signature is genuine (H = H' = {rsa_check['hash_H']}), "
                     f"but the passport EXPIRED on {expiry_str}.")
    else:
        step2_msg = f"Passport signature is VALID: H = {rsa_check['hash_H']} equals H' = {rsa_check['recovered_H_prime']}."
    stages.append({
        "number": 2, "title": "Airport verifies the passport (RSA verification)", "actor": "Airport",
        "status": "ok" if step2_ok else "fail",
        "message": step2_msg,
        "params": ([{"label": "Tampering injected", "value": change_note}] if change_note else []) + [
            {"label": "Government public key (e, n)", "value": f"({e}, {n})"},
            {"label": "Signature S received", "value": s_rsa},
            {"label": "H (hash of received data)", "value": rsa_check["hash_H"]},
            {"label": "H' (recovered from S)", "value": rsa_check["recovered_H_prime"]},
        ],
        "equations": [
            f"H' = S^e mod n = {s_rsa}^{e} mod {n} = {rsa_check['recovered_H_prime']}",
            f"Compare: H = {rsa_check['hash_H']}  vs  H' = {rsa_check['recovered_H_prime']}  →  "
            + ("match" if rsa_check["valid"] else "MISMATCH"),
            f"Expiry check: {expiry_str} vs today {datetime.date.today().isoformat()}  →  "
            + ("EXPIRED" if is_expired else "still valid"),
        ],
    })
    why_invalid = None
    if not rsa_check["valid"]:
        blocked_reason = "the airport rejected the passport signature"
    elif is_expired:
        blocked_reason = "the passport has expired"
        why_invalid = (f"{passport_info['full_name']}'s passport expired on {expiry_str}. The government's RSA signature "
                       f"is genuine, but an expired passport cannot be used to travel, so the airport rejects it and the "
                       f"remaining steps are never reached.")

    # ---- STEP 3: Schnorr zero-knowledge proof --------------------------------
    p, g, q = EDU_SCHNORR_P, EDU_SCHNORR_G, EDU_SCHNORR_Q
    if blocked_reason:
        stages.append(_skipped(3, "Schnorr zero-knowledge identity proof", "Passenger & Airport", blocked_reason))
    else:
        x = int(secret_x)
        comm = schnorr_commitment(x)                                 # y = g^x, t = g^r
        chal = schnorr_challenge()                                   # c
        prover_x = x
        if mode == "impostor":                                       # someone who does NOT know x
            prover_x = (x % (q - 1)) + 1
        resp = schnorr_response(comm["r"], chal["challenge_c"], prover_x)
        sv = schnorr_verify(comm["public_y"], comm["commitment_t"], chal["challenge_c"], resp["response_s"])
        c_, t_, s_, y_ = chal["challenge_c"], comm["commitment_t"], resp["response_s"], comm["public_y"]
        y_pow_c = pow(y_, c_, p)
        stages.append({
            "number": 3, "title": "Passenger proves identity ownership (Schnorr zero-knowledge proof)",
            "actor": "Passenger & Airport", "status": "ok" if sv["valid"] else "fail",
            "message": ("Identity proof ACCEPTED. The airport learned nothing about the secret x."
                        if sv["valid"] else
                        "Identity proof REJECTED: the prover does not know the secret behind y."
                        + (" (impostor test: wrong secret used)" if mode == "impostor" else "")),
            "params": [
                {"label": "Public parameters (p, g, q)", "value": f"({p}, {g}, {q})"},
                {"label": "Public key y = g^x mod p", "value": y_},
                {"label": "Secret x", "value": priv(x)},
                {"label": "Random r (kept by the passenger)", "value": priv(comm["r"])},
                {"label": "1. Commitment t (sent)", "value": t_},
                {"label": "2. Challenge c (from airport)", "value": c_},
                {"label": "3. Response s (sent)", "value": s_},
                {"label": "Never sent to the airport", "value": "x and r"},
            ],
            "equations": [
                f"y = g^x mod p = {g}^{x if reveal_secrets else 'x'} mod {p} = {y_}",
                f"1) t = g^r mod p = {g}^{comm['r'] if reveal_secrets else 'r'} mod {p} = {t_}",
                f"2) c = {c_}",
                f"3) s = (r + c × x) mod q = ({comm['r'] if reveal_secrets else 'r'} + {c_} × {prover_x if reveal_secrets else 'x'}) mod {q} = {s_}",
                f"4) Left side:  g^s mod p = {g}^{s_} mod {p} = {sv['lhs']}",
                f"   Right side: t × y^c mod p = {t_} × {y_}^{c_} mod {p} = {t_} × {y_pow_c} mod {p} = {sv['rhs']}",
                f"   {sv['lhs']} {'=' if sv['valid'] else '≠'} {sv['rhs']}  →  " + ("identity verified" if sv["valid"] else "REJECTED"),
            ],
        })
        if not sv["valid"]:
            blocked_reason = "the airport rejected the identity proof"

    # ---- STEP 4: Airport signs the ticket (ElGamal) --------------------------
    pe, ge = EDU_ELGAMAL_P, EDU_ELGAMAL_G
    eg_keys = generate_educational_elgamal_keys()
    if blocked_reason:
        stages.append(_skipped(4, "Airport signs the flight ticket (ElGamal)", "Airport", blocked_reason))
        stages.append(_skipped(5, "Airline verifies the airport's signature (ElGamal)", "Airline / Boarding gate", blocked_reason))
        sig = None
    else:
        sig = sign_ticket_elgamal_edu(ticket_info, private_x=eg_keys["private_X"])
        stages.append({
            "number": 4, "title": "Airport issues and signs the flight ticket (ElGamal signature)", "actor": "Airport",
            "status": "ok",
            "message": f"Ticket signed. Signature (r, s) = ({sig['r']}, {sig['s']}).",
            "params": [
                {"label": "Passenger", "value": ticket_info["passenger"]},
                {"label": "Passport number", "value": ticket_info["passport_number"]},
                {"label": "Flight / Destination / Seat",
                 "value": f"{ticket_info['flight_number']} / {ticket_info['destination']} / {ticket_info['seat']}"},
                {"label": "Public parameters (p, g)", "value": f"({pe}, {ge})"},
                {"label": "Airport public key Y = g^X mod p", "value": eg_keys["public_Y"]},
                {"label": "Airport private key X", "value": priv(eg_keys["private_X"])},
                {"label": "Ticket hash H", "value": sig["H"]},
                {"label": "Nonce k", "value": priv(sig["k"])},
                {"label": "r = g^k mod p", "value": sig["r"]},
                {"label": "k⁻¹ mod (p-1)", "value": priv(sig["k_inv"])},
                {"label": "s", "value": sig["s"]},
            ],
            "equations": [
                f"Y = g^X mod p = {ge}^{eg_keys['private_X'] if reveal_secrets else 'X'} mod {pe} = {eg_keys['public_Y']}",
                f"r = g^k mod p = {ge}^{sig['k'] if reveal_secrets else 'k'} mod {pe} = {sig['r']}",
                f"k⁻¹ mod {pe - 1} = {sig['k_inv'] if reveal_secrets else '(hidden)'}",
                f"s = (H − X × r) × k⁻¹ mod (p−1) = ({sig['H']} − {eg_keys['private_X'] if reveal_secrets else 'X'} × {sig['r']}) × "
                f"{sig['k_inv'] if reveal_secrets else 'k⁻¹'} mod {pe - 1} = {sig['s']}",
            ],
        })

        # ---- STEP 5: Airline verifies with the PUBLIC key only ----------------
        ticket_seen = ticket_info
        change_note = None
        if mode == "tampered_ticket":
            ticket_seen, change_note = _tamper_ticket(ticket_info, pe, ge)
        av = verify_ticket_elgamal_airline(ticket_seen, sig["r"], sig["s"], public_Y=eg_keys["public_Y"],
                                           p=pe, g=ge)
        stages.append({
            "number": 5, "title": "Airline system verifies the airport's signature (ElGamal verification)",
            "actor": "Airline / Boarding gate", "status": "ok" if av["valid"] else "fail",
            "message": (f"Ticket signature is VALID ({av['lhs']} = {av['rhs']})."
                        if av["valid"] else
                        f"Ticket REJECTED: {av['lhs']} ≠ {av['rhs']} — the ticket was modified or the signature is forged."),
            "params": ([{"label": "Tampering injected", "value": change_note}] if change_note else []) + [
                {"label": "Airport public key Y", "value": eg_keys["public_Y"]},
                {"label": "Signature (r, s)", "value": f"({sig['r']}, {sig['s']})"},
                {"label": "H (hash of received ticket)", "value": av["H"]},
                {"label": "Uses only", "value": "public key Y, p, g — never the private key"},
            ],
            "equations": [
                f"Left side:  g^H mod p = {ge}^{av['H']} mod {pe} = {av['lhs']}",
                f"Right side: Y^r × r^s mod p = {eg_keys['public_Y']}^{sig['r']} × {sig['r']}^{sig['s']} mod {pe}"
                f" = {av['y_pow_r']} × {av['r_pow_s']} mod {pe} = {av['rhs']}",
                f"{av['lhs']} {'=' if av['valid'] else '≠'} {av['rhs']}  →  " + ("ticket valid" if av["valid"] else "REJECTED"),
            ],
        })
        if not av["valid"]:
            blocked_reason = "the airline rejected the ticket signature"

    approved = all(s["status"] == "ok" for s in stages)
    stages.append({
        "number": 6, "title": "Final decision", "actor": "Boarding gate",
        "status": "ok" if approved else "fail",
        "message": (f"All verification stages passed — {passport_info['full_name']} is approved to board."
                    if approved else f"Boarding DENIED: {blocked_reason}."),
        "params": [], "equations": [],
    })
    if not approved and why_invalid is None:
        why_invalid = f"Boarding denied: {blocked_reason}."
    return {"approved": approved, "why_invalid": why_invalid, "mode": mode, "secrets_revealed": bool(reveal_secrets), "stages": stages}


def _skipped(number: int, title: str, actor: str, reason: str) -> dict:
    return {"number": number, "title": title, "actor": actor, "status": "skipped",
            "message": f"Not reached: {reason}.", "params": [], "equations": []}
