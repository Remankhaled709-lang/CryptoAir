"""Member 3: Airport Verification Coordinator linking Member 1 (RSA-PSS) + Member 2 (Schnorr) + ElGamal."""
import datetime
import json as _json
import secrets
import time
from dataclasses import dataclass

from airport.elgamal_signature import (
    ElGamalKeyPair,
    generate_elgamal_keys,
    sign_boarding_pass,
    sign_challenge,
    verify_boarding_pass,
    verify_elgamal_signature,
)
from citizen.zero_knowledge import (
    G as DEFAULT_G,
    P as DEFAULT_P,
    Q as DEFAULT_Q,
    calculate_response,
    generate_commitment,
    verify_proof,
)
from government.passport import verify_signed_passport
from government.store import all_public_keys, public_key_by_id


def _run_schnorr_check(y: int, t: int, c: int, s: int, p: int, g: int) -> dict:
    lhs = pow(g, s, p)
    rhs = (t * pow(y, c, p)) % p
    valid = bool(verify_proof(y, t, c, s))
    return {
        "valid": valid,
        "lhs": lhs,
        "rhs": rhs,
        "message": (
            "Schnorr ZKP verified (g^s mod p == t * y^c mod p)"
            if valid
            else "Schnorr ZKP verification failed (g^s mod p != t * y^c mod p)"
        ),
    }


@dataclass
class VerificationSession:
    session_id: str
    terminal_id: str
    passport_number: str
    commitment_t: int
    challenge_c: int
    created_at: float
    expires_at: float
    payload: dict
    elgamal_signature: dict
    status: str = "ACTIVE"
    response_s: int | None = None


def check_passport_expiry(expiry_date_str: str) -> tuple[bool, str]:
    try:
        exp = datetime.date.fromisoformat(expiry_date_str)
        if exp < datetime.date.today():
            return False, f"Expired on {expiry_date_str}"
        return True, f"Valid until {expiry_date_str}"
    except ValueError:
        return False, "Invalid expiry date format (expected YYYY-MM-DD)"


def verify_government_rsa_envelope(envelope: dict | None, force_invalid: bool = False) -> tuple[bool, str]:
    """Verify a real Member 1 RSA-PSS signed passport envelope against Government public keys."""
    if force_invalid:
        return False, "Government RSA-PSS signature invalid (forged or tampered passport data)"
    if not envelope:
        return False, "No Government RSA-signed passport found in registry for this passport number"

    kid = envelope.get("key_id")
    if kid:
        pub = public_key_by_id(kid)
        if pub is not None:
            res = verify_signed_passport(envelope, pub)
            return res["valid"], (
                f"Government RSA-PSS-SHA256 verified (Key ID: {kid})"
                if res["valid"]
                else res["message"]
            )

    for k_id, _, pub in all_public_keys():
        res = verify_signed_passport(envelope, pub)
        if res["valid"]:
            return True, f"Government RSA-PSS-SHA256 verified (Key ID: {k_id})"
    return False, "Government RSA-PSS signature verification failed against all trusted keys"


def check_submitted_matches_gov_record(submitted: dict, gov_envelope: dict | None) -> tuple[bool, str]:
    """Compare submitted passport fields against the Government-signed passport record."""
    if not gov_envelope or not isinstance(gov_envelope.get("passport"), dict):
        return False, "Passport not found in Government records"
    gov_p = gov_envelope["passport"]
    mismatches = []
    if str(submitted.get("name", "")).strip().lower() != str(gov_p.get("full_name", "")).strip().lower():
        mismatches.append("Full Name")
    if str(submitted.get("nationality", "")).strip().lower() != str(gov_p.get("nationality", "")).strip().lower():
        mismatches.append("Nationality")
    if str(submitted.get("passport_number", "")).strip().upper() != str(gov_p.get("passport_number", "")).strip().upper():
        mismatches.append("Passport Number")
    if str(submitted.get("expiry_date", "")).strip() != str(gov_p.get("expiry_date", "")).strip():
        mismatches.append("Expiry Date")
    if mismatches:
        return False, f"Modified passport information detected ({', '.join(mismatches)} mismatch)"
    return True, "Submitted details match Government-signed passport record"


class AirportVerifier:
    def __init__(self, terminal_id: str, keypair: ElGamalKeyPair, ttl_seconds: int = 60):
        self.terminal_id = terminal_id
        self.keypair = keypair
        self.ttl_seconds = ttl_seconds
        self.sessions: dict[str, VerificationSession] = {}

    def regenerate_keys(self, bits: int = 48) -> ElGamalKeyPair:
        self.keypair = generate_elgamal_keys(bits=bits)
        return self.keypair

    def issue_signed_challenge(
        self,
        passport_number: str,
        commitment_t: int,
        schnorr_q: int = DEFAULT_Q,
        signing_keypair: ElGamalKeyPair | None = None,
        ttl_override: int | None = None,
    ) -> VerificationSession:
        session_id = secrets.token_hex(8)
        challenge_c = secrets.randbelow(schnorr_q - 1) + 1
        now = time.time()
        ttl = self.ttl_seconds if ttl_override is None else ttl_override
        expires_at = now + ttl

        payload = {
            "terminal_id": self.terminal_id,
            "passport_number": passport_number,
            "commitment_t": str(commitment_t),
            "challenge_c": str(challenge_c),
            "session_id": session_id,
            "expires_at": int(expires_at),
        }

        signer = signing_keypair if signing_keypair is not None else self.keypair
        signature = sign_challenge(payload, signer)

        session = VerificationSession(
            session_id=session_id,
            terminal_id=self.terminal_id,
            passport_number=passport_number,
            commitment_t=commitment_t,
            challenge_c=challenge_c,
            created_at=now,
            expires_at=expires_at,
            payload=payload,
            elgamal_signature=signature,
        )
        self.sessions[session_id] = session
        return session

    def run_full_protocol(
        self,
        passenger: dict,
        gov_envelope: dict | None = None,
        gov_status: str = "Active",
        holder_secret_x: int = 6,
        holder_public_y: int = 18,
        scenario_label: str = "Passenger e-Gate Check-In",
        force_rsa_invalid: bool = False,
        wrong_secret_key: bool = False,
        fake_terminal: bool = False,
        expired_session: bool = False,
        reused_key: bool = False,
    ) -> dict:
        """Execute full 4-party protocol: Gov RSA-PSS + Expiry + Airport ElGamal + Citizen Schnorr ZKP."""
        p, q, g = DEFAULT_P, DEFAULT_Q, DEFAULT_G
        used_x = ((holder_secret_x % (q - 1)) + 1) if wrong_secret_key else holder_secret_x
        if wrong_secret_key and used_x == holder_secret_x:
            used_x = (holder_secret_x % (q - 2)) + 1

        rsa_ok, rsa_msg = verify_government_rsa_envelope(gov_envelope, force_invalid=force_rsa_invalid)
        revoked = (gov_status == "Revoked")
        data_match_ok, data_match_msg = check_submitted_matches_gov_record(passenger, gov_envelope)
        if revoked:
            rsa_ok = False
            rsa_msg = "Passport REVOKED by Government Issuing Authority"
        elif rsa_ok and not data_match_ok:
            rsa_ok = False
            rsa_msg = data_match_msg
        exp_ok, exp_msg = check_passport_expiry(passenger.get("expiry_date", ""))

        r, t = generate_commitment()
        signing_keys = generate_elgamal_keys(bits=48) if fake_terminal else self.keypair
        ttl_override = -5 if expired_session else None

        sess = self.issue_signed_challenge(
            passport_number=passenger["passport_number"],
            commitment_t=t,
            schnorr_q=q,
            signing_keypair=signing_keys,
            ttl_override=ttl_override,
        )
        eg_check = verify_elgamal_signature(sess.payload, sess.elgamal_signature, self.keypair.public_key)
        eg_ok = eg_check["valid"]

        zkp_lhs = None
        zkp_rhs = None
        s_resp = 0

        if reused_key:
            sess.status = "CONSUMED"
            sess_ok = False
            sess_msg = "Already-Used Key / Replay Blocked: This passport key was already consumed at the gate."
            zkp_ok = False
            zkp_msg = "Rejected — reused cryptographic key/session is not allowed."
        elif not eg_ok:
            sess_ok = False
            sess_msg = "Citizen rejected untrusted terminal signature and aborted."
            zkp_ok = False
            zkp_msg = "Aborted — citizen refused to answer untrusted terminal."
        elif time.time() > sess.expires_at:
            sess.status = "EXPIRED"
            sess_ok = False
            sess_msg = "Challenge TTL window expired before response arrived."
            s_resp = calculate_response(used_x, r, sess.challenge_c)
            zkp_ok = False
            zkp_msg = "Rejected — expired session."
        else:
            sess.status = "CONSUMED"
            sess_ok = True
            sess_msg = f"Fresh session {sess.session_id[:8]} validated & marked CONSUMED."
            s_resp = calculate_response(used_x, r, sess.challenge_c)
            sess.response_s = s_resp
            zkp_res = _run_schnorr_check(holder_public_y, t, sess.challenge_c, s_resp, p, g)
            zkp_ok = zkp_res["valid"]
            zkp_msg = zkp_res["message"]
            zkp_lhs = zkp_res["lhs"]
            zkp_rhs = zkp_res["rhs"]

        granted = bool(rsa_ok and exp_ok and eg_ok and sess_ok and zkp_ok)

        if granted:
            reason_summary = "All 5 cryptographic & validity checks passed"
            reason_detail = (
                f"Accepted: Government RSA-PSS signature verified, passport valid until "
                f"{passenger.get('expiry_date')}, Airport ElGamal signature verified, single-use "
                f"session consumed, and citizen proved private key ownership via Schnorr ZKP."
            )
        else:
            reasons = []
            if reused_key:
                reasons.append("Already-used cryptographic key / replay attempt detected")
            if not exp_ok:
                reasons.append(f"Passport is expired ({passenger.get('expiry_date')})")
            if revoked:
                reasons.append("Passport has been REVOKED by Government Authority")
            elif not rsa_ok:
                reasons.append(rsa_msg)
            if not eg_ok:
                reasons.append("Airport ElGamal signature failed (Fake/Untrusted terminal detected)")
            if not sess_ok and eg_ok and not reused_key:
                reasons.append(sess_msg)
            if not zkp_ok and sess_ok and eg_ok and not reused_key:
                reasons.append("Schnorr Zero-Knowledge Proof failed (impostor without matching private key)")
            reason_summary = reasons[0] if reasons else "Security check failed"
            reason_detail = f"Rejected because: {' • '.join(reasons)}."

        boarding_pass = None
        if granted:
            bp_id = "BP-" + secrets.token_hex(5).upper()
            issued_at = time.strftime("%Y-%m-%d %H:%M:%S")
            bp_data = {
                "boarding_pass_id": bp_id,
                "booking_ref": passenger.get("booking_ref") or f"GATE-{sess.session_id[:6].upper()}",
                "passenger_name": passenger["name"],
                "passport_number": passenger["passport_number"],
                "flight_number": passenger.get("flight", "MS 777"),
                "origin": passenger.get("origin", "Cairo (CAI)"),
                "destination": passenger.get("destination", "London (LHR)"),
                "departure_date": passenger.get("departure_date", time.strftime("%Y-%m-%d")),
                "clearance_status": "APPROVED",
                "issued_at": issued_at,
            }
            sig_bundle = sign_boarding_pass(bp_data, self.keypair)
            bp_verify = verify_boarding_pass(bp_data, sig_bundle, self.keypair.public_key)
            qr_payload = _json.dumps({
                "bp_id": bp_id,
                "passport": passenger["passport_number"],
                "flight": bp_data["flight_number"],
                "status": "APPROVED",
                "R": sig_bundle["R"],
                "S": sig_bundle["S"],
            }, separators=(",", ":"))
            boarding_pass = {
                **bp_data,
                "signature": sig_bundle,
                "elgamal_verified": bool(bp_verify["valid"]),
                "qr_payload": qr_payload,
                "status": "ISSUED",
            }

        return {
            "id": secrets.token_hex(8),
            "boarding_pass": boarding_pass,
            "time": time.strftime("%I:%M:%S %p"),
            "scenario": scenario_label,
            "passenger": {
                "name": passenger["name"],
                "nationality": passenger.get("nationality", "Egyptian"),
                "passport_number": passenger["passport_number"],
                "expiry_date": passenger["expiry_date"],
                "flight": passenger.get("flight", "MS 777"),
                "destination": passenger.get("destination", "London (LHR)"),
            },
            "sessionId": sess.session_id,
            "granted": granted,
            "reasonSummary": reason_summary,
            "reasonDetail": reason_detail,
            "checks": [
                {"label": "Government RSA-PSS", "detail": rsa_msg, "ok": rsa_ok},
                {"label": "Passport Expiry", "detail": exp_msg, "ok": exp_ok},
                {"label": "Airport ElGamal Auth", "detail": eg_check["reason"], "ok": eg_ok},
                {"label": "Single-Use Session", "detail": sess_msg, "ok": sess_ok},
                {"label": "Citizen Schnorr ZKP", "detail": zkp_msg, "ok": zkp_ok},
            ],
            "math": {
                "sigR": str(sess.elgamal_signature["R"]),
                "sigS": str(sess.elgamal_signature["S"]),
                "egLhs": str(eg_check["lhs"]) if eg_check["lhs"] is not None else "N/A",
                "egRhs": str(eg_check["rhs"]) if eg_check["rhs"] is not None else "N/A",
                "schnorrP": str(p),
                "schnorrQ": str(q),
                "schnorrG": str(g),
                "holderY": str(holder_public_y),
                "commitT": str(t),
                "challengeC": str(sess.challenge_c),
                "responseS": str(s_resp),
                "zkpLhs": str(zkp_lhs) if zkp_lhs is not None else "N/A",
                "zkpRhs": str(zkp_rhs) if zkp_rhs is not None else "N/A",
            },
        }