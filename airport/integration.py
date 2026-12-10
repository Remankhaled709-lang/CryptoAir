"""Member 3 Integration Layer: Adapters to Member 1 (Gov RSA), Member 2 (Schnorr ZKP), and Bookings."""
import datetime
import random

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


def check_expiry_status(expiry_date_str: str) -> dict:
    """Check whether a passport expiry date is valid or expired."""
    try:
        exp = datetime.date.fromisoformat(str(expiry_date_str))
        is_valid = exp >= datetime.date.today()
        return {
            "valid": is_valid,
            "expired": not is_valid,
            "expiry_date": expiry_date_str,
            "detail": f"Valid until {expiry_date_str}" if is_valid else f"Expired on {expiry_date_str}",
        }
    except ValueError:
        return {
            "valid": False,
            "expired": False,
            "expiry_date": expiry_date_str,
            "detail": "Invalid expiry date format (YYYY-MM-DD)",
        }


def verify_gov_passport_adapter(passport_record: dict | None, force_invalid: bool = False) -> dict:
    """Consume Member 1's existing RSA-PSS verification interface without modifying Member 1."""
    if force_invalid:
        return {
            "valid": False,
            "revoked": False,
            "expired": False,
            "signature_valid": False,
            "hash_valid": False,
            "status_label": "INVALID_SIGNATURE",
            "detail": "RSA-PSS verification failed (tampered or forged passport).",
        }

    if not passport_record:
        return {
            "valid": False,
            "revoked": False,
            "expired": False,
            "signature_valid": False,
            "hash_valid": False,
            "status_label": "NOT_FOUND",
            "detail": "No signed passport record found in registry.",
        }

    revoked = passport_record.get("status") == "Revoked"
    exp_info = check_expiry_status(passport_record.get("expiry_date", ""))
    envelope = passport_record.get("envelope")

    sig_res = {"valid": False, "hash_valid": False, "signature_valid": False, "message": "Missing envelope"}
    key_id_used = envelope.get("key_id") if isinstance(envelope, dict) else None

    if isinstance(envelope, dict):
        if key_id_used and public_key_by_id(key_id_used) is not None:
            sig_res = verify_signed_passport(envelope, public_key_by_id(key_id_used))
        else:
            for kid, _, pub in all_public_keys():
                attempt = verify_signed_passport(envelope, pub)
                if attempt["valid"]:
                    sig_res = attempt
                    key_id_used = kid
                    break
            else:
                sig_res = attempt if "attempt" in locals() else sig_res

    passed = bool(sig_res["valid"] and exp_info["valid"] and not revoked)
    if revoked:
        status_label = "REVOKED"
        detail = f"Passport {passport_record.get('passport_number')} is REVOKED by Government Authority."
    elif exp_info["expired"]:
        status_label = "EXPIRED"
        detail = exp_info["detail"]
    elif not sig_res["valid"]:
        status_label = "INVALID_SIGNATURE"
        detail = sig_res["message"]
    else:
        status_label = "VERIFIED"
        detail = f"RSA-PSS valid (Key {key_id_used or 'CA'}) • {exp_info['detail']}"

    return {
        "valid": passed,
        "revoked": revoked,
        "expired": exp_info["expired"],
        "signature_valid": bool(sig_res["signature_valid"]),
        "hash_valid": bool(sig_res["hash_valid"]),
        "key_id": key_id_used,
        "status_label": status_label,
        "detail": detail,
    }


def verify_citizen_schnorr_adapter(
    public_y: int,
    secret_x: int | None = None,
    simulate_invalid: bool = False,
    p: int = DEFAULT_P,
    q: int = DEFAULT_Q,
    g: int = DEFAULT_G,
) -> dict:
    """Consume Member 2's existing Schnorr ZKP interface without exposing secret_x to frontend."""
    actual_x = int(secret_x) if secret_x is not None else 6
    used_x = ((actual_x % (q - 1)) + 1) if simulate_invalid else actual_x
    if simulate_invalid and used_x == actual_x:
        used_x = (actual_x % (q - 2)) + 1

    r, t = generate_commitment()
    c = random.randint(1, q - 1)
    s = calculate_response(used_x, r, c)
    valid = bool(verify_proof(int(public_y), t, c, s))
    lhs = pow(g, s, p)
    rhs = (t * pow(int(public_y), c, p)) % p

    return {
        "valid": valid,
        "status_label": "VERIFIED" if valid else "FAILED",
        "detail": (
            "Schnorr ZKP verified (g^s mod p == t * y^c mod p)"
            if valid
            else "Schnorr ZKP verification failed (g^s mod p != t * y^c mod p)"
        ),
        "proof": {
            "p": p,
            "q": q,
            "g": g,
            "public_y": int(public_y),
            "commitment_t": t,
            "challenge_c": c,
            "response_s": s,
            "lhs": lhs,
            "rhs": rhs,
        },
    }


def adapt_booking_to_clearance_context(booking: dict | None, fallback: dict | None = None) -> dict:
    """Normalize an existing booking record into Member 3's clearance flight/booking context."""
    fb = fallback or {}
    if not booking:
        return {
            "booking_ref": fb.get("booking_ref", "UNLINKED-BOOKING"),
            "user_email": fb.get("user_email", ""),
            "passenger_name": fb.get("passenger_name", ""),
            "flight_number": fb.get("flight_number", "MS 777"),
            "origin": fb.get("origin", "Cairo"),
            "destination": fb.get("destination", "London"),
            "departure_date": fb.get("departure_date", "2026-12-20"),
            "clearance_status": "PENDING_CLEARANCE",
        }
    return {
        "booking_ref": booking.get("ref", fb.get("booking_ref", "")),
        "user_email": booking.get("user_email", fb.get("user_email", "")),
        "passenger_name": booking.get("passenger_name", fb.get("passenger_name", "")),
        "flight_number": booking.get("flight_id", fb.get("flight_number", "MS 777")),
        "origin": booking.get("from_city", fb.get("origin", "Cairo")),
        "destination": booking.get("to_city", fb.get("destination", "London")),
        "departure_date": booking.get("depart_date", fb.get("departure_date", "2026-12-20")),
        "clearance_status": "PENDING_CLEARANCE",
    }