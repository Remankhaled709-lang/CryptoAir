"""Passport canonicalization, hashing, signing and verification."""
import base64
import hashlib
import json
from datetime import date
from .rsa import sign_bytes, verify_bytes

REQUIRED_FIELDS = (
    "full_name", "nationality", "passport_number", "date_of_birth",
    "issue_date", "expiry_date", "issuer_id", "holder_public_key",
)

def canonical_json(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")

def validate_passport(passport: dict):
    missing = [field for field in REQUIRED_FIELDS if not str(passport.get(field, "")).strip()]
    if missing:
        raise ValueError("Missing required fields: " + ", ".join(missing))
    try:
        dob = date.fromisoformat(passport["date_of_birth"])
        issued = date.fromisoformat(passport["issue_date"])
        expiry = date.fromisoformat(passport["expiry_date"])
    except (TypeError, ValueError):
        raise ValueError("Dates must use YYYY-MM-DD format.")
    if expiry <= issued:
        raise ValueError("Expiry date must be after issue date.")
    if dob >= issued:
        raise ValueError("Date of birth must be before the issue date.")

def create_signed_passport(passport: dict, private_key, key_id: str = None) -> dict:
    validate_passport(passport)
    payload = canonical_json(passport)
    digest = hashlib.sha256(payload).hexdigest()
    signature = sign_bytes(private_key, payload)
    envelope = {
        "passport": passport,
        "hash_algorithm": "SHA-256",
        "signature_algorithm": "RSA-PSS-SHA256",
        "passport_sha256": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    if key_id:
        envelope["key_id"] = key_id
    return envelope

def verify_signed_passport(envelope: dict, public_key) -> dict:
    try:
        passport = envelope["passport"]
        validate_passport(passport)
        payload = canonical_json(passport)
        digest = hashlib.sha256(payload).hexdigest()
        digest_ok = digest == envelope["passport_sha256"]
        signature = base64.b64decode(envelope["signature"], validate=True)
        signature_ok = verify_bytes(public_key, payload, signature)
        return {
            "valid": bool(digest_ok and signature_ok),
            "hash_valid": bool(digest_ok),
            "signature_valid": bool(signature_ok),
            "message": "Passport signature and integrity are valid."
                       if digest_ok and signature_ok
                       else "Verification failed: data was changed or signature is invalid.",
        }
    except (KeyError, TypeError, ValueError, base64.binascii.Error) as exc:
        return {"valid": False, "hash_valid": False, "signature_valid": False,
                "message": f"Invalid passport file: {exc}"}

def export_json(envelope: dict) -> str:
    return json.dumps(envelope, indent=2, ensure_ascii=False)
