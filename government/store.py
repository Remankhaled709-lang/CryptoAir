"""Local persistence for the issuer: signing key and passport registry (demo only)."""
import json
import os
from datetime import datetime
from cryptography.hazmat.primitives import hashes, serialization
from .rsa import generate_rsa_key_pair

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
KEY_FILE = os.path.join(DATA_DIR, "issuer_key.pem")
REGISTRY_FILE = os.path.join(DATA_DIR, "registry.json")
KEYS_FILE = os.path.join(DATA_DIR, "keys.json")


def _ensure_dir():
    os.makedirs(DATA_DIR, exist_ok=True)


def _write_private(private):
    pem = private.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    with open(KEY_FILE, "wb") as f:
        f.write(pem)
    try:
        os.chmod(KEY_FILE, 0o600)
    except OSError:
        pass


def _public_pem_text(public) -> str:
    return public.public_bytes(serialization.Encoding.PEM,
                               serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def load_key_history() -> list:
    if not os.path.exists(KEYS_FILE):
        return []
    try:
        with open(KEYS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def _save_key_history(history: list):
    _ensure_dir()
    with open(KEYS_FILE, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)


def load_or_create_keys(rotate: bool = False):
    """Return (private, public) of the ACTIVE key.

    Rotating retires the current key: its public key stays on record so older
    passports still verify, but its private key is deleted so it can never sign again.
    """
    _ensure_dir()
    history = load_key_history()
    private = None
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            private = serialization.load_pem_private_key(f.read(), password=None)
        # Existing install without a key history: record the current key.
        if not any(k["key_id"] == key_id(private.public_key()) for k in history):
            created = datetime.fromtimestamp(os.path.getmtime(KEY_FILE)).strftime("%Y-%m-%d %H:%M")
            history.append({"key_id": key_id(private.public_key()), "created": created,
                            "status": "Active", "public_pem": _public_pem_text(private.public_key())})
            _save_key_history(history)
    if private is not None:
        # Exactly one key is ever active: the one whose private key is on disk.
        active_id = key_id(private.public_key())
        changed = False
        for k in history:
            wanted = "Active" if k["key_id"] == active_id else "Retired"
            if k["status"] != wanted:
                k["status"] = wanted
                changed = True
        if changed:
            _save_key_history(history)
    if private is not None and not rotate:
        return private, private.public_key()
    if private is not None and rotate:
        old_id = key_id(private.public_key())
        for k in history:
            if k["key_id"] == old_id:
                k["status"] = "Retired"
                k["retired"] = now_stamp()
    private, public = generate_rsa_key_pair()
    _write_private(private)
    history.append({"key_id": key_id(public), "created": now_stamp(),
                    "status": "Active", "public_pem": _public_pem_text(public)})
    _save_key_history(history)
    return private, public


def public_key_by_id(wanted_id: str):
    for k in load_key_history():
        if k["key_id"] == wanted_id:
            return serialization.load_pem_public_key(k["public_pem"].encode("ascii"))
    return None


def all_public_keys() -> list:
    """List of (key_id, status, public_key) for every key on record."""
    return [(k["key_id"], k["status"], serialization.load_pem_public_key(k["public_pem"].encode("ascii")))
            for k in load_key_history()]


def key_id(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashes.Hash(hashes.SHA256())
    h.update(der)
    return h.finalize().hex()[:16].upper()


def load_registry() -> list:
    if not os.path.exists(REGISTRY_FILE):
        return []
    try:
        with open(REGISTRY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return []


def save_registry(records: list):
    _ensure_dir()
    with open(REGISTRY_FILE, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2, ensure_ascii=False)


def now_stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M")
