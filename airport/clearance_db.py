"""Member 3 Database Layer: Clearance Requests, Travel Documents, Officer Reviews, Boarding Passes & Audit Logs."""
import base64
import json
import os
import secrets
import sqlite3
import time

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cryptopassport.db")
DOCS_STORAGE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "clearance_docs")

ALLOWED_DOC_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".webp"}
MAX_DOC_BYTES = 5 * 1024 * 1024  # 5 MB


def _conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_clearance_db():
    """Create Member 3 tables without altering tables owned by other modules."""
    os.makedirs(DOCS_STORAGE_DIR, exist_ok=True)
    c = _conn()
    cur = c.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS clearance_requests (
            request_id TEXT PRIMARY KEY,
            booking_ref TEXT NOT NULL,
            user_email TEXT NOT NULL,
            passenger_name TEXT NOT NULL,
            passport_number TEXT NOT NULL,
            flight_number TEXT NOT NULL,
            origin TEXT NOT NULL,
            destination TEXT NOT NULL,
            departure_date TEXT NOT NULL,
            rsa_valid INTEGER NOT NULL,
            rsa_status TEXT NOT NULL,
            rsa_detail TEXT NOT NULL,
            schnorr_valid INTEGER NOT NULL,
            schnorr_status TEXT NOT NULL,
            schnorr_detail TEXT NOT NULL,
            clearance_status TEXT NOT NULL CHECK(
                clearance_status IN ('PENDING', 'ADDITIONAL_DOCS_REQUIRED', 'APPROVED', 'REJECTED')
            ),
            officer_notes TEXT,
            updated_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS travel_documents (
            doc_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            booking_ref TEXT NOT NULL,
            user_email TEXT NOT NULL,
            doc_type TEXT NOT NULL,
            file_name TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            stored_path TEXT NOT NULL,
            review_status TEXT NOT NULL CHECK(
                review_status IN ('Pending', 'Approved', 'Rejected', 'Additional Documents Required')
            ),
            reviewer_notes TEXT,
            uploaded_at TEXT NOT NULL,
            reviewed_at TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS officer_reviews (
            review_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            officer_email TEXT NOT NULL,
            decision TEXT NOT NULL CHECK(decision IN ('APPROVE', 'REJECT', 'REQUEST_DOCS')),
            notes TEXT NOT NULL,
            reviewed_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS boarding_passes (
            boarding_pass_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            booking_ref TEXT NOT NULL,
            user_email TEXT NOT NULL,
            passenger_name TEXT NOT NULL,
            passport_number TEXT NOT NULL,
            flight_number TEXT NOT NULL,
            origin TEXT NOT NULL,
            destination TEXT NOT NULL,
            departure_date TEXT NOT NULL,
            clearance_status TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            signature_json TEXT NOT NULL,
            qr_payload TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ISSUED' CHECK(status IN ('ISSUED', 'USED', 'REVOKED')),
            used_at TEXT,
            revoked_at TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS boarding_pass_verifications (
            verification_id TEXT PRIMARY KEY,
            boarding_pass_id TEXT NOT NULL,
            verified_by TEXT NOT NULL,
            valid INTEGER NOT NULL,
            reason TEXT NOT NULL,
            verified_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS airport_audit_logs (
            log_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL,
            target_id TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    c.commit()
    c.close()


def log_airport_event(event_type: str, actor: str, target_id: str, details: str):
    c = _conn()
    c.execute(
        "INSERT INTO airport_audit_logs (log_id, event_type, actor, target_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (secrets.token_hex(6), event_type, actor, target_id, details, time.strftime("%Y-%m-%d %H:%M:%S")),
    )
    c.commit()
    c.close()


def list_airport_audit_logs(limit: int = 50):
    c = _conn()
    rows = c.execute("SELECT * FROM airport_audit_logs ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
    c.close()
    return [dict(r) for r in rows]


def save_clearance_request(req_obj: dict):
    c = _conn()
    c.execute("""
        INSERT OR REPLACE INTO clearance_requests (
            request_id, booking_ref, user_email, passenger_name, passport_number,
            flight_number, origin, destination, departure_date,
            rsa_valid, rsa_status, rsa_detail, schnorr_valid, schnorr_status, schnorr_detail,
            clearance_status, officer_notes, updated_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        req_obj["request_id"], req_obj["booking_ref"], req_obj["user_email"],
        req_obj["passenger_name"], req_obj["passport_number"], req_obj["flight_number"],
        req_obj["origin"], req_obj["destination"], req_obj["departure_date"],
        1 if req_obj["rsa_valid"] else 0, req_obj["rsa_status"], req_obj["rsa_detail"],
        1 if req_obj["schnorr_valid"] else 0, req_obj["schnorr_status"], req_obj["schnorr_detail"],
        req_obj["clearance_status"], req_obj.get("officer_notes", ""),
        req_obj["updated_at"], req_obj["created_at"],
    ))
    c.commit()
    c.close()


def update_clearance_status(request_id: str, status: str, notes: str = ""):
    c = _conn()
    c.execute(
        "UPDATE clearance_requests SET clearance_status = ?, officer_notes = ?, updated_at = ? WHERE request_id = ?",
        (status, notes, time.strftime("%Y-%m-%d %H:%M:%S"), request_id),
    )
    c.commit()
    c.close()


def get_clearance_request(request_id: str):
    c = _conn()
    row = c.execute("SELECT * FROM clearance_requests WHERE request_id = ?", (request_id,)).fetchone()
    c.close()
    return dict(row) if row else None


def get_clearance_by_booking(booking_ref: str):
    c = _conn()
    row = c.execute(
        "SELECT * FROM clearance_requests WHERE UPPER(booking_ref) = UPPER(?) ORDER BY rowid DESC LIMIT 1",
        (booking_ref.strip(),),
    ).fetchone()
    c.close()
    return dict(row) if row else None


def list_clearance_requests(user_email: str | None = None):
    c = _conn()
    if user_email:
        rows = c.execute(
            "SELECT * FROM clearance_requests WHERE LOWER(user_email) = LOWER(?) ORDER BY rowid DESC",
            (user_email.strip(),),
        ).fetchall()
    else:
        rows = c.execute("SELECT * FROM clearance_requests ORDER BY rowid DESC").fetchall()
    c.close()
    return [dict(r) for r in rows]


def validate_and_store_document(
    request_id: str,
    booking_ref: str,
    user_email: str,
    doc_type: str,
    file_name: str,
    content_base64: str,
):
    """Validate PDF/image extension & size (<=5MB), store securely on disk, and record in SQLite."""
    clean_name = os.path.basename(file_name or "document.pdf")
    _, ext = os.path.splitext(clean_name.lower())
    if ext not in ALLOWED_DOC_EXTENSIONS:
        return None, f"Unsupported file type '{ext}'. Allowed: PDF, PNG, JPG, JPEG, WEBP."

    try:
        raw_bytes = base64.b64decode(content_base64, validate=True)
    except Exception:
        return None, "Invalid base64 document payload."

    if len(raw_bytes) == 0:
        return None, "Uploaded file is empty."
    if len(raw_bytes) > MAX_DOC_BYTES:
        return None, f"File exceeds maximum allowed size of {MAX_DOC_BYTES // (1024*1024)} MB."

    os.makedirs(DOCS_STORAGE_DIR, exist_ok=True)
    doc_id = "DOC-" + secrets.token_hex(5).upper()
    safe_disk_name = f"{doc_id}{ext}"
    stored_path = os.path.join(DOCS_STORAGE_DIR, safe_disk_name)
    with open(stored_path, "wb") as f:
        f.write(raw_bytes)

    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    doc_rec = {
        "doc_id": doc_id,
        "request_id": request_id,
        "booking_ref": booking_ref.upper(),
        "user_email": user_email.lower(),
        "doc_type": doc_type.strip() or "Travel Document",
        "file_name": clean_name,
        "file_size": len(raw_bytes),
        "stored_path": safe_disk_name,
        "review_status": "Pending",
        "reviewer_notes": "",
        "uploaded_at": now_str,
        "reviewed_at": None,
    }

    c = _conn()
    c.execute("""
        INSERT INTO travel_documents (
            doc_id, request_id, booking_ref, user_email, doc_type, file_name,
            file_size, stored_path, review_status, reviewer_notes, uploaded_at, reviewed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, tuple(doc_rec.values()))
    c.commit()
    c.close()
    return doc_rec, None


def list_documents_for_request(request_id: str):
    c = _conn()
    rows = c.execute("SELECT * FROM travel_documents WHERE request_id = ? ORDER BY rowid DESC", (request_id,)).fetchall()
    c.close()
    return [dict(r) for r in rows]


def get_document(doc_id: str):
    c = _conn()
    row = c.execute("SELECT * FROM travel_documents WHERE doc_id = ?", (doc_id,)).fetchone()
    c.close()
    return dict(row) if row else None


def review_document(doc_id: str, status: str, notes: str = ""):
    allowed = {"Pending", "Approved", "Rejected", "Additional Documents Required"}
    if status not in allowed:
        return None, "Invalid document review status."
    reviewed_at = time.strftime("%Y-%m-%d %H:%M:%S")
    c = _conn()
    row = c.execute("SELECT * FROM travel_documents WHERE doc_id = ?", (doc_id,)).fetchone()
    if not row:
        c.close()
        return None, "Document not found."
    c.execute(
        "UPDATE travel_documents SET review_status = ?, reviewer_notes = ?, reviewed_at = ? WHERE doc_id = ?",
        (status, notes, reviewed_at, doc_id),
    )
    c.commit()
    updated = dict(c.execute("SELECT * FROM travel_documents WHERE doc_id = ?", (doc_id,)).fetchone())
    c.close()
    return updated, None


def save_officer_review(request_id: str, officer_email: str, decision: str, notes: str):
    rev = {
        "review_id": "REV-" + secrets.token_hex(5).upper(),
        "request_id": request_id,
        "officer_email": officer_email,
        "decision": decision,
        "notes": notes,
        "reviewed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    c = _conn()
    c.execute(
        "INSERT INTO officer_reviews (review_id, request_id, officer_email, decision, notes, reviewed_at) VALUES (?, ?, ?, ?, ?, ?)",
        tuple(rev.values()),
    )
    c.commit()
    c.close()
    return rev


def save_signed_boarding_pass(bp_record: dict):
    c = _conn()
    c.execute("""
        INSERT OR REPLACE INTO boarding_passes (
            boarding_pass_id, request_id, booking_ref, user_email, passenger_name,
            passport_number, flight_number, origin, destination, departure_date,
            clearance_status, issued_at, signature_json, qr_payload, status, used_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        bp_record["boarding_pass_id"], bp_record["request_id"], bp_record["booking_ref"],
        bp_record["user_email"], bp_record["passenger_name"], bp_record["passport_number"],
        bp_record["flight_number"], bp_record["origin"], bp_record["destination"],
        bp_record["departure_date"], bp_record["clearance_status"], bp_record["issued_at"],
        json.dumps(bp_record["signature"]), bp_record["qr_payload"],
        bp_record.get("status", "ISSUED"), bp_record.get("used_at"), bp_record.get("revoked_at"),
    ))
    c.commit()
    c.close()


def get_boarding_pass(boarding_pass_id: str):
    c = _conn()
    row = c.execute(
        "SELECT * FROM boarding_passes WHERE UPPER(boarding_pass_id) = UPPER(?)",
        (boarding_pass_id.strip(),),
    ).fetchone()
    c.close()
    if not row:
        return None
    d = dict(row)
    d["signature"] = json.loads(d.pop("signature_json"))
    return d


def list_boarding_passes(user_email: str | None = None):
    c = _conn()
    if user_email:
        rows = c.execute(
            "SELECT * FROM boarding_passes WHERE LOWER(user_email) = LOWER(?) ORDER BY rowid DESC",
            (user_email.strip(),),
        ).fetchall()
    else:
        rows = c.execute("SELECT * FROM boarding_passes ORDER BY rowid DESC").fetchall()
    c.close()
    out = []
    for r in rows:
        d = dict(r)
        d["signature"] = json.loads(d.pop("signature_json"))
        out.append(d)
    return out


def set_boarding_pass_status(boarding_pass_id: str, new_status: str):
    now_str = time.strftime("%Y-%m-%d %H:%M:%S")
    c = _conn()
    if new_status == "USED":
        c.execute(
            "UPDATE boarding_passes SET status = 'USED', used_at = ? WHERE UPPER(boarding_pass_id) = UPPER(?)",
            (now_str, boarding_pass_id.strip()),
        )
    elif new_status == "REVOKED":
        c.execute(
            "UPDATE boarding_passes SET status = 'REVOKED', revoked_at = ? WHERE UPPER(boarding_pass_id) = UPPER(?)",
            (now_str, boarding_pass_id.strip()),
        )
    c.commit()
    c.close()
    return get_boarding_pass(boarding_pass_id)


def record_boarding_pass_verification(boarding_pass_id: str, verified_by: str, valid: bool, reason: str):
    rec = {
        "verification_id": "VBP-" + secrets.token_hex(5).upper(),
        "boarding_pass_id": boarding_pass_id.upper(),
        "verified_by": verified_by,
        "valid": 1 if valid else 0,
        "reason": reason,
        "verified_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    c = _conn()
    c.execute(
        "INSERT INTO boarding_pass_verifications (verification_id, boarding_pass_id, verified_by, valid, reason, verified_at) VALUES (?, ?, ?, ?, ?, ?)",
        tuple(rec.values()),
    )
    c.commit()
    c.close()
    return rec
