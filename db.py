"""Unified SQLite Database linking all 4 CryptoPassport modules (Gov + Citizen + Airport + Booking)."""
import json
import os
import secrets
import sqlite3
import time

from citizen.zero_knowledge import G, P, generate_holder_keys
from government.passport import create_signed_passport
from government.store import key_id, load_or_create_keys

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cryptopassport.db")


def _new_keypair():
    x, y = generate_holder_keys()
    return {"x": x, "y": y}


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(verifier=None):
    """Create all unified tables and seed default roles, RSA passports, bookings, and initial audit logs."""
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'government', 'officer', 'passenger')),
            nationality TEXT,
            passport_number TEXT,
            date_of_birth TEXT,
            issue_date TEXT,
            expiry_date TEXT,
            officer_id TEXT,
            holder_secret_x TEXT DEFAULT '6',
            holder_public_y TEXT DEFAULT '64'
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS passports (
            passport_number TEXT PRIMARY KEY,
            user_email TEXT,
            full_name TEXT NOT NULL,
            nationality TEXT NOT NULL,
            date_of_birth TEXT NOT NULL,
            issue_date TEXT NOT NULL,
            expiry_date TEXT NOT NULL,
            issuer_id TEXT NOT NULL,
            key_id TEXT NOT NULL,
            holder_public_y TEXT NOT NULL,
            envelope_json TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Active',
            revoked_at TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS temp_holder_keys (
            passport_number TEXT PRIMARY KEY,
            holder_secret_x TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS active_citizen_key (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            email TEXT,
            passport_number TEXT,
            holder_secret_x TEXT NOT NULL,
            holder_public_y TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS bookings (
            ref TEXT PRIMARY KEY,
            user_email TEXT NOT NULL,
            passenger_name TEXT NOT NULL,
            from_city TEXT NOT NULL,
            to_city TEXT NOT NULL,
            flight_id TEXT NOT NULL,
            depart_date TEXT NOT NULL,
            dep_time TEXT NOT NULL,
            arr_time TEXT NOT NULL,
            pax INTEGER NOT NULL DEFAULT 1,
            total_price INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id TEXT PRIMARY KEY,
            time TEXT NOT NULL,
            scenario TEXT NOT NULL,
            passenger_name TEXT NOT NULL,
            passport_number TEXT NOT NULL,
            session_id TEXT NOT NULL,
            granted INTEGER NOT NULL,
            reason_summary TEXT NOT NULL,
            reason_detail TEXT NOT NULL,
            checks_json TEXT NOT NULL,
            math_json TEXT NOT NULL,
            passenger_json TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id TEXT PRIMARY KEY,
            time TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM')),
            alert_type TEXT NOT NULL,
            target TEXT NOT NULL,
            message TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS attempt_counters (
            key TEXT PRIMARY KEY,
            count INTEGER NOT NULL DEFAULT 0,
            last_attempt TEXT NOT NULL
        )
    """)

    from airport.clearance_db import init_clearance_db
    init_clearance_db()

    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        seed_users = [
            ("Reman Khaled", "reman@egate.gov", "123456", "admin", "Egyptian", None, None, None, None, "ADM-001", "6", str(pow(G, 6, P))),
            ("System Admin", "admin@egate.gov", "123456", "admin", "Egyptian", None, None, None, None, "ADM-002", "6", str(pow(G, 6, P))),
            ("Mona El-Sayed", "gov@egate.gov", "123456", "government", "Egyptian", None, None, None, None, "GOV-001", "6", str(pow(G, 6, P))),
            ("Hossam Fathy", "mona@gov.eg", "123456", "government", "Egyptian", None, None, None, None, "GOV-002", "6", str(pow(G, 6, P))),
            ("Tarek Nabil", "officer@egate.gov", "123456", "officer", "Egyptian", None, None, None, None, "OFF-001", "6", str(pow(G, 6, P))),
            ("Nadia Mansour", "nadia@mail.com", "123456", "passenger", "Egyptian", "A9048215", "1998-04-12", "2025-01-15", "2030-12-31", None, "6", str(pow(G, 6, P))),
            ("Omar Tarek", "omar@mail.com", "123456", "passenger", "Egyptian", "B7319402", "1996-09-20", "2024-08-15", "2029-08-15", None, "4", str(pow(G, 4, P))),
            ("Karim Hassan", "karim@mail.com", "123456", "passenger", "Egyptian", "E4419022", "1992-02-10", "2018-05-01", "2023-05-01", None, "5", str(pow(G, 5, P))),
            ("Salma Adel", "salma@mail.com", "123456", "passenger", "Egyptian", "C5520194", "2000-11-05", "2025-06-20", "2031-06-20", None, "7", str(pow(G, 7, P))),
            ("Adham", "adham@mail.com", "123456", "passenger", "Egyptian", "A5520194", "1999-03-10", "2026-01-01", "2031-06-20", None, "4", "16"),
        ]
        cur.executemany("""
            INSERT INTO users (
                full_name, email, password, role, nationality, passport_number,
                date_of_birth, issue_date, expiry_date, officer_id, holder_secret_x, holder_public_y
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, seed_users)
        conn.commit()

    cur.execute("SELECT COUNT(*) FROM passports")
    if cur.fetchone()[0] == 0:
        priv, pub = load_or_create_keys()
        kid = key_id(pub)
        passenger_rows = cur.execute("SELECT * FROM users WHERE role = 'passenger' AND passport_number IS NOT NULL").fetchall()
        for u in passenger_rows:
            p_data = {
                "full_name": u["full_name"],
                "nationality": u["nationality"] or "Egyptian",
                "passport_number": u["passport_number"],
                "date_of_birth": u["date_of_birth"] or "1998-01-01",
                "issue_date": u["issue_date"] or "2025-01-01",
                "expiry_date": u["expiry_date"] or "2030-12-31",
                "issuer_id": "EGY-GOV-CA-01",
                "holder_public_key": f"SCHNORR-Y:{u['holder_public_y']}",
            }
            envelope = create_signed_passport(p_data, priv, key_id=kid)
            cur.execute("""
                INSERT OR REPLACE INTO passports (
                    passport_number, user_email, full_name, nationality, date_of_birth,
                    issue_date, expiry_date, issuer_id, key_id, holder_public_y, envelope_json, issued_at, status, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', NULL)
            """, (
                p_data["passport_number"], u["email"], p_data["full_name"], p_data["nationality"],
                p_data["date_of_birth"], p_data["issue_date"], p_data["expiry_date"], p_data["issuer_id"],
                kid, str(u["holder_public_y"]), json.dumps(envelope), time.strftime("%Y-%m-%d %H:%M")
            ))
        conn.commit()

    cur.execute("SELECT COUNT(*) FROM bookings")
    if cur.fetchone()[0] == 0:
        seed_bookings = [
            ("CP777A", "nadia@mail.com", "Nadia Mansour", "Cairo", "London", "MS 777", "2026-12-15", "06:15", "09:05", 1, 310, time.strftime("%Y-%m-%d %H:%M")),
            ("CP928B", "omar@mail.com", "Omar Tarek", "Cairo", "Dubai", "EK 928", "2026-12-18", "11:40", "14:50", 1, 240, time.strftime("%Y-%m-%d %H:%M")),
            ("CP802C", "karim@mail.com", "Karim Hassan", "Cairo", "Paris", "MS 802", "2026-12-20", "16:30", "19:20", 1, 290, time.strftime("%Y-%m-%d %H:%M")),
        ]
        cur.executemany("""
            INSERT INTO bookings (
                ref, user_email, passenger_name, from_city, to_city, flight_id,
                depart_date, dep_time, arr_time, pax, total_price, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, seed_bookings)
        conn.commit()

    # Ensure Adham & all demo passengers have complete journey records (Government + Airport + Airline)
    if not cur.execute("SELECT 1 FROM users WHERE LOWER(email) = 'adham@mail.com'").fetchone():
        cur.execute("""
            INSERT INTO users (
                full_name, email, password, role, nationality, passport_number,
                date_of_birth, issue_date, expiry_date, officer_id, holder_secret_x, holder_public_y
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, ("Adham", "adham@mail.com", "123456", "passenger", "Egyptian", "A5520194", "1999-03-10", "2026-01-01", "2031-06-20", None, "4", "16"))
        conn.commit()

    if not cur.execute("SELECT 1 FROM passports WHERE passport_number = 'A5520194'").fetchone():
        priv, pub = load_or_create_keys()
        kid = key_id(pub)
        p_data_adham = {
            "full_name": "Adham",
            "nationality": "Egyptian",
            "passport_number": "A5520194",
            "date_of_birth": "1999-03-10",
            "issue_date": "2026-01-01",
            "expiry_date": "2031-06-20",
            "issuer_id": "EGY-GOV-CA-01",
            "holder_public_key": "SCHNORR-Y:16",
        }
        env_adham = create_signed_passport(p_data_adham, priv, key_id=kid)
        cur.execute("""
            INSERT OR REPLACE INTO passports (
                passport_number, user_email, full_name, nationality, date_of_birth,
                issue_date, expiry_date, issuer_id, key_id, holder_public_y, envelope_json, issued_at, status, revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', NULL)
        """, ("A5520194", "adham@mail.com", "Adham", "Egyptian", "1999-03-10", "2026-01-01", "2031-06-20", "EGY-GOV-CA-01", kid, "16", json.dumps(env_adham), time.strftime("%Y-%m-%d %H:%M")))
        conn.commit()

    if not cur.execute("SELECT 1 FROM bookings WHERE LOWER(user_email) = 'adham@mail.com'").fetchone():
        cur.execute("""
            INSERT INTO bookings (
                ref, user_email, passenger_name, from_city, to_city, flight_id,
                depart_date, dep_time, arr_time, pax, total_price, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, ("CP322A", "adham@mail.com", "Adham", "Cairo", "London", "CP 322", "2026-12-22", "09:00", "13:30", 1, 350, time.strftime("%Y-%m-%d %H:%M")))
        conn.commit()

    _ensure_journey_table(conn)
    now_s = time.strftime("%Y-%m-%d %H:%M:%S")
    default_journeys = {
        "adham@mail.com": [
            ("adham@mail.com", "Adham", "A5520194", 1, "Entered Application & Account Active", "Adham entered CryptoAir and registered digital identity (Passport A5520194, expires 2031-06-20).", "User: adham@mail.com | Schnorr Public Key y = 2^4 mod 23 = 16", "COMPLETED", now_s),
            ("adham@mail.com", "Adham", "A5520194", 2, "Government Portal: RSA Passport Issued", "Government issued & signed Adham's passport A5520194 with hash H=19 and RSA signature S=24.", "p=5, q=11, n=55, phi(n)=40, e=3, d=27 | S = 19^27 mod 55 = 24", "COMPLETED", now_s),
            ("adham@mail.com", "Adham", "A5520194", 3, "Flight Booking Confirmed (CP 322)", "Adham booked Flight CP 322 from Cairo to London (Seat 22D, Ref CP322A).", "Booking Ref: CP322A | Flight: CP 322 -> London | Seat: 22D", "COMPLETED", now_s),
            ("adham@mail.com", "Adham", "A5520194", 4, "Airport e-Gate: RSA Signature Verified", "Airport verified Adham's passport signature: recovered H' = 24^3 mod 55 = 19 matches H = 19.", "H' = S^e mod n = 24^3 mod 55 = 19 == H (19)", "COMPLETED", now_s),
            ("adham@mail.com", "Adham", "A5520194", 5, "Schnorr Zero-Knowledge Proof Verified", "Adham proved secret key x=4 without transmitting x: commitment t=8, challenge c=5, response s=1 -> 2 == 2.", "t = 2^3 mod 23 = 8 | s = (3 + 5*4) mod 11 = 1 | 2^1 mod 23 = 2 == (8 * 16^5) mod 23 = 2", "COMPLETED", now_s),
            ("adham@mail.com", "Adham", "A5520194", 6, "Airport ElGamal Ticket Signed & Airline Verified", "Airport signed ticket (r, s) = (13, 6) with Y=18; Airline verified LHS=12 == RHS=12 (mod 23). Boarding Approved.", "r = 2^7 mod 23 = 13, s = 6 | Airline: 2^10 mod 23 = 12 == (18^13 * 13^6) mod 23 = 12", "COMPLETED", now_s),
        ],
        "salma@mail.com": [
            ("salma@mail.com", "Salma Adel", "C5520194", 1, "Entered Application & Account Active", "Salma Adel registered in CryptoAir with valid passport C5520194 (expires 2031-06-20).", "User: salma@mail.com | Role: passenger", "COMPLETED", now_s),
            ("salma@mail.com", "Salma Adel", "C5520194", 2, "Government Portal: RSA Passport Issued", "Government issued signed passport C5520194 for Salma Adel (EGY-GOV-CA-01).", "RSA Signature Verified | Status: Active", "COMPLETED", now_s),
            ("salma@mail.com", "Salma Adel", "C5520194", 3, "Schnorr ZKP & Airport ElGamal Clearance", "Salma Adel passed Schnorr ZKP identity proof and received ElGamal-signed boarding pass.", "Schnorr ZKP: PASS | Airline ElGamal Signature: VERIFIED", "COMPLETED", now_s),
        ],
        "nadia@mail.com": [
            ("nadia@mail.com", "Nadia Mansour", "A9048215", 1, "Entered Application & Booked Flight MS 777", "Nadia Mansour booked Flight MS 777 (Cairo -> London, Ref CP777A).", "User: nadia@mail.com | Passport: A9048215", "COMPLETED", now_s),
            ("nadia@mail.com", "Nadia Mansour", "A9048215", 2, "Government Portal: RSA Passport Issued", "Government issued signed passport A9048215 (expires 2030-12-31).", "RSA Signature Verified | Status: Active", "COMPLETED", now_s),
            ("nadia@mail.com", "Nadia Mansour", "A9048215", 3, "Airport e-Gate & Airline Boarding Approved", "Nadia Mansour passed RSA, Schnorr ZKP, and ElGamal ticket verification at CAI-INTL-GATE-07.", "All Cryptographic Checks: PASS", "COMPLETED", now_s),
        ],
        "omar@mail.com": [
            ("omar@mail.com", "Omar Tarek", "B7319402", 1, "Entered Application & Booked Flight EK 928", "Omar Tarek booked Flight EK 928 (Cairo -> Dubai, Ref CP928B).", "User: omar@mail.com | Passport: B7319402", "COMPLETED", now_s),
            ("omar@mail.com", "Omar Tarek", "B7319402", 2, "Government Portal: RSA Passport Issued", "Government issued signed passport B7319402 (expires 2029-08-15).", "RSA Signature Verified | Status: Active", "COMPLETED", now_s),
            ("omar@mail.com", "Omar Tarek", "B7319402", 3, "Airport e-Gate & Airline Boarding Approved", "Omar Tarek passed RSA, Schnorr ZKP, and ElGamal ticket verification.", "All Cryptographic Checks: PASS", "COMPLETED", now_s),
        ],
        "karim@mail.com": [
            ("karim@mail.com", "Karim Hassan", "E4419022", 1, "Entered Application & Booked Flight MS 802", "Karim Hassan booked Flight MS 802 (Cairo -> Paris, Ref CP802C).", "User: karim@mail.com | Passport: E4419022", "COMPLETED", now_s),
            ("karim@mail.com", "Karim Hassan", "E4419022", 2, "Government Portal: RSA Passport Record", "Passport E4419022 expired on 2023-05-01.", "Expiry Check: 2023-05-01 < Today", "FAILED", now_s),
            ("karim@mail.com", "Karim Hassan", "E4419022", 3, "Airport e-Gate: Access Denied", "Gate rejected Karim Hassan due to expired passport.", "Decision: REJECTED (Expired Passport)", "FAILED", now_s),
        ],
    }
    for u_em, rows_to_seed in default_journeys.items():
        if cur.execute("SELECT COUNT(*) FROM user_journey_steps WHERE LOWER(user_email) = LOWER(?)", (u_em,)).fetchone()[0] == 0:
            cur.executemany("""
                INSERT INTO user_journey_steps (
                    user_email, passenger_name, passport_number, step_number,
                    stage, detail, formula, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, rows_to_seed)
            conn.commit()

    cur.execute("SELECT COUNT(*) FROM audit_logs")
    need_seed_logs = cur.fetchone()[0] == 0
    conn.close()

    if need_seed_logs:
        if verifier is None:
            from airport.elgamal_signature import generate_elgamal_keys
            from airport.verification import AirportVerifier
            verifier = AirportVerifier("CAI-INTL-GATE-07", generate_elgamal_keys(bits=48), ttl_seconds=60)

        for pnum, flight, dest in [("A9048215", "MS 777", "London (LHR)"), ("B7319402", "EK 928", "Dubai (DXB)"), ("E4419022", "MS 802", "Paris (CDG)")]:
            p_rec = get_passport_by_number(pnum)
            u_rec = get_user_by_passport(pnum)
            if p_rec and u_rec:
                passenger_dict = {
                    "name": p_rec["full_name"],
                    "nationality": p_rec["nationality"],
                    "passport_number": p_rec["passport_number"],
                    "expiry_date": p_rec["expiry_date"],
                    "flight": flight,
                    "destination": dest,
                }
                rec = verifier.run_full_protocol(
                    passenger=passenger_dict,
                    gov_envelope=p_rec["envelope"],
                    gov_status=p_rec.get("status", "Active"),
                    holder_secret_x=int(u_rec["holder_secret_x"]),
                    holder_public_y=int(u_rec["holder_public_y"]),
                    scenario_label="Passenger e-Gate Check-In",
                )
                save_audit_log(rec)
                if not rec["granted"]:
                    add_security_alert(
                        severity="MEDIUM",
                        alert_type="EXPIRED_PASSPORT",
                        target=f"{p_rec['full_name']} ({pnum})",
                        message=f"Expired passport ({p_rec['expiry_date']}) attempted to cross e-Gate and was blocked.",
                    )


def authenticate_user(email: str, password: str):
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM users WHERE LOWER(email) = LOWER(?) AND password = ?",
        (email.strip(), password),
    ).fetchone()
    conn.close()
    if not row:
        return None
    user = dict(row)
    user.pop("password", None)
    return user


def register_user(data: dict):
    conn = get_connection()
    cur = conn.cursor()
    email = data["email"].strip().lower()
    if cur.execute("SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (email,)).fetchone():
        conn.close()
        return None, "An account with this email already exists."

    role = data.get("role", "passenger")
    if role not in ("admin", "government", "officer", "passenger"):
        role = "passenger"

    kp = _new_keypair()
    pnum = data.get("passport_number", "").strip().upper()
    if role == "passenger" and not pnum:
        pnum = "PP-" + "".join(secrets.choice("0123456789") for _ in range(7))

    cur.execute("""
        INSERT INTO users (
            full_name, email, password, role, nationality, passport_number,
            date_of_birth, issue_date, expiry_date, officer_id, holder_secret_x, holder_public_y
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        data["full_name"].strip(), email, data["password"], role,
        data.get("nationality", "Egyptian").strip() or "Egyptian",
        pnum if role == "passenger" else None,
        data.get("date_of_birth", "1999-05-15"),
        time.strftime("%Y-%m-%d"),
        data.get("expiry_date", "2031-12-31"),
        data.get("officer_id") if role != "passenger" else None,
        str(kp["x"]), str(kp["y"]),
    ))
    conn.commit()
    new_id = cur.lastrowid
    row = cur.execute("SELECT * FROM users WHERE id = ?", (new_id,)).fetchone()
    conn.close()
    user = dict(row)
    user.pop("password", None)
    _ensure_journey_table(conn)
    conn.execute("""
        INSERT INTO user_journey_steps (
            user_email, passenger_name, passport_number, step_number,
            stage, detail, formula, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user["email"], user["full_name"], user.get("passport_number"),
        1, "Entered Application & Registered",
        f"Account created for {user['full_name']} ({user['role']}).",
        f"Schnorr Public Key y = {user.get('holder_public_y')} (p=23, g=2, q=11)",
        "COMPLETED", time.strftime("%Y-%m-%d %H:%M:%S")
    ))
    conn.commit()
    return user, None


def get_user_by_passport(passport_number: str):
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM users WHERE UPPER(passport_number) = UPPER(?)",
        (passport_number.strip(),),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_email(email: str):
    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),)).fetchone()
    conn.close()
    if not row:
        return None
    u = dict(row)
    u.pop("password", None)
    return u


def list_all_users():
    conn = get_connection()
    rows = conn.execute("""
        SELECT id, full_name, email, role, nationality, passport_number,
               expiry_date, officer_id, holder_public_y
        FROM users ORDER BY role ASC, id ASC
    """).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def save_issued_passport(passport_data: dict, envelope: dict, user_email: str | None = None, holder_y=18):
    conn = get_connection()
    conn.execute("""
        INSERT OR REPLACE INTO passports (
            passport_number, user_email, full_name, nationality, date_of_birth,
            issue_date, expiry_date, issuer_id, key_id, holder_public_y, envelope_json, issued_at, status, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', NULL)
    """, (
        passport_data["passport_number"].upper(),
        user_email,
        passport_data["full_name"],
        passport_data["nationality"],
        passport_data["date_of_birth"],
        passport_data["issue_date"],
        passport_data["expiry_date"],
        passport_data["issuer_id"],
        envelope.get("key_id", ""),
        str(holder_y),
        json.dumps(envelope),
        time.strftime("%Y-%m-%d %H:%M"),
    ))
    if user_email:
        conn.execute(
            "UPDATE users SET passport_number = ?, expiry_date = ?, holder_public_y = ? WHERE LOWER(email) = LOWER(?)",
            (passport_data["passport_number"].upper(), passport_data["expiry_date"], str(holder_y), user_email),
        )
    conn.commit()
    conn.close()


def revoke_passport(passport_number: str):
    conn = get_connection()
    cur = conn.cursor()
    row = cur.execute(
        "SELECT * FROM passports WHERE UPPER(passport_number) = UPPER(?)",
        (passport_number.strip(),),
    ).fetchone()
    if not row:
        conn.close()
        return None
    revoked_at = time.strftime("%Y-%m-%d %H:%M")
    cur.execute(
        "UPDATE passports SET status = 'Revoked', revoked_at = ? WHERE UPPER(passport_number) = UPPER(?)",
        (revoked_at, passport_number.strip()),
    )
    conn.commit()
    conn.close()
    return get_passport_by_number(passport_number)


def get_passport_by_number(passport_number: str):
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM passports WHERE UPPER(passport_number) = UPPER(?)",
        (passport_number.strip(),),
    ).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["envelope"] = json.loads(d.pop("envelope_json"))
    return d


def get_passport_by_email(email: str):
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM passports WHERE LOWER(user_email) = LOWER(?)",
        (email.strip(),),
    ).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["envelope"] = json.loads(d.pop("envelope_json"))
    return d


def list_all_passports():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM passports ORDER BY rowid DESC").fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["envelope"] = json.loads(d.pop("envelope_json"))
        out.append(d)
    return out


def create_booking(data: dict) -> dict:
    ref = "CP" + secrets.token_hex(2).upper()
    booking = {
        "ref": ref,
        "user_email": data["user_email"].strip().lower(),
        "passenger_name": data["passenger_name"].strip(),
        "from_city": data["from_city"].strip(),
        "to_city": data["to_city"].strip(),
        "flight_id": data["flight_id"].strip(),
        "depart_date": data["depart_date"].strip(),
        "dep_time": data["dep_time"].strip(),
        "arr_time": data["arr_time"].strip(),
        "pax": int(data.get("pax", 1)),
        "total_price": int(data["total_price"]),
        "created_at": time.strftime("%Y-%m-%d %H:%M"),
    }
    conn = get_connection()
    conn.execute("""
        INSERT INTO bookings (
            ref, user_email, passenger_name, from_city, to_city, flight_id,
            depart_date, dep_time, arr_time, pax, total_price, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, tuple(booking.values()))
    conn.commit()
    conn.close()
    return booking


def list_bookings(user_email: str | None = None):
    conn = get_connection()
    if user_email:
        rows = conn.execute(
            "SELECT * FROM bookings WHERE LOWER(user_email) = LOWER(?) ORDER BY rowid DESC",
            (user_email.strip(),),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM bookings ORDER BY rowid DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def save_audit_log(record: dict):
    conn = get_connection()
    conn.execute("""
        INSERT OR REPLACE INTO audit_logs (
            id, time, scenario, passenger_name, passport_number,
            session_id, granted, reason_summary, reason_detail,
            checks_json, math_json, passenger_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        record["id"], record["time"], record["scenario"],
        record["passenger"]["name"], record["passenger"]["passport_number"],
        record["sessionId"], 1 if record["granted"] else 0,
        record["reasonSummary"], record["reasonDetail"],
        json.dumps(record["checks"]), json.dumps(record["math"]), json.dumps(record["passenger"]),
    ))
    conn.commit()
    conn.close()


def get_audit_logs():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY rowid DESC").fetchall()
    conn.close()
    return [{
        "id": r["id"], "time": r["time"], "scenario": r["scenario"],
        "passenger": json.loads(r["passenger_json"]),
        "sessionId": r["session_id"], "granted": bool(r["granted"]),
        "reasonSummary": r["reason_summary"], "reason_detail": r["reason_detail"],
        "checks": json.loads(r["checks_json"]), "math": json.loads(r["math_json"]),
    } for r in rows]


def clear_audit_logs():
    conn = get_connection()
    conn.execute("DELETE FROM audit_logs")
    conn.commit()
    conn.close()


def is_passport_key_already_used(passport_number: str) -> bool:
    conn = get_connection()
    row = conn.execute(
        "SELECT 1 FROM audit_logs WHERE UPPER(passport_number) = UPPER(?) AND granted = 1 LIMIT 1",
        (passport_number.strip(),),
    ).fetchone()
    conn.close()
    return row is not None


def increment_attempt(key: str) -> int:
    conn = get_connection()
    cur = conn.cursor()
    row = cur.execute("SELECT count FROM attempt_counters WHERE key = ?", (key,)).fetchone()
    new_count = (row["count"] + 1) if row else 1
    cur.execute(
        "INSERT OR REPLACE INTO attempt_counters (key, count, last_attempt) VALUES (?, ?, ?)",
        (key, new_count, time.strftime("%I:%M:%S %p")),
    )
    conn.commit()
    conn.close()
    return new_count


def reset_attempt(key: str):
    conn = get_connection()
    conn.execute("DELETE FROM attempt_counters WHERE key = ?", (key,))
    conn.commit()
    conn.close()


def add_security_alert(severity: str, alert_type: str, target: str, message: str) -> dict:
    alert = {
        "id": secrets.token_hex(6),
        "time": time.strftime("%I:%M:%S %p"),
        "severity": severity,
        "alert_type": alert_type,
        "target": target,
        "message": message,
    }
    conn = get_connection()
    conn.execute(
        "INSERT INTO security_alerts (id, time, severity, alert_type, target, message) VALUES (?, ?, ?, ?, ?, ?)",
        (alert["id"], alert["time"], alert["severity"], alert["alert_type"], alert["target"], alert["message"]),
    )
    conn.commit()
    conn.close()
    return alert


def get_security_alerts():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM security_alerts ORDER BY rowid DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def clear_security_alerts():
    conn = get_connection()
    conn.execute("DELETE FROM security_alerts")
    conn.commit()
    conn.close()


def set_active_citizen_keypair(secret_x: int, public_y: int, email: str | None = None, passport_number: str | None = None):
    conn = get_connection()
    conn.execute("""
        INSERT OR REPLACE INTO active_citizen_key (
            id, email, passport_number, holder_secret_x, holder_public_y, updated_at
        ) VALUES (1, ?, ?, ?, ?, ?)
    """, (
        email.strip().lower() if email else None,
        passport_number.strip().upper() if passport_number else None,
        str(secret_x),
        str(public_y),
        time.strftime("%Y-%m-%d %H:%M:%S"),
    ))
    conn.commit()
    conn.close()


def get_active_citizen_keypair():
    conn = get_connection()
    row = conn.execute("SELECT * FROM active_citizen_key WHERE id = 1").fetchone()
    conn.close()
    if not row:
        return None
    return {
        "email": row["email"],
        "passport_number": row["passport_number"],
        "x": int(row["holder_secret_x"]),
        "y": int(row["holder_public_y"]),
        "updated_at": row["updated_at"],
    }


def generate_and_sync_citizen_keypair(email: str | None = None):
    """Generate a new Schnorr keypair (x, y) and sync it to active_citizen_key (plus user/passport if email matches)."""
    kp = _new_keypair()
    clean_email = email.strip().lower() if email else None
    pnum = None
    if clean_email:
        res = rotate_user_schnorr_keys(clean_email, keypair=kp)
        if res:
            pnum = res["user"].get("passport_number")
    set_active_citizen_keypair(kp["x"], kp["y"], email=clean_email, passport_number=pnum)
    return {
        "x": kp["x"],
        "y": kp["y"],
        "email": clean_email,
        "passport_number": pnum,
    }


def rotate_user_schnorr_keys(email: str, keypair: dict | None = None):
    """Generate a new Schnorr keypair (x, y = g^x mod p) for a user and update SQLite + passport binding."""
    kp = keypair or _new_keypair()
    conn = get_connection()
    cur = conn.cursor()
    row = cur.execute("SELECT * FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),)).fetchone()
    if not row:
        conn.close()
        return None
    cur.execute(
        "UPDATE users SET holder_secret_x = ?, holder_public_y = ? WHERE LOWER(email) = LOWER(?)",
        (str(kp["x"]), str(kp["y"]), email.strip()),
    )
    p_row = cur.execute("SELECT * FROM passports WHERE LOWER(user_email) = LOWER(?)", (email.strip(),)).fetchone()
    if p_row:
        priv, pub = load_or_create_keys()
        kid = key_id(pub)
        p_data = {
            "full_name": p_row["full_name"],
            "nationality": p_row["nationality"],
            "passport_number": p_row["passport_number"],
            "date_of_birth": p_row["date_of_birth"],
            "issue_date": p_row["issue_date"],
            "expiry_date": p_row["expiry_date"],
            "issuer_id": p_row["issuer_id"],
            "holder_public_key": f"SCHNORR-Y:{kp['y']}",
        }
        new_env = create_signed_passport(p_data, priv, key_id=kid)
        cur.execute(
            "UPDATE passports SET holder_public_y = ?, key_id = ?, envelope_json = ? WHERE passport_number = ?",
            (str(kp["y"]), kid, json.dumps(new_env), p_row["passport_number"]),
        )
    conn.commit()
    updated = dict(cur.execute("SELECT * FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),)).fetchone())
    conn.close()
    updated.pop("password", None)
    set_active_citizen_keypair(kp["x"], kp["y"], email=email.strip().lower(), passport_number=updated.get("passport_number"))
    return {"user": updated, "keypair": kp}


def save_temp_holder_secret(passport_number: str, secret_x: int):
    """Demo only: a test passport has no citizen wallet, so the simulated citizen's secret is kept here."""
    conn = get_connection()
    conn.execute("INSERT OR REPLACE INTO temp_holder_keys (passport_number, holder_secret_x) VALUES (?, ?)",
                 (passport_number.upper(), str(secret_x)))
    conn.commit()
    conn.close()


def get_temp_holder_secret(passport_number: str):
    conn = get_connection()
    row = conn.execute("SELECT holder_secret_x FROM temp_holder_keys WHERE passport_number = ?",
                       (passport_number.upper(),)).fetchone()
    conn.close()
    return int(row["holder_secret_x"]) if row else None

def _ensure_journey_table(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_journey_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_email TEXT NOT NULL,
            passenger_name TEXT NOT NULL,
            passport_number TEXT,
            step_number INTEGER NOT NULL,
            stage TEXT NOT NULL,
            detail TEXT NOT NULL,
            formula TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'COMPLETED',
            created_at TEXT NOT NULL
        )
    """)


def record_journey_step(
    user_email: str,
    passenger_name: str,
    step_number: int,
    stage: str,
    detail: str,
    formula: str = "",
    status: str = "COMPLETED",
    passport_number: str | None = None,
):
    conn = get_connection()
    _ensure_journey_table(conn)
    now_s = time.strftime("%Y-%m-%d %H:%M:%S")
    email_norm = (user_email or "guest@cryptoair.local").strip().lower()
    conn.execute("""
        INSERT INTO user_journey_steps (
            user_email, passenger_name, passport_number, step_number,
            stage, detail, formula, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        email_norm,
        passenger_name or "User",
        (passport_number or "").upper() or None,
        int(step_number),
        stage,
        detail,
        formula,
        status,
        now_s,
    ))
    conn.commit()
    conn.close()


def get_user_journey_steps(user_email: str | None = None, passenger_name: str | None = None):
    conn = get_connection()
    _ensure_journey_table(conn)
    if user_email and user_email.strip():
        rows = conn.execute(
            "SELECT * FROM user_journey_steps WHERE LOWER(user_email) = LOWER(?) ORDER BY id ASC",
            (user_email.strip(),),
        ).fetchall()
    elif passenger_name and passenger_name.strip():
        rows = conn.execute(
            "SELECT * FROM user_journey_steps WHERE LOWER(passenger_name) LIKE LOWER(?) ORDER BY id ASC",
            (f"%{passenger_name.strip()}%",),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM user_journey_steps ORDER BY id DESC LIMIT 120").fetchall()
    conn.close()
    return [dict(r) for r in rows]
