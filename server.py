"""Unified CryptoAir Server — Links Gov RSA + Citizen ZKP + Airport ElGamal & Clearance + Flight Booking + SQLite."""
import json
import os
import secrets
import webbrowser
from datetime import date
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from airport.clearance_db import list_airport_audit_logs
from airport.clearance_service import AirportClearanceService
from airport.elgamal_signature import generate_elgamal_keys
from airport.verification import AirportVerifier, check_passport_expiry
from airport.ticket_docx import build_ticket_docx
from citizen.zero_knowledge import (
    G as DEFAULT_G,
    P as DEFAULT_P,
    Q as DEFAULT_Q,
    calculate_response,
    generate_challenge,
    generate_commitment,
    verify_proof,
)
from db import (
    add_security_alert,
    authenticate_user,
    clear_audit_logs,
    clear_security_alerts,
    create_booking,
    get_audit_logs,
    generate_and_sync_citizen_keypair,
    get_active_citizen_keypair,
    get_passport_by_email,
    get_passport_by_number,
    get_security_alerts,
    get_user_by_email,
    get_user_by_passport,
    increment_attempt,
    init_db,
    is_passport_key_already_used,
    list_all_passports,
    list_all_users,
    list_bookings,
    register_user,
    reset_attempt,
    revoke_passport,
    rotate_user_schnorr_keys,
    save_audit_log,
    save_issued_passport,
)
from government.passport import create_signed_passport, verify_signed_passport
from government.store import all_public_keys, key_id, load_key_history, load_or_create_keys, public_key_by_id
from crypto_workflow import (
    EDU_SCHNORR_Q,
    EDU_SCHNORR_P,
    EDU_SCHNORR_G,
    build_educational_report,
    run_complete_passport_and_flight_workflow,
)
from db import (
    get_user_journey_steps,
    record_journey_step,
)


PORT = 8000

# Steps page: private values (RSA d/p/q/phi, Schnorr x/r, ElGamal X/k) are masked in the UI.
# Set to True ONLY for a classroom walkthrough where you want to show every number.
EDU_REVEAL_SECRETS = False
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

AIRPORT_KEYS = generate_elgamal_keys(bits=48)
VERIFIER = AirportVerifier(terminal_id="CAI-INTL-GATE-07", keypair=AIRPORT_KEYS, ttl_seconds=60)
CLEARANCE_SERVICE = AirportClearanceService(elgamal_keypair=AIRPORT_KEYS)


DEFAULT_SECRET_X = 6
DEFAULT_PUBLIC_Y = pow(DEFAULT_G, DEFAULT_SECRET_X, DEFAULT_P)


def _citizen_keys(email: str):
    """Return (secret_x, public_y) for a citizen email; falls back to the active synced keypair."""
    u = get_user_by_email(email) if email else None
    if u and u.get("passport_number"):
        raw = get_user_by_passport(u["passport_number"])
        if raw:
            return int(raw["holder_secret_x"]), int(raw["holder_public_y"])
    if u:
        return int(u.get("holder_secret_x") or DEFAULT_SECRET_X), int(u.get("holder_public_y") or DEFAULT_PUBLIC_Y)
    active = get_active_citizen_keypair()
    if active:
        return active["x"], active["y"]
    return DEFAULT_SECRET_X, DEFAULT_PUBLIC_Y


def _with_holder_key(p):
    if p is not None and "holder_public_key" not in p:
        p = dict(p)
        p["holder_public_key"] = str(p.get("holder_public_y", ""))
    return p


def _find_booking(booking_ref: str):
    if not booking_ref:
        return None
    for b in list_bookings(None):
        if b["ref"].upper() == booking_ref.strip().upper():
            return b
    return None


def _airport_key_dict():
    pub = VERIFIER.keypair.public_key
    return {"terminal_id": VERIFIER.terminal_id, "p": str(pub.p), "g": str(pub.g), "y": str(pub.y)}


def _gov_key_info():
    _, pub = load_or_create_keys()
    active_id = key_id(pub)
    hist = load_key_history()
    passports = list_all_passports()
    counts = {}
    for p in passports:
        kid = p.get("key_id") or "unknown"
        counts[kid] = counts.get(kid, 0) + 1
    keys_out = []
    for k in reversed(hist):
        keys_out.append({
            "key_id": k["key_id"],
            "status": k["status"],
            "created": k["created"],
            "retired": k.get("retired", ""),
            "passports_signed": counts.get(k["key_id"], 0),
            "public_pem": k["public_pem"],
        })
    return {
        "active_key_id": active_id,
        "strength": "2048-bit",
        "keys": keys_out,
    }


class UnifiedHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=STATIC_DIR, **kwargs)

    def end_headers(self):
        # Never let the browser cache the web UI, so updated files always show up.
        if not self.path.startswith("/api"):
            self.send_header("Cache-Control", "no-store, max-age=0")
        super().end_headers()

    def _send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/keys":
            return self._send_json(_airport_key_dict())
        if path == "/api/users":
            return self._send_json({"users": list_all_users()})
        if path == "/api/logs":
            return self._send_json({"logs": get_audit_logs()})
        if path == "/api/alerts":
            return self._send_json({"alerts": get_security_alerts()})
        if path == "/api/gov/keys":
            return self._send_json(_gov_key_info())
        if path == "/api/gov/passports":
            return self._send_json({"passports": [_with_holder_key(p) for p in list_all_passports()]})
        if path == "/api/citizen/passport":
            email = (qs.get("email") or [""])[0].strip().lower()
            p = get_passport_by_email(email) if email else None
            u = get_user_by_email(email) if email else None
            _, pub_y = _citizen_keys(email)
            return self._send_json({
                "email": email,
                "passport": _with_holder_key(p),
                "user": u,
                "schnorr": {"p": str(DEFAULT_P), "q": str(DEFAULT_Q), "g": str(DEFAULT_G), "y": str(pub_y)},
            })
        if path == "/api/edu/people":
            # People in the database that hold a passport (names for the Steps page selector).
            people = [
                {"email": u["email"], "full_name": u["full_name"], "passport_number": u["passport_number"]}
                for u in list_all_users()
                if u.get("role") == "passenger" and u.get("passport_number")
            ]
            return self._send_json({"people": people})
        if path == "/api/edu/steps":
            # Full educational report (all 5 crypto steps with numbers) for ONE person.
            email = (qs.get("email") or [""])[0].strip().lower()
            mode = "valid"   # scenario is decided by the system (data), never chosen by the user
            user = get_user_by_email(email) if email else None
            p_rec = get_passport_by_email(email) if user else None
            if not user or not p_rec:
                return self._send_json({"error": "Unknown person or no passport on file."}, 404)
            try:
                secret_x, _ = _citizen_keys(email)
                public_y = pow(EDU_SCHNORR_G, int(secret_x), EDU_SCHNORR_P)   # y = g^x mod p
                passport_info = {
                    "full_name": p_rec["full_name"],
                    "nationality": p_rec["nationality"],
                    "passport_number": p_rec["passport_number"],
                    "expiry_date": p_rec["expiry_date"],
                    "schnorr_public_y": public_y,
                }
                booking = (list_bookings(email) or [None])[0]
                ticket_info = {
                    "passenger": p_rec["full_name"],
                    "passport_number": p_rec["passport_number"],
                    "flight_number": booking["flight_id"] if booking else "CP 322",
                    "destination": booking["to_city"] if booking else "London",
                    "seat": "22D",
                }
                report = build_educational_report(
                    passport_info, secret_x, ticket_info, mode=mode, reveal_secrets=EDU_REVEAL_SECRETS,
                )
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, 400)
            report["person"] = {"email": email, "full_name": p_rec["full_name"],
                                "passport_number": p_rec["passport_number"]}
            return self._send_json(report)
        if path == "/api/steps":
            email = (qs.get("email") or [""])[0].strip()
            pname = (qs.get("name") or [""])[0].strip()
            steps_list = get_user_journey_steps(user_email=email or None, passenger_name=pname or None)
            target_user = get_user_by_email(email) if email else None
            if not target_user and pname:
                for u_item in list_all_users():
                    if pname.lower() in (u_item.get("full_name") or "").lower():
                        target_user = u_item
                        break
            if not target_user:
                target_user = get_user_by_email("adham@mail.com")
            p_rec = (
                get_passport_by_email(target_user["email"])
                if target_user
                else get_passport_by_number("A5520194")
            ) or get_passport_by_number("A5520194")
            sec_x, pub_y = _citizen_keys(target_user["email"] if target_user else "adham@mail.com")
            passport_info = {
                "full_name": p_rec["full_name"] if p_rec else (target_user["full_name"] if target_user else "Adham"),
                "nationality": p_rec["nationality"] if p_rec else "Egyptian",
                "passport_number": p_rec["passport_number"] if p_rec else "A5520194",
                "expiry_date": p_rec["expiry_date"] if p_rec else "2031-06-20",
                "schnorr_public_y": pub_y,
            }
            ticket_info = {
                "passenger": passport_info["full_name"],
                "passport_number": passport_info["passport_number"],
                "flight_number": "CP 322",
                "destination": "London",
                "seat": "22D",
            }
            wf = run_complete_passport_and_flight_workflow(
                passport_info=passport_info,
                holder_secret_x=sec_x,
                ticket_info=ticket_info,
            )
            return self._send_json({
                "user": target_user,
                "passport": p_rec,
                "journey_steps": steps_list,
                "workflow": wf,
            })

        if path == "/api/bookings":
            email = (qs.get("email") or [None])[0]
            return self._send_json({"bookings": list_bookings(email)})

        # ---- MEMBER 3: AIRPORT CLEARANCE & BOARDING PASS GET ENDPOINTS ----
        if path == "/api/clearance/requests":
            email = (qs.get("email") or [None])[0]
            return self._send_json({"requests": CLEARANCE_SERVICE.list_enriched_requests(email)})
        if path == "/api/boarding-passes/download-doc":
            bp_id = (qs.get("id") or [""])[0].strip().upper()
            from airport.clearance_db import get_boarding_pass
            bp = get_boarding_pass(bp_id)
            if not bp:
                return self._send_json({"error": "Boarding pass not found."}, status=404)
            doc_body = f"""<!DOCTYPE html>
<html xmlns:o="urn:schemas-microsoft-com:office:office"
      xmlns:w="urn:schemas-microsoft-com:office:word"
      xmlns="http://www.w3.org/TR/REC-html40">
<head><meta charset="utf-8" /><title>Boarding Pass {bp['boarding_pass_id']}</title></head>
<body style="font-family:Arial,sans-serif;padding:24px;">
  <h2>CRYPTOAIR • DIGITAL BOARDING PASS</h2>
  <p><strong>Passenger Name:</strong> {bp['passenger_name']}</p>
  <p><strong>Passport Reference:</strong> {bp['passport_number']}</p>
  <p><strong>Flight Number:</strong> {bp['flight_number']}</p>
  <p><strong>Origin -&gt; Destination:</strong> {bp['origin']} -&gt; {bp['destination']}</p>
  <p><strong>Departure Date:</strong> {bp['departure_date']}</p>
  <p><strong>Booking Reference:</strong> {bp['booking_ref']}</p>
  <p><strong>Boarding Pass ID:</strong> {bp['boarding_pass_id']}</p>
  <p><strong>Status:</strong> {bp['clearance_status']}</p>
  <p><strong>ElGamal Digital Signature:</strong> VERIFIED</p>
</body>
</html>""".encode("utf-8-sig")
            self.send_response(200)
            self.send_header("Content-Type", "application/msword; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="' + bp['boarding_pass_id'] + '.doc"')
            self.send_header("Content-Length", str(len(doc_body)))
            self.end_headers()
            self.wfile.write(doc_body)
            return
        if path == "/api/boarding-passes":
            email = (qs.get("email") or [None])[0]
            from airport.clearance_db import list_boarding_passes
            return self._send_json({"boarding_passes": list_boarding_passes(email)})
        if path == "/api/clearance/audit":
            return self._send_json({"audit_logs": list_airport_audit_logs()})

        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self._read_json()
        except Exception:
            return self._send_json({"error": "Invalid JSON body."}, status=400)

        # ---- BOARDING PASS: Word (.docx) ticket download ----
        if path == "/api/ticket/docx":
            bp = data.get("boarding_pass")
            if not isinstance(bp, dict):
                return self._send_json({"error": "boarding_pass is required."}, status=400)
            body = build_ticket_docx(bp, str(data.get("qr_png", "") or ""))
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return

        # ---- AUTH (SQLite RBAC) ----
        if path == "/api/login":
            email = str(data.get("email", "")).strip().lower()
            password = str(data.get("password", ""))
            user = authenticate_user(email, password)
            if not user:
                attempts = increment_attempt(f"login:{email or 'unknown'}")
                alert_msg = None
                if attempts > 10:
                    alert_msg = (
                        f"SECURITY ALERT: Account '{email or 'unknown'}' exceeded 10 failed login attempts "
                        f"({attempts} tries) — Possible Brute-Force Attack!"
                    )
                    add_security_alert("CRITICAL", "BRUTE_FORCE_LOGIN", email or "unknown", alert_msg)
                return self._send_json(
                    {"error": "Invalid email or password.", "attempts": attempts, "security_alert": alert_msg},
                    status=401,
                )
            reset_attempt(f"login:{email}")
            record_journey_step(
                user_email=user["email"],
                passenger_name=user["full_name"],
                step_number=1,
                stage="Entered Application & Logged In",
                detail=f"{user['full_name']} logged into CryptoAir ({user['role']}).",
                formula=f"Email: {user['email']} | Schnorr y = {user.get('holder_public_y')}",
                passport_number=user.get("passport_number"),
            )
            return self._send_json({"user": user})

        if path == "/api/register":
            required = ("full_name", "email", "password")
            if any(not str(data.get(k, "")).strip() for k in required):
                return self._send_json({"error": "Please fill in all required fields."}, status=400)
            user, err = register_user(data)
            if err:
                return self._send_json({"error": err}, status=409)
            return self._send_json({"user": user}, status=201)

        # ---- MEMBER 1: GOVERNMENT AUTHORITY ----
        if path == "/api/gov/issue":
            try:
                pnum = str(data.get("passport_number", "")).strip().upper()
                if get_passport_by_number(pnum):
                    return self._send_json({"error": f"Passport number {pnum} has already been issued."}, status=409)
                priv, pub = load_or_create_keys()
                kid = key_id(pub)
                user_email = str(data.get("user_email", "")).strip().lower() or None
                linked_user = get_user_by_email(user_email) if user_email else None
                custom_key = str(data.get("holder_public_key", "")).strip()
                if custom_key.isdigit():
                    holder_y = int(custom_key)
                elif linked_user:
                    holder_y = int(linked_user["holder_public_y"])
                else:
                    holder_y = DEFAULT_PUBLIC_Y
                holder_key_str = custom_key if custom_key else f"SCHNORR-Y:{holder_y}"

                passport_data = {
                    "full_name": str(data.get("full_name", "")).strip(),
                    "nationality": str(data.get("nationality", "Egyptian")).strip(),
                    "passport_number": pnum,
                    "date_of_birth": str(data.get("date_of_birth") or data.get("dob") or "2000-01-01").strip(),
                    "issue_date": str(data.get("issue_date", "")).strip(),
                    "expiry_date": str(data.get("expiry_date", "")).strip(),
                    "issuer_id": str(data.get("issuer_id", "GOV-DEMO-001")).strip(),
                    "holder_public_key": holder_key_str,
                }
                envelope = create_signed_passport(passport_data, priv, key_id=kid)
                save_issued_passport(passport_data, envelope, user_email=user_email, holder_y=holder_y)
                issued_p = _with_holder_key(get_passport_by_number(pnum))
                step_em = user_email or f"{pnum.lower()}@cryptoair.local"
                record_journey_step(
                    user_email=step_em,
                    passenger_name=passport_data["full_name"],
                    step_number=2,
                    stage="Government Portal: RSA Passport Issued",
                    detail=f"Government issued digital passport {pnum} for {passport_data['full_name']} (expires {passport_data['expiry_date']}).",
                    formula=f"Passport: {pnum} | Key ID: {kid} | Schnorr Public y = {holder_y}",
                    passport_number=pnum,
                )
                return self._send_json({"passport": issued_p}, status=201)
            except ValueError as exc:
                return self._send_json({"error": str(exc)}, status=400)

        if path == "/api/gov/revoke":
            pnum = str(data.get("passport_number", "")).strip().upper()
            updated = revoke_passport(pnum)
            if not updated:
                return self._send_json({"error": "Passport not found."}, status=404)
            return self._send_json({"passport": updated})

        if path == "/api/gov/verify":
            envelope = data.get("envelope")
            if not isinstance(envelope, dict):
                return self._send_json({"error": "Provide a valid passport JSON file."}, status=400)
            claimed = envelope.get("key_id")
            all_keys = all_public_keys()
            candidates = [(k, st_, p_) for k, st_, p_ in all_keys if k == claimed] if claimed else all_keys
            result, used = None, None
            for k, st_, p_ in candidates:
                attempt = verify_signed_passport(envelope, p_)
                if result is None or attempt["valid"]:
                    result, used = attempt, (k, st_)
                if attempt["valid"]:
                    break
            if result is None:
                _, pub = load_or_create_keys()
                result = verify_signed_passport(envelope, pub)
            key_known = bool(candidates)
            p_inner = envelope.get("passport") if isinstance(envelope.get("passport"), dict) else {}
            expired = False
            try:
                expired = date.fromisoformat(str(p_inner.get("expiry_date", ""))) < date.today()
            except ValueError:
                expired = True
            reg_rec = get_passport_by_number(str(p_inner.get("passport_number", "")))
            registered = bool(reg_rec and reg_rec["envelope"].get("passport_sha256") == envelope.get("passport_sha256"))
            revoked = bool(reg_rec and reg_rec.get("status") == "Revoked")
            all_ok = bool(result["valid"] and key_known and not expired and registered and not revoked)
            return self._send_json({
                "all_ok": all_ok,
                "passport": p_inner,
                "checks": [
                    {"name": "Content unchanged", "desc": "The details match what was issued.", "ok": bool(result["hash_valid"])},
                    {
                        "name": "Signing key recognised",
                        "desc": "The key that signed this passport is on record." + (f" Key {used[0]} ({used[1].lower()})." if used and key_known else ""),
                        "ok": key_known,
                    },
                    {"name": "Issued by this authority", "desc": "The government signature is genuine.", "ok": bool(result["signature_valid"])},
                    {"name": "Within validity period", "desc": "The passport has not expired.", "ok": not expired},
                    {"name": "Found in registry", "desc": "A matching record exists in the registry.", "ok": registered},
                    {"name": "Not revoked", "desc": "The passport has not been cancelled.", "ok": bool(registered and not revoked)},
                ],
            })

        if path == "/api/gov/rotate":
            load_or_create_keys(rotate=True)
            return self._send_json(_gov_key_info())

        # ---- MEMBER 2: CITIZEN SCHNORR ZKP DEMO ----
        if path == "/api/citizen/rotate":
            email = str(data.get("email", "")).strip().lower()
            res = rotate_user_schnorr_keys(email)
            if not res:
                return self._send_json({"error": "User not found."}, status=404)
            return self._send_json(res)

        if path == "/api/citizen/handshake":
            email = str(data.get("email", "")).strip().lower()
            mode = str(data.get("mode", "genuine"))
            u = get_user_by_email(email)
            p_rec = get_passport_by_email(email) or (list_all_passports()[0] if list_all_passports() else None)
            pnum = p_rec["passport_number"] if p_rec else "A9048215"
            pname = p_rec["full_name"] if p_rec else (u["full_name"] if u else "Citizen")
            exp_date = p_rec["expiry_date"] if p_rec else "2030-12-31"
            gov_env = p_rec["envelope"] if p_rec else None
            gov_st = p_rec.get("status", "Active") if p_rec else "Active"
            raw_u = get_user_by_passport(pnum)
            sec_x = int(raw_u["holder_secret_x"]) if raw_u else DEFAULT_SECRET_X
            pub_y = int(raw_u["holder_public_y"]) if raw_u else DEFAULT_PUBLIC_Y

            rec = VERIFIER.run_full_protocol(
                passenger={
                    "name": pname, "nationality": "Egyptian",
                    "passport_number": pnum, "expiry_date": exp_date,
                    "flight": "MS 777", "destination": "London (LHR)",
                },
                gov_envelope=gov_env,
                gov_status=gov_st,
                holder_secret_x=sec_x,
                holder_public_y=pub_y,
                scenario_label=f"ZKP Mutual Handshake ({mode})",
                fake_terminal=(mode == "fake_terminal"),
                reused_key=(mode == "replay"),
            )
            return self._send_json({"record": rec})

        if path == "/api/citizen/keypair":
            raw = str(data.get("email") or data.get("citizen_name") or data.get("identity") or "").strip().lower()
            email = raw if "@" in raw else ""
            res = generate_and_sync_citizen_keypair(email or None)
            return self._send_json({
                "identity_key": email or raw or "default-citizen",
                "email": email,
                "public_key": str(res["y"]),
                "schnorr": {"y": str(res["y"])},
            })

        if path == "/api/citizen/prove":
            raw = str(data.get("email") or data.get("citizen_name") or "").strip().lower()
            email = raw if "@" in raw else ""
            simulate_impostor = bool(data.get("impostor", False))
            secret_x, public_y = _citizen_keys(email)
            used_x = secret_x
            if simulate_impostor:
                used_x = secret_x
                while used_x == secret_x:
                    used_x = secrets.randbelow(DEFAULT_Q - 1) + 1
            r, t = generate_commitment()
            c = generate_challenge()
            s_resp = calculate_response(used_x, r, c)
            valid = bool(verify_proof(public_y, t, c, s_resp))
            return self._send_json({
                "valid": valid,
                "impostor": simulate_impostor,
                "public_y": str(public_y),
                "commitment_t": str(t),
                "challenge_c": str(c),
                "response_s": str(s_resp),
            })

        # ---- FLIGHT BOOKING (PENDING AIRPORT CLEARANCE) ----
        if path == "/api/bookings":
            try:
                b = create_booking(data)
                u_rec = get_user_by_email(b["user_email"])
                p_rec = get_passport_by_email(b["user_email"])
                clr = CLEARANCE_SERVICE.submit_clearance_request(
                    booking=b, passport_record=p_rec, user_record=u_rec
                )
                record_journey_step(
                    user_email=b["user_email"],
                    passenger_name=b["passenger_name"],
                    step_number=3,
                    stage="Flight Booking Confirmed",
                    detail=f"{b['passenger_name']} booked flight {b['flight_id']} ({b['from_city']} -> {b['to_city']}, Ref {b['ref']}).",
                    formula=f"Booking Ref: {b['ref']} | Flight: {b['flight_id']} | Date: {b['depart_date']}",
                    passport_number=(u_rec.get("passport_number") if u_rec else None),
                )
                return self._send_json({"booking": b, "clearance": clr}, status=201)
            except Exception as exc:
                return self._send_json({"error": f"Booking failed: {exc}"}, status=400)

        # ---- MEMBER 3: AIRPORT CLEARANCE, DOCS & BOARDING PASS ENDPOINTS ----
        if path == "/api/clearance/submit":
            booking_ref = str(data.get("booking_ref", "")).strip().upper()
            b = _find_booking(booking_ref)
            u_email = str(data.get("user_email", "") or (b["user_email"] if b else "")).strip().lower()
            u_rec = get_user_by_email(u_email) if u_email else None
            pnum = str(data.get("passport_number", "") or (u_rec["passport_number"] if u_rec and u_rec.get("passport_number") else "")).strip().upper()
            p_rec = get_passport_by_number(pnum) if pnum else (get_passport_by_email(u_email) if u_email else None)
            req_obj = CLEARANCE_SERVICE.submit_clearance_request(
                booking=b,
                passport_record=p_rec,
                user_record=u_rec,
                fallback_info=data,
                force_rsa_invalid=bool(data.get("force_rsa_invalid", False)),
                force_schnorr_invalid=bool(data.get("force_schnorr_invalid", False)),
            )
            return self._send_json({"request": req_obj}, status=201)

        if path == "/api/clearance/documents":
            req_id = str(data.get("request_id", "")).strip()
            doc_type = str(data.get("doc_type", "Vaccination Certificate")).strip()
            file_name = str(data.get("file_name", "document.pdf")).strip()
            content_b64 = str(data.get("content_base64", "")).strip()
            doc, err = CLEARANCE_SERVICE.upload_travel_document(req_id, doc_type, file_name, content_b64)
            if err:
                return self._send_json({"error": err}, status=400)
            return self._send_json({"document": doc, "request": CLEARANCE_SERVICE.get_enriched_request(req_id)}, status=201)

        if path == "/api/clearance/documents/review":
            doc_id = str(data.get("doc_id", "")).strip()
            rev_status = str(data.get("review_status", "")).strip()
            notes = str(data.get("notes", "")).strip()
            officer_email = str(data.get("officer_email", "officer@egate.gov")).strip()
            updated_req, err = CLEARANCE_SERVICE.officer_review_document(doc_id, rev_status, notes, officer_email)
            if err:
                return self._send_json({"error": err}, status=400)
            return self._send_json({"request": updated_req})

        if path == "/api/clearance/decide":
            req_id = str(data.get("request_id", "")).strip()
            decision = str(data.get("decision", "")).strip().upper()
            notes = str(data.get("notes", "")).strip()
            officer_email = str(data.get("officer_email", "officer@egate.gov")).strip()
            out, err = CLEARANCE_SERVICE.officer_decide_clearance(req_id, decision, notes, officer_email)
            if err:
                return self._send_json({"error": err}, status=400)
            return self._send_json(out)

        if path == "/api/boarding-passes/verify":
            bp_id = str(data.get("boarding_pass_id", "")).strip().upper()
            verified_by = str(data.get("verified_by", "officer@egate.gov")).strip()
            tampered = data.get("tampered_data") if isinstance(data.get("tampered_data"), dict) else None
            mark_used = bool(data.get("mark_used", False))
            res = CLEARANCE_SERVICE.verify_boarding_pass_record(
                boarding_pass_id=bp_id,
                verified_by=verified_by,
                tampered_data=tampered,
                mark_used_on_valid=mark_used,
            )
            return self._send_json(res)

        if path == "/api/boarding-passes/revoke":
            bp_id = str(data.get("boarding_pass_id", "")).strip().upper()
            actor = str(data.get("actor", "officer@egate.gov")).strip()
            bp, err = CLEARANCE_SERVICE.revoke_boarding_pass(bp_id, actor)
            if err:
                return self._send_json({"error": err}, status=404)
            return self._send_json({"boarding_pass": bp})

        # ---- AIRPORT e-GATE & ELGAMAL ----
        if path == "/api/keys/regenerate":
            new_kp = VERIFIER.regenerate_keys(bits=48)
            CLEARANCE_SERVICE.elgamal_keypair = new_kp
            return self._send_json(_airport_key_dict())

        if path == "/api/terminal":
            tid = str(data.get("terminal_id", "")).strip()
            if tid:
                VERIFIER.terminal_id = tid
            return self._send_json(_airport_key_dict())

        if path == "/api/verify":
            passenger = {
                "name": str(data.get("name", "")).strip(),
                "nationality": str(data.get("nationality", "")).strip(),
                "passport_number": str(data.get("passport_number", "")).strip().upper(),
                "expiry_date": str(data.get("expiry_date", "")).strip(),
                "flight": str(data.get("flight", "")).strip().upper(),
                "origin": str(data.get("origin", "Cairo (CAI)")).strip() or "Cairo (CAI)",
                "destination": str(data.get("destination", "")).strip(),
                "departure_date": str(data.get("departure_date", "")).strip(),
                "booking_ref": str(data.get("booking_ref", "")).strip(),
            }
            pnum = passenger["passport_number"]
            target_label = f"{passenger['name']} ({pnum})"
            triggered_alerts = []

            gate_attempts = increment_attempt(f"gate:{pnum}")
            if gate_attempts > 10:
                triggered_alerts.append(add_security_alert(
                    "CRITICAL", "EXCESSIVE_GATE_ATTEMPTS", target_label,
                    f"Excessive e-Gate entry attempts detected ({gate_attempts} tries > 10 limit) for passport {pnum}.",
                ))

            gov_rec = get_passport_by_number(pnum)
            gov_env = gov_rec["envelope"] if gov_rec else None
            gov_status = gov_rec.get("status", "Active") if gov_rec else "Active"
            u_rec = get_user_by_passport(pnum)
            sec_x = int(u_rec["holder_secret_x"]) if u_rec else DEFAULT_SECRET_X
            pub_y = int(gov_rec["holder_public_y"]) if gov_rec else (int(u_rec["holder_public_y"]) if u_rec else DEFAULT_PUBLIC_Y)

            # Retrying after Clear must work: a previous successful pass no longer blocks the gate.
            already_used = False
            exp_ok, _ = check_passport_expiry(passenger["expiry_date"])

            if gov_status == "Revoked":
                rec = VERIFIER.run_full_protocol(
                    passenger, gov_envelope=gov_env, gov_status="Revoked",
                    holder_secret_x=sec_x, holder_public_y=pub_y,
                    scenario_label="Revoked Passport Blocked",
                )
                triggered_alerts.append(add_security_alert(
                    "CRITICAL", "REVOKED_PASSPORT", target_label,
                    f"Revoked passport {pnum} attempted to cross the airport e-Gate and was blocked.",
                ))
            elif already_used:
                rec = VERIFIER.run_full_protocol(
                    passenger, gov_envelope=gov_env, gov_status=gov_status,
                    holder_secret_x=sec_x, holder_public_y=pub_y,
                    scenario_label="Reused Key / Replay Blocked", reused_key=True,
                )
                triggered_alerts.append(add_security_alert(
                    "CRITICAL", "REUSED_KEY_REPLAY", target_label,
                    f"Already-used cryptographic key / replay attempt blocked for passport {pnum}.",
                ))
            elif not gov_env:
                rec = VERIFIER.run_full_protocol(
                    passenger, gov_envelope=None, gov_status="Active",
                    holder_secret_x=sec_x, holder_public_y=pub_y,
                    scenario_label="Unregistered / Forged Passport",
                )
                triggered_alerts.append(add_security_alert(
                    "HIGH", "FORGED_RSA_SIGNATURE", target_label,
                    f"Passport {pnum} has no valid Government RSA-PSS signature in the official registry.",
                ))
            elif not exp_ok:
                rec = VERIFIER.run_full_protocol(
                    passenger, gov_envelope=gov_env, gov_status=gov_status,
                    holder_secret_x=sec_x, holder_public_y=pub_y,
                    scenario_label="Passenger e-Gate Check-In",
                )
                triggered_alerts.append(add_security_alert(
                    "MEDIUM", "EXPIRED_PASSPORT", target_label,
                    f"Expired passport ({passenger['expiry_date']}) attempted to pass through e-Gate.",
                ))
            else:
                rec = VERIFIER.run_full_protocol(
                    passenger, gov_envelope=gov_env, gov_status=gov_status,
                    holder_secret_x=sec_x, holder_public_y=pub_y,
                    scenario_label="Passenger e-Gate Check-In",
                )

            edu_passport_info = {
                "full_name": passenger["name"],
                "nationality": passenger.get("nationality", "Egyptian"),
                "passport_number": passenger["passport_number"],
                "expiry_date": passenger["expiry_date"],
                "schnorr_public_y": pub_y,
            }
            edu_ticket_info = {
                "passenger": passenger["name"],
                "passport_number": passenger["passport_number"],
                "flight_number": passenger.get("flight", "CP 322"),
                "destination": passenger.get("destination", "London"),
                "seat": "22D",
            }
            sim_impostor = None if rec.get("granted") else ((sec_x % (EDU_SCHNORR_Q - 1)) + 1)
            edu_wf = run_complete_passport_and_flight_workflow(
                passport_info=edu_passport_info,
                holder_secret_x=sec_x,
                ticket_info=edu_ticket_info,
                simulate_impostor_x=sim_impostor,
            )
            rec["educationalWorkflow"] = edu_wf
            rec["math"]["eduRsaH"] = str(edu_wf["rsa"]["hash_H"])
            rec["math"]["eduRsaS"] = str(edu_wf["rsa"]["signature_S"])
            rec["math"]["eduRsaHPrime"] = str(edu_wf["rsa"]["verification"]["recovered_H_prime"])
            rec["math"]["eduSchnorrT"] = str(edu_wf["schnorr"]["commitment"]["commitment_t"])
            rec["math"]["eduSchnorrC"] = str(edu_wf["schnorr"]["challenge"]["challenge_c"])
            rec["math"]["eduSchnorrS"] = str(edu_wf["schnorr"]["response"]["response_s"])
            rec["math"]["eduElgamalR"] = str(edu_wf["elgamal"]["signing"]["r"])
            rec["math"]["eduElgamalS"] = str(edu_wf["elgamal"]["signing"]["s"])
            rec["math"]["eduAirlineLhs"] = str(edu_wf["elgamal"]["airline_verification"]["lhs"])
            rec["math"]["eduAirlineRhs"] = str(edu_wf["elgamal"]["airline_verification"]["rhs"])

            step_email = (u_rec["email"] if u_rec else f"{pnum.lower()}@cryptoair.local")
            for st_item in edu_wf["steps"]:
                record_journey_step(
                    user_email=step_email,
                    passenger_name=passenger["name"],
                    step_number=st_item["step"],
                    stage=st_item["stage"],
                    detail=st_item["summary"],
                    formula=st_item["math"],
                    status="COMPLETED" if st_item["ok"] else "FAILED",
                    passport_number=pnum,
                )
            save_audit_log(rec)
            if rec.get("granted") and rec.get("boarding_pass"):
                from airport.clearance_db import save_signed_boarding_pass
                bp = rec["boarding_pass"]
                save_signed_boarding_pass({
                    **bp,
                    "request_id": f"GATE-{rec['sessionId'][:8]}",
                    "user_email": (u_rec["email"] if u_rec else ""),
                })
            return self._send_json({"record": rec, "alerts": triggered_alerts, "gate_attempts": gate_attempts}, status=201)

        return self._send_json({"error": "Not found."}, status=404)

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path == "/api/logs":
            clear_audit_logs()
            VERIFIER.sessions.clear()
            return self._send_json({"cleared": True})
        if path == "/api/alerts":
            clear_security_alerts()
            return self._send_json({"cleared": True})
        return self._send_json({"error": "Not found."}, status=404)

    def log_message(self, format, *args):
        print(f"[CryptoAir Unified] {format % args}")


def main():
    init_db(VERIFIER)
    CLEARANCE_SERVICE.elgamal_keypair = VERIFIER.keypair
    url = f"http://localhost:{PORT}"
    print("=" * 64)
    print("  CryptoAir Unified System (Member 3 Clearance & Boarding Pass)")
    print("  BUILD    : v44 (no crypto names for regular users)")
    print(f"  Database : {os.path.join(BASE_DIR, 'cryptopassport.db')}")
    print(f"  Open URL : {url}")
    print("  Press Ctrl+C to stop.")
    print("=" * 64)
    server = ThreadingHTTPServer(("127.0.0.1", PORT), UnifiedHandler)
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
