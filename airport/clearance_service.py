"""Member 3 Airport Clearance & Boarding Pass Issuance Service."""
import json
import secrets
import time

from airport.clearance_db import (
    get_boarding_pass,
    get_clearance_by_booking,
    get_clearance_request,
    list_boarding_passes,
    list_clearance_requests,
    list_documents_for_request,
    log_airport_event,
    record_boarding_pass_verification,
    review_document,
    save_clearance_request,
    save_officer_review,
    save_signed_boarding_pass,
    set_boarding_pass_status,
    update_clearance_status,
    validate_and_store_document,
)
from airport.elgamal_signature import ElGamalKeyPair, sign_boarding_pass, verify_boarding_pass
from airport.integration import (
    adapt_booking_to_clearance_context,
    verify_citizen_schnorr_adapter,
    verify_gov_passport_adapter,
)


class AirportClearanceService:
    def __init__(self, elgamal_keypair: ElGamalKeyPair):
        self.elgamal_keypair = elgamal_keypair

    def submit_clearance_request(
        self,
        booking: dict | None,
        passport_record: dict | None,
        user_record: dict | None,
        fallback_info: dict | None = None,
        force_rsa_invalid: bool = False,
        force_schnorr_invalid: bool = False,
    ) -> dict:
        """Create or refresh a clearance request linked to a booking ID using M1 & M2 adapters."""
        ctx = adapt_booking_to_clearance_context(booking, fallback=fallback_info)
        existing = get_clearance_by_booking(ctx["booking_ref"]) if ctx["booking_ref"] else None
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")

        pnum = (
            (passport_record.get("passport_number") if passport_record else None)
            or (user_record.get("passport_number") if user_record else None)
            or (fallback_info or {}).get("passport_number", "")
        ).upper()
        pname = (
            (passport_record.get("full_name") if passport_record else None)
            or (user_record.get("full_name") if user_record else None)
            or ctx["passenger_name"]
            or "Passenger"
        )
        u_email = (ctx["user_email"] or (user_record.get("email") if user_record else "") or "").lower()

        rsa_res = verify_gov_passport_adapter(passport_record, force_invalid=force_rsa_invalid)

        pub_y = int(passport_record.get("holder_public_y")) if (passport_record and passport_record.get("holder_public_y")) else (
            int(user_record.get("holder_public_y")) if (user_record and user_record.get("holder_public_y")) else 64
        )
        sec_x = int(user_record.get("holder_secret_x")) if (user_record and user_record.get("holder_secret_x")) else 6

        schnorr_res = verify_citizen_schnorr_adapter(
            public_y=pub_y,
            secret_x=sec_x,
            simulate_invalid=force_schnorr_invalid,
        )

        req_id = existing["request_id"] if existing else ("CLR-" + secrets.token_hex(5).upper())
        created_at = existing["created_at"] if existing else now_str
        cur_status = existing["clearance_status"] if existing and existing["clearance_status"] == "APPROVED" else "PENDING"

        req_obj = {
            "request_id": req_id,
            "booking_ref": ctx["booking_ref"],
            "user_email": u_email,
            "passenger_name": pname,
            "passport_number": pnum,
            "flight_number": ctx["flight_number"],
            "origin": ctx["origin"],
            "destination": ctx["destination"],
            "departure_date": ctx["departure_date"],
            "rsa_valid": rsa_res["valid"],
            "rsa_status": rsa_res["status_label"],
            "rsa_detail": rsa_res["detail"],
            "schnorr_valid": schnorr_res["valid"],
            "schnorr_status": schnorr_res["status_label"],
            "schnorr_detail": schnorr_res["detail"],
            "clearance_status": cur_status,
            "officer_notes": existing.get("officer_notes", "") if existing else "",
            "updated_at": now_str,
            "created_at": created_at,
        }
        save_clearance_request(req_obj)
        log_airport_event(
            "CLEARANCE_SUBMITTED",
            u_email or "passenger",
            req_id,
            f"Booking {ctx['booking_ref']} submitted for clearance (RSA={rsa_res['status_label']}, Schnorr={schnorr_res['status_label']})",
        )
        return self.get_enriched_request(req_id)

    def get_enriched_request(self, request_id: str) -> dict | None:
        req = get_clearance_request(request_id)
        if not req:
            return None
        docs = list_documents_for_request(request_id)
        bps = [b for b in list_boarding_passes() if b["request_id"] == request_id]
        return {
            **req,
            "rsa_valid": bool(req["rsa_valid"]),
            "schnorr_valid": bool(req["schnorr_valid"]),
            "documents": docs,
            "boarding_pass": bps[0] if bps else None,
        }

    def list_enriched_requests(self, user_email: str | None = None) -> list[dict]:
        items = list_clearance_requests(user_email=user_email)
        return [self.get_enriched_request(r["request_id"]) for r in items]

    def upload_travel_document(self, request_id: str, doc_type: str, file_name: str, content_base64: str):
        req = get_clearance_request(request_id)
        if not req:
            return None, "Clearance request not found."
        doc, err = validate_and_store_document(
            request_id=request_id,
            booking_ref=req["booking_ref"],
            user_email=req["user_email"],
            doc_type=doc_type,
            file_name=file_name,
            content_base64=content_base64,
        )
        if err:
            return None, err
        if req["clearance_status"] == "ADDITIONAL_DOCS_REQUIRED":
            update_clearance_status(request_id, "PENDING", "Additional travel document uploaded; awaiting officer review.")
        log_airport_event(
            "DOCUMENT_UPLOADED",
            req["user_email"],
            request_id,
            f"Uploaded {doc['doc_type']} ({doc['file_name']}, {doc['file_size']} bytes) -> {doc['doc_id']}",
        )
        return doc, None

    def officer_review_document(self, doc_id: str, review_status: str, notes: str, officer_email: str):
        doc, err = review_document(doc_id, review_status, notes)
        if err:
            return None, err
        if review_status == "Rejected":
            update_clearance_status(doc["request_id"], "REJECTED", notes or f"Document {doc_id} rejected by officer.")
        elif review_status == "Additional Documents Required":
            update_clearance_status(doc["request_id"], "ADDITIONAL_DOCS_REQUIRED", notes or "Additional documents required.")
        log_airport_event(
            "DOCUMENT_REVIEWED",
            officer_email,
            doc["request_id"],
            f"Document {doc_id} marked {review_status}",
        )
        return self.get_enriched_request(doc["request_id"]), None

    def officer_decide_clearance(self, request_id: str, decision: str, notes: str, officer_email: str):
        """Authorized Officer decision: APPROVE | REJECT | REQUEST_DOCS."""
        req = get_clearance_request(request_id)
        if not req:
            return None, "Clearance request not found."

        decision = decision.upper().strip()
        if decision not in ("APPROVE", "REJECT", "REQUEST_DOCS"):
            return None, "Invalid decision. Allowed: APPROVE, REJECT, REQUEST_DOCS."

        docs = list_documents_for_request(request_id)

        if decision == "APPROVE":
            if not req["rsa_valid"]:
                return None, f"Cannot approve clearance: Passport verification failed ({req['rsa_detail']})."
            if not req["schnorr_valid"]:
                return None, f"Cannot approve clearance: Schnorr ZKP verification failed ({req['schnorr_detail']})."
            if not docs:
                return None, "Cannot approve clearance: No required travel documents uploaded yet."
            if any(d["review_status"] == "Rejected" for d in docs):
                return None, "Cannot approve clearance: One or more submitted documents were Rejected."
            if any(d["review_status"] != "Approved" for d in docs):
                return None, "Cannot approve clearance: All submitted travel documents must be Approved first."

            update_clearance_status(request_id, "APPROVED", notes or "Cleared by authorized Airport Officer.")
            save_officer_review(request_id, officer_email, "APPROVE", notes or "Approved")
            log_airport_event("CLEARANCE_APPROVED", officer_email, request_id, notes or "Clearance approved")
            bp = self._issue_signed_boarding_pass(request_id, officer_email)
            return {"request": self.get_enriched_request(request_id), "boarding_pass": bp}, None

        if decision == "REJECT":
            update_clearance_status(request_id, "REJECTED", notes or "Rejected by Airport Officer.")
            save_officer_review(request_id, officer_email, "REJECT", notes or "Rejected")
            log_airport_event("CLEARANCE_REJECTED", officer_email, request_id, notes or "Clearance rejected")
            return {"request": self.get_enriched_request(request_id), "boarding_pass": None}, None

        # REQUEST_DOCS
        update_clearance_status(request_id, "ADDITIONAL_DOCS_REQUIRED", notes or "Additional travel documents required.")
        save_officer_review(request_id, officer_email, "REQUEST_DOCS", notes or "Additional documents required")
        log_airport_event("ADDITIONAL_DOCS_REQUESTED", officer_email, request_id, notes or "Additional docs requested")
        return {"request": self.get_enriched_request(request_id), "boarding_pass": None}, None

    def _issue_signed_boarding_pass(self, request_id: str, officer_email: str) -> dict:
        req = get_clearance_request(request_id)
        existing_list = [b for b in list_boarding_passes() if b["request_id"] == request_id]
        if existing_list:
            return existing_list[0]

        bp_id = "BP-" + secrets.token_hex(5).upper()
        issued_at = time.strftime("%Y-%m-%d %H:%M:%S")
        bp_data = {
            "boarding_pass_id": bp_id,
            "request_id": request_id,
            "booking_ref": req["booking_ref"],
            "user_email": req["user_email"],
            "passenger_name": req["passenger_name"],
            "passport_number": req["passport_number"],
            "flight_number": req["flight_number"],
            "origin": req["origin"],
            "destination": req["destination"],
            "departure_date": req["departure_date"],
            "clearance_status": "APPROVED",
            "issued_at": issued_at,
        }
        sig_bundle = sign_boarding_pass(bp_data, self.elgamal_keypair)
        qr_payload = json.dumps({
            "bp_id": bp_id,
            "booking_ref": req["booking_ref"],
            "passport_number": req["passport_number"],
            "flight": req["flight_number"],
            "R": sig_bundle["R"],
            "S": sig_bundle["S"],
        }, separators=(",", ":"))

        bp_record = {
            **bp_data,
            "signature": sig_bundle,
            "qr_payload": qr_payload,
            "status": "ISSUED",
            "used_at": None,
            "revoked_at": None,
        }
        save_signed_boarding_pass(bp_record)
        log_airport_event("BOARDING_PASS_ISSUED", officer_email, bp_id, f"ElGamal-signed boarding pass for {req['booking_ref']}")
        return bp_record

    def verify_boarding_pass_record(
        self,
        boarding_pass_id: str,
        verified_by: str = "officer",
        tampered_data: dict | None = None,
        mark_used_on_valid: bool = False,
    ) -> dict:
        """Verify an issued boarding pass using ElGamal Public Key + status (ISSUED/USED/REVOKED)."""
        bp = get_boarding_pass(boarding_pass_id)
        if not bp:
            res = {
                "valid": False,
                "boarding_pass_id": boarding_pass_id.upper(),
                "status": "NOT_FOUND",
                "reason": "Forged or unknown boarding pass ID: not found in system.",
            }
            record_boarding_pass_verification(boarding_pass_id, verified_by, False, res["reason"])
            log_airport_event("BOARDING_PASS_VERIFY_FAIL", verified_by, boarding_pass_id, res["reason"])
            return res

        candidate_pass = dict(bp)
        if isinstance(tampered_data, dict):
            candidate_pass.update(tampered_data)

        sig_check = verify_boarding_pass(candidate_pass, bp["signature"], self.elgamal_keypair.public_key)
        if not sig_check["valid"]:
            res = {
                "valid": False,
                "boarding_pass_id": bp["boarding_pass_id"],
                "status": bp["status"],
                "reason": f"Invalid or modified boarding pass signature: {sig_check['reason']}",
            }
            record_boarding_pass_verification(bp["boarding_pass_id"], verified_by, False, res["reason"])
            log_airport_event("BOARDING_PASS_TAMPERED", verified_by, bp["boarding_pass_id"], res["reason"])
            return res

        if bp["status"] == "REVOKED":
            res = {
                "valid": False,
                "boarding_pass_id": bp["boarding_pass_id"],
                "status": "REVOKED",
                "reason": "Boarding pass has been REVOKED.",
            }
            record_boarding_pass_verification(bp["boarding_pass_id"], verified_by, False, res["reason"])
            log_airport_event("BOARDING_PASS_REVOKED", verified_by, bp["boarding_pass_id"], res["reason"])
            return res

        if bp["status"] == "USED":
            res = {
                "valid": False,
                "boarding_pass_id": bp["boarding_pass_id"],
                "status": "USED",
                "reason": "Boarding pass has already been USED (reuse blocked).",
            }
            record_boarding_pass_verification(bp["boarding_pass_id"], verified_by, False, res["reason"])
            log_airport_event("BOARDING_PASS_REUSED", verified_by, bp["boarding_pass_id"], res["reason"])
            return res

        final_status = "ISSUED"
        if mark_used_on_valid:
            updated = set_boarding_pass_status(bp["boarding_pass_id"], "USED")
            final_status = updated["status"]

        res = {
            "valid": True,
            "boarding_pass_id": bp["boarding_pass_id"],
            "status": final_status,
            "reason": f"Valid ElGamal signature ({sig_check['reason']}) • Clearance APPROVED.",
            "boarding_pass": get_boarding_pass(bp["boarding_pass_id"]),
        }
        record_boarding_pass_verification(bp["boarding_pass_id"], verified_by, True, res["reason"])
        log_airport_event("BOARDING_PASS_VERIFIED", verified_by, bp["boarding_pass_id"], res["reason"])
        return res

    def revoke_boarding_pass(self, boarding_pass_id: str, actor: str):
        bp = get_boarding_pass(boarding_pass_id)
        if not bp:
            return None, "Boarding pass not found."
        updated = set_boarding_pass_status(boarding_pass_id, "REVOKED")
        log_airport_event("BOARDING_PASS_REVOKED_MANUAL", actor, boarding_pass_id, "Revoked by officer/admin")
        return updated, None
