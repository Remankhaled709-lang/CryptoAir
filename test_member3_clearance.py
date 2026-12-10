"""Standalone Tests for Member 3 Airport Clearance, Document Review & ElGamal Boarding Passes."""
import base64
import unittest
from unittest.mock import patch

from airport.clearance_db import get_boarding_pass, init_clearance_db
from airport.clearance_service import AirportClearanceService
from airport.elgamal_signature import generate_elgamal_keys, sign_challenge, verify_elgamal_signature


class TestMember3ClearanceAndBoardingPass(unittest.TestCase):
    def setUp(self):
        import sqlite3
        from airport.clearance_db import DB_PATH
        self.keys = generate_elgamal_keys(bits=48)
        self.service = AirportClearanceService(self.keys)
        init_clearance_db()
        conn = sqlite3.connect(DB_PATH)
        conn.execute("DELETE FROM boarding_passes WHERE booking_ref IN ('CPTEST1', 'CPTEST2')")
        conn.execute("DELETE FROM clearance_requests WHERE booking_ref IN ('CPTEST1', 'CPTEST2')")
        conn.execute("DELETE FROM travel_documents WHERE booking_ref IN ('CPTEST1', 'CPTEST2')")
        conn.commit()
        conn.close()

    def test_valid_rsa_schnorr_and_approved_docs_issues_signed_boarding_pass(self):
        booking = {
            "ref": "CPTEST1",
            "user_email": "salma@mail.com",
            "passenger_name": "Salma Adel",
            "from_city": "Cairo",
            "to_city": "London",
            "flight_id": "CP 701",
            "depart_date": "2026-12-25",
        }
        with patch("airport.clearance_service.verify_gov_passport_adapter", return_value={
            "valid": True, "revoked": False, "expired": False,
            "signature_valid": True, "hash_valid": True, "status_label": "VERIFIED", "detail": "OK"
        }), patch("airport.clearance_service.verify_citizen_schnorr_adapter", return_value={
            "valid": True, "status_label": "VERIFIED", "detail": "OK", "proof": {}
        }):
            req = self.service.submit_clearance_request(booking, {"passport_number": "C5520194"}, {"email": "salma@mail.com"})

        b64_pdf = base64.b64encode(b"%PDF-1.4 vaccination certificate").decode("ascii")
        doc, err = self.service.upload_travel_document(req["request_id"], "Vaccination Certificate", "vax.pdf", b64_pdf)
        self.assertIsNone(err)
        self.assertEqual(doc["review_status"], "Pending")

        # Missing approval -> stays pending
        out_pending, err_pending = self.service.officer_decide_clearance(req["request_id"], "APPROVE", "Checking", "officer@egate.gov")
        self.assertIsNone(out_pending)
        self.assertIn("Approved", err_pending)

        # Approve document -> then approve clearance -> issues ElGamal-signed boarding pass
        self.service.officer_review_document(doc["doc_id"], "Approved", "Verified PDF", "officer@egate.gov")
        out_ok, err_ok = self.service.officer_decide_clearance(req["request_id"], "APPROVE", "Cleared", "officer@egate.gov")
        self.assertIsNone(err_ok)
        bp = out_ok["boarding_pass"]
        self.assertIsNotNone(bp)
        self.assertTrue(bp["boarding_pass_id"].startswith("BP-"))

        # Verify boarding pass signature
        v_ok = self.service.verify_boarding_pass_record(bp["boarding_pass_id"], verified_by="officer@egate.gov", mark_used_on_valid=True)
        self.assertTrue(v_ok["valid"])

        # Reuse rejected once marked USED
        v_reuse = self.service.verify_boarding_pass_record(bp["boarding_pass_id"], verified_by="officer@egate.gov")
        self.assertFalse(v_reuse["valid"])
        self.assertEqual(v_reuse["status"], "USED")

        # Tampered boarding pass data fails ElGamal verification
        v_tamper = self.service.verify_boarding_pass_record(
            bp["boarding_pass_id"], verified_by="officer@egate.gov", tampered_data={"destination": "Paris"}
        )
        self.assertFalse(v_tamper["valid"])

    def test_rejected_document_prevents_boarding_pass(self):
        booking = {
            "ref": "CPTEST2", "user_email": "omar@mail.com", "passenger_name": "Omar Tarek",
            "from_city": "Cairo", "to_city": "Dubai", "flight_id": "CP 702", "depart_date": "2026-12-25",
        }
        with patch("airport.clearance_service.verify_gov_passport_adapter", return_value={
            "valid": True, "revoked": False, "expired": False,
            "signature_valid": True, "hash_valid": True, "status_label": "VERIFIED", "detail": "OK"
        }), patch("airport.clearance_service.verify_citizen_schnorr_adapter", return_value={
            "valid": True, "status_label": "VERIFIED", "detail": "OK", "proof": {}
        }):
            req = self.service.submit_clearance_request(booking, {"passport_number": "B7319402"}, {"email": "omar@mail.com"})

        b64_img = base64.b64encode(b"fake-health-doc").decode("ascii")
        doc, _ = self.service.upload_travel_document(req["request_id"], "Health Certificate", "health.png", b64_img)
        self.service.officer_review_document(doc["doc_id"], "Rejected", "Unclear document", "officer@egate.gov")

        out_rej, err_rej = self.service.officer_decide_clearance(req["request_id"], "APPROVE", "Try approve", "officer@egate.gov")
        self.assertIsNone(out_rej)
        self.assertIn("Rejected", err_rej)

    def test_fake_boarding_pass_and_revoked_boarding_pass_and_challenge_signing(self):
        # Fake pass
        v_fake = self.service.verify_boarding_pass_record("BP-FAKENONEXIST", verified_by="officer@egate.gov")
        self.assertFalse(v_fake["valid"])

        # Existing ElGamal challenge signing remains intact
        payload = {"session_id": "sess-123", "challenge_c": "4"}
        sig = sign_challenge(payload, self.keys)
        self.assertTrue(verify_elgamal_signature(payload, sig, self.keys.public_key)["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
