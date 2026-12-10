"""End-to-End Integration Tests covering all 4 modules + SQLite RBAC."""
import unittest
import db
from airport.elgamal_signature import generate_elgamal_keys, verify_elgamal_signature
from airport.verification import AirportVerifier
from citizen.zero_knowledge import generate_holder_keys
from citizen.schnorr import compute_response, create_commitment, generate_schnorr_keypair, verify_schnorr_proof
from government.passport import create_signed_passport, verify_signed_passport
from government.store import key_id, load_or_create_keys


class TestUnifiedSystem(unittest.TestCase):
    def setUp(self):
        self.keys = generate_elgamal_keys(bits=48)
        self.verifier = AirportVerifier("CAI-INTL-GATE-07", self.keys, ttl_seconds=60)
        db.init_db(self.verifier)

    def test_member1_rsa_and_member2_schnorr_and_member3_elgamal_end_to_end(self):
        priv, pub = load_or_create_keys()
        x, y = generate_holder_keys()  # same Schnorr group the verifier uses
        kp = {"x": x, "y": y}
        p_data = {
            "full_name": "Test Traveler",
            "nationality": "Egyptian",
            "passport_number": "Z9999999",
            "date_of_birth": "1999-01-01",
            "issue_date": "2026-01-01",
            "expiry_date": "2031-01-01",
            "issuer_id": "EGY-GOV-CA-01",
            "holder_public_key": f"SCHNORR-Y:{kp['y']}",
        }
        env = create_signed_passport(p_data, priv, key_id=key_id(pub))
        self.assertTrue(verify_signed_passport(env, pub)["valid"])

        rec = self.verifier.run_full_protocol(
            passenger={
                "name": "Test Traveler", "nationality": "Egyptian",
                "passport_number": "Z9999999", "expiry_date": "2031-01-01",
                "flight": "MS 100", "destination": "Rome",
            },
            gov_envelope=env,
            holder_secret_x=kp["x"],
            holder_public_y=kp["y"],
        )
        self.assertTrue(rec["granted"])

    def test_impostor_schnorr_rejected(self):
        kp = generate_schnorr_keypair()
        r, t = create_commitment()
        wrong_x = (kp["x"] % 9) + 1
        if wrong_x == kp["x"]:
            wrong_x = (kp["x"] % 8) + 1
        s = compute_response(r, 3, wrong_x)
        self.assertFalse(verify_schnorr_proof(kp["y"], t, 3, s)["valid"])

    def test_rbac_roles_in_sqlite(self):
        self.assertEqual(db.authenticate_user("reman@egate.gov", "123456")["role"], "admin")
        self.assertEqual(db.authenticate_user("gov@egate.gov", "123456")["role"], "government")
        self.assertEqual(db.authenticate_user("officer@egate.gov", "123456")["role"], "officer")
        self.assertEqual(db.authenticate_user("salma@mail.com", "123456")["role"], "passenger")


if __name__ == "__main__":
    unittest.main(verbosity=2)
