import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from phonekeyd.enroll_qr import enroll_payload
from phonekeyd.multitenant import MultiUserRegistry, PhoneKeyError


class EnrollQrTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = MultiUserRegistry(Path(self.tmp.name) / "devices.json")
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.public_der = self.private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.key_b64 = base64.b64encode(self.public_der).decode("ascii")
        self.fingerprint = ":".join(f"{b:02X}" for b in hashlib.sha256(self.public_der).digest())
        self.payload = {
            "type": "phonekey-enroll-v1",
            "device_id": "test-phone",
            "algorithm": "ECDSA-P256-SHA256",
            "public_key_der_base64": self.key_b64,
            "fingerprint_sha256": self.fingerprint,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_enroll_valid_payload_for_current_user(self):
        device_id, fingerprint = enroll_payload(json.dumps(self.payload), "rena", self.registry)
        self.assertEqual(device_id, "test-phone")
        self.assertEqual(fingerprint, self.fingerprint)
        self.assertEqual(self.registry.get("rena", "test-phone").username, "rena")
        with self.assertRaises(PhoneKeyError):
            self.registry.get("another-user", "test-phone")

    def test_reject_fingerprint_mismatch(self):
        self.payload["fingerprint_sha256"] = ":".join(["00"] * 32)
        with self.assertRaises(PhoneKeyError):
            enroll_payload(json.dumps(self.payload), "rena", self.registry)

    def test_reject_unknown_payload_type(self):
        self.payload["type"] = "other"
        with self.assertRaises(PhoneKeyError):
            enroll_payload(json.dumps(self.payload), "rena", self.registry)

    def test_reject_duplicate_device(self):
        text = json.dumps(self.payload)
        enroll_payload(text, "rena", self.registry)
        with self.assertRaises(PhoneKeyError):
            enroll_payload(text, "rena", self.registry)


if __name__ == "__main__":
    unittest.main()
