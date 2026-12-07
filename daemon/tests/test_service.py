import base64
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from phonekeyd.multitenant import MultiUserRegistry, PhoneKeyError
from phonekeyd.server import PhoneKeyService


class ServiceDispatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.registry = MultiUserRegistry(root / "devices.json")
        self.private = ec.generate_private_key(ec.SECP256R1())
        public = self.private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.device_id = "test-phone"
        self.username = "test-user"
        self.registry.enroll(self.username, self.device_id, base64.b64encode(public).decode())
        self.service = PhoneKeyService(root / "runtime" / "phonekeyd.sock",
                                       root / "devices.json", uid=os.getuid())

    def tearDown(self):
        self.tmp.cleanup()

    def test_list_devices(self):
        result = self.service._dispatch({"op": "list_devices", "username": self.username})
        self.assertEqual(result["devices"], [{"device_id": self.device_id, "enabled": True}])

    def test_challenge_is_verified_once(self):
        issued = self.service._dispatch({
            "op": "issue_challenge", "username": self.username, "device_id": self.device_id
        })["challenge"]
        message = base64.b64decode(issued["signed_message_base64"])
        signature = self.private.sign(message, ec.ECDSA(hashes.SHA256()))
        request = {
            "op": "verify_challenge", "username": self.username,
            "device_id": self.device_id, "challenge_id": issued["challenge_id"],
            "signature_base64": base64.b64encode(signature).decode(),
        }
        self.assertTrue(self.service._dispatch(request)["verified"])
        with self.assertRaises(PhoneKeyError):
            self.service._dispatch(request)

    def test_revoke_prevents_new_challenge(self):
        self.service._dispatch({
            "op": "revoke_device", "username": self.username, "device_id": self.device_id
        })
        with self.assertRaises(PhoneKeyError):
            self.service._dispatch({
                "op": "issue_challenge", "username": self.username, "device_id": self.device_id
            })

    def test_rejects_path_like_username(self):
        with self.assertRaises(PhoneKeyError):
            self.service._dispatch({"op": "list_devices", "username": "../other"})


if __name__ == "__main__":
    unittest.main()
