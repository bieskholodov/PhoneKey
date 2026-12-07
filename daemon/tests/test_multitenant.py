import base64, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from phonekeyd.multitenant import MultiUserRegistry, ChallengeVerifier, PhoneKeyError

class MultiUserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = MultiUserRegistry(Path(self.tmp.name) / "devices.json")
        self.now = [1000]
        self.verifier = ChallengeVerifier(self.registry, clock=lambda: self.now[0])
        self.alice = ed25519.Ed25519PrivateKey.generate()
        self.bob = ed25519.Ed25519PrivateKey.generate()
        self.enroll("alice", "alice-phone", self.alice)
        self.enroll("bob", "bob-phone", self.bob)
    def tearDown(self): self.tmp.cleanup()
    def enroll(self, user, device, private):
        if isinstance(private, ed25519.Ed25519PrivateKey):
            pub = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        else:
            pub = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.registry.enroll(user, device, base64.b64encode(pub).decode())
    def sign(self, challenge, private):
        msg = challenge.signed_message()
        sig = private.sign(msg) if isinstance(private, ed25519.Ed25519PrivateKey) else private.sign(msg, ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(sig).decode()
    def test_cross_user_isolation(self):
        with self.assertRaises(PhoneKeyError): self.verifier.issue("bob", "alice-phone")
    def test_valid_signature(self):
        c = self.verifier.issue("alice", "alice-phone")
        self.assertTrue(self.verifier.verify(c.challenge_id, "alice", "alice-phone", self.sign(c, self.alice)))
    def test_single_use_challenge(self):
        c = self.verifier.issue("alice", "alice-phone"); sig = self.sign(c, self.alice)
        self.verifier.verify(c.challenge_id, "alice", "alice-phone", sig)
        with self.assertRaises(PhoneKeyError): self.verifier.verify(c.challenge_id, "alice", "alice-phone", sig)
    def test_wrong_phone_signature(self):
        c = self.verifier.issue("alice", "alice-phone")
        with self.assertRaises(PhoneKeyError): self.verifier.verify(c.challenge_id, "alice", "alice-phone", self.sign(c, self.bob))
    def test_expired_challenge(self):
        c = self.verifier.issue("alice", "alice-phone"); self.now[0] = c.expires_at + 1
        with self.assertRaises(PhoneKeyError): self.verifier.verify(c.challenge_id, "alice", "alice-phone", self.sign(c, self.alice))
    def test_revoked_device(self):
        self.registry.revoke("alice", "alice-phone")
        with self.assertRaises(PhoneKeyError): self.verifier.issue("alice", "alice-phone")
    def test_android_keystore_compatible_p256_signature(self):
        private = ec.generate_private_key(ec.SECP256R1())
        self.enroll("alice", "android-p256", private)
        c = self.verifier.issue("alice", "android-p256")
        self.assertTrue(self.verifier.verify(c.challenge_id, "alice", "android-p256", self.sign(c, private)))

if __name__ == "__main__": unittest.main()
