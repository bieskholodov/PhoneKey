import base64
import http.client
import json
import ssl
import tempfile
import unittest
import subprocess
from unittest.mock import patch, Mock
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from phonekey_desktop.auth_test import AuthTestSession, _unlock_gnome_keyring


class AuthTestSessionTests(unittest.TestCase):
    def test_one_use_signature_round_trip_and_replay_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "devices.json"
            private_key = ec.generate_private_key(ec.SECP256R1())
            public_der = private_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            path.write_text(json.dumps({
                "schema": 1,
                "users": {"rena": {"huawei-test": {
                    "public_key": base64.b64encode(public_der).decode("ascii"),
                    "enabled": True,
                }}},
            }), encoding="utf-8")
            successes = []
            session = AuthTestSession(path, "rena", successes.append)
            try:
                payload = json.loads(session.payload())
                message = session.signed_message()
                signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
                body = json.dumps({
                    "type": "phonekey-auth-response-v1",
                    "challenge_id": payload["challenge_id"],
                    "username": "rena",
                    "device_id": "huawei-test",
                    "signature_base64": base64.b64encode(signature).decode("ascii"),
                }).encode("utf-8")
                context = ssl._create_unverified_context()
                connection = http.client.HTTPSConnection(
                    payload["host"], payload["port"], context=context, timeout=3
                )
                connection.connect()
                self.assertEqual(connection.sock.getpeercert(binary_form=True), session.cert_der)
                connection.request("POST", "/v1/verify", body=body, headers={
                    "Content-Type": "application/json",
                    "X-PhoneKey-Token": payload["token"],
                })
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                response.read()
                connection.close()
                self.assertEqual(successes, ["huawei-test"])

                replay = http.client.HTTPSConnection(
                    payload["host"], payload["port"], context=context, timeout=3
                )
                replay.request("POST", "/v1/verify", body=body, headers={
                    "Content-Type": "application/json",
                    "X-PhoneKey-Token": payload["token"],
                })
                replay_response = replay.getresponse()
                self.assertEqual(replay_response.status, 403)
                replay_response.read()
                replay.close()
            finally:
                session.close()

    def test_requires_exactly_one_enabled_device(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "devices.json"
            path.write_text(json.dumps({"schema": 1, "users": {"rena": {}}}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                AuthTestSession(path, "rena", lambda _device: None)


    def test_selects_one_phone_when_multiple_are_enabled(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "devices.json"
            devices = {}
            for device_id in ("huawei", "backup-phone"):
                private_key = ec.generate_private_key(ec.SECP256R1())
                public_der = private_key.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                devices[device_id] = {
                    "public_key": base64.b64encode(public_der).decode("ascii"),
                    "enabled": True,
                }
            path.write_text(json.dumps({"schema": 1, "users": {"rena": devices}}),
                            encoding="utf-8")
            with self.assertRaises(RuntimeError):
                AuthTestSession(path, "rena", lambda _device: None)
            session = AuthTestSession(path, "rena", lambda _device: None, "backup-phone")
            try:
                self.assertEqual(json.loads(session.payload())["device_id"], "backup-phone")
            finally:
                session.close()



    def test_keyring_unlock_requires_valid_phone_signature(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "devices.json"
            private_key = ec.generate_private_key(ec.SECP256R1())
            public_der = private_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            path.write_text(json.dumps({
                "schema": 1,
                "users": {"rena": {"huawei-test": {
                    "public_key": base64.b64encode(public_der).decode("ascii"),
                    "enabled": True,
                }}},
            }), encoding="utf-8")
            session = AuthTestSession(path, "rena", lambda _device: None,
                                      purpose="keyring-unlock")
            try:
                payload = json.loads(session.payload())
                signature = private_key.sign(session.signed_message(), ec.ECDSA(hashes.SHA256()))
                body = json.dumps({
                    "type": "phonekey-auth-response-v1",
                    "challenge_id": payload["challenge_id"],
                    "username": "rena",
                    "device_id": "huawei-test",
                    "signature_base64": base64.b64encode(signature).decode("ascii"),
                    "keyring_secret_base64": base64.b64encode(b"test-keyring-secret").decode("ascii"),
                }).encode("utf-8")
                with patch("phonekey_desktop.auth_test._unlock_gnome_keyring") as unlock:
                    connection = http.client.HTTPSConnection(
                        payload["host"], payload["port"],
                        context=ssl._create_unverified_context(), timeout=3
                    )
                    connection.request("POST", "/v1/verify", body=body, headers={
                        "Content-Type": "application/json",
                        "X-PhoneKey-Token": payload["token"],
                    })
                    response = connection.getresponse()
                    self.assertEqual(response.status, 200)
                    response.read()
                    connection.close()
                    unlock.assert_called_once_with(b"test-keyring-secret")
            finally:
                session.close()

    def test_keyring_secret_is_passed_to_daemon_without_logging(self):
        completed = Mock(returncode=0)
        with patch("phonekey_desktop.auth_test.subprocess.run", return_value=completed) as run:
            _unlock_gnome_keyring(b"secret-for-test")
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["/usr/bin/gnome-keyring-daemon", "--unlock"])
        self.assertEqual(kwargs["input"], b"secret-for-test\n")
        self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)

    def test_keyring_secret_validation(self):
        with self.assertRaises(ValueError):
            _unlock_gnome_keyring(b"")
        with self.assertRaises(ValueError):
            _unlock_gnome_keyring(b"bad\x00secret")


if __name__ == "__main__":
    unittest.main()
