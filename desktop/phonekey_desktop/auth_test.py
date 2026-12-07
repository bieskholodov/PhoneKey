"""One-shot HTTPS phone-signature test session (not a login service)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _unlock_gnome_keyring(secret: bytes) -> None:
    """Pass a validated secret to the current user's keyring daemon without persisting it."""
    if not isinstance(secret, bytes) or not secret or len(secret) > 4096 or b"\x00" in secret:
        raise ValueError("invalid keyring secret")
    completed = subprocess.run(
        ["/usr/bin/gnome-keyring-daemon", "--unlock"],
        input=secret + b"\n", stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=8, check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("GNOME Keyring refused the unlock request")


def _lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        return sock.getsockname()[0]
    finally:
        sock.close()


class AuthTestSession:
    """Serve one short-lived challenge to one already-enrolled P-256 device."""
    def __init__(self, registry_path: Path, username: str, on_success, device_id: str | None = None, purpose: str = "signature-test"):
        if purpose not in ("signature-test", "keyring-unlock"):
            raise ValueError("unsupported PhoneKey purpose")
        self.purpose = purpose
        self.username = username
        self.on_success = on_success
        self.token = secrets.token_urlsafe(32)
        self.challenge_id = secrets.token_urlsafe(24)
        self.nonce = secrets.token_urlsafe(32)
        self.issued_at = int(time.time())
        self.expires_at = self.issued_at + 30
        self.used = False
        self.lock = threading.Lock()
        try:
            data = json.loads(registry_path.read_text(encoding="utf-8"))
            devices = data.get("users", {}).get(username, {})
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("PhoneKey device registry unavailable") from exc
        enabled = [(candidate_id, item) for candidate_id, item in devices.items()
                   if item.get("enabled") is True]
        if device_id is None:
            if len(enabled) != 1:
                raise RuntimeError("Select a registered phone before starting the signature test")
            self.device_id, item = enabled[0]
        else:
            selected = [(candidate_id, item) for candidate_id, item in enabled
                        if candidate_id == device_id]
            if len(selected) != 1:
                raise RuntimeError("Selected phone is not enabled for this Linux user")
            self.device_id, item = selected[0]
        raw = base64.b64decode(item["public_key"], validate=True)
        self.public_key = serialization.load_der_public_key(raw)
        if not isinstance(self.public_key, ec.EllipticCurvePublicKey) or not isinstance(self.public_key.curve, ec.SECP256R1):
            raise RuntimeError("Registered phone key is not ECDSA P-256")

        key = ec.generate_private_key(ec.SECP256R1())
        now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PhoneKey auth test")]))
                .issuer_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "PhoneKey auth test")]))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now).not_valid_after(now + __import__("datetime").timedelta(minutes=2))
                .add_extension(x509.SubjectAlternativeName([
                    x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                    x509.IPAddress(__import__("ipaddress").ip_address(_lan_ip()))]), critical=False)
                .sign(key, hashes.SHA256()))
        self.cert_der = cert.public_bytes(serialization.Encoding.DER)
        self.cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        self.key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        self.cert_fingerprint = hashlib.sha256(self.cert_der).hexdigest().upper()
        self.temp_paths = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_POST(self):
                if self.path != "/v1/verify" or self.headers.get("X-PhoneKey-Token", "") != outer.token:
                    self.send_error(403)
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    if size < 2 or size > 8192:
                        raise ValueError("invalid body size")
                    payload = json.loads(self.rfile.read(size))
                    if payload.get("type") != "phonekey-auth-response-v1":
                        raise ValueError("unsupported payload")
                    with outer.lock:
                        if outer.used or int(time.time()) >= outer.expires_at:
                            self.send_error(403)
                            return
                        if payload.get("challenge_id") != outer.challenge_id:
                            raise ValueError("challenge mismatch")
                        if payload.get("username") != outer.username or payload.get("device_id") != outer.device_id:
                            raise ValueError("identity mismatch")
                        signature = base64.b64decode(payload.get("signature_base64", ""), validate=True)
                        outer.public_key.verify(signature, outer.signed_message(), ec.ECDSA(hashes.SHA256()))
                        secret = None
                        if outer.purpose == "keyring-unlock":
                            secret = base64.b64decode(payload.get("keyring_secret_base64", ""), validate=True)
                            if not secret or len(secret) > 4096 or b"\\x00" in secret:
                                raise ValueError("invalid keyring secret")
                        outer.used = True
                    if outer.purpose == "keyring-unlock":
                        # Secret is passed only over certificate-pinned TLS and never written to disk/logs.
                        _unlock_gnome_keyring(secret)
                    body = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    outer.on_success(outer.device_id)
                except Exception:
                    self.send_error(400, "authentication test rejected")

        self.server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        self.server.daemon_threads = True
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._write_temp(self.cert_pem)
        self._write_temp(self.key_pem)
        context.load_cert_chain(self.temp_paths[0], self.temp_paths[1])
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.expiry_timer = threading.Timer(30, self.close)
        self.expiry_timer.daemon = True
        self.expiry_timer.start()

    def signed_message(self) -> bytes:
        return "\n".join(("phonekey-auth-v1", self.challenge_id, self.username,
                          self.device_id, self.nonce, str(self.issued_at),
                          str(self.expires_at))).encode("utf-8")

    def _write_temp(self, content: bytes) -> None:
        fd, path = tempfile.mkstemp(prefix="phonekey-auth-", suffix=".pem")
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
        self.temp_paths.append(path)

    def payload(self) -> str:
        return json.dumps({
            "type": "phonekey-auth-v1", "purpose": self.purpose, "host": _lan_ip(), "port": self.port,
            "token": self.token,
            "server_certificate_der_base64": base64.b64encode(self.cert_der).decode(),
            "server_certificate_sha256": self.cert_fingerprint,
            "linux_user": self.username, "device_id": self.device_id,
            "challenge_id": self.challenge_id, "nonce": self.nonce,
            "issued_at": self.issued_at, "expires_at": self.expires_at,
        }, separators=(",", ":"))

    def close(self) -> None:
        timer = getattr(self, "expiry_timer", None)
        if timer is not None and timer is not threading.current_thread():
            timer.cancel()
        self.server.shutdown()
        self.server.server_close()
        for path in self.temp_paths:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        self.temp_paths.clear()
