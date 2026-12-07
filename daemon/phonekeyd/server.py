"""Persistent per-user PhoneKey Unix-socket service.

This service deliberately does not integrate with PAM or unlock a keyring.
It exposes a same-UID authenticated local IPC API for device/challenge operations.
"""
from __future__ import annotations

import json
import os
import socket
import stat
import struct
import sys
from pathlib import Path
from typing import Any

from .multitenant import ChallengeVerifier, MultiUserRegistry, PhoneKeyError


MAX_REQUEST = 16 * 1024


def _peer_uid(conn: socket.socket) -> int:
    if not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("SO_PEERCRED is required on this Linux system")
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def _read_request(conn: socket.socket) -> dict[str, Any]:
    conn.settimeout(3.0)
    data = bytearray()
    while len(data) <= MAX_REQUEST:
        chunk = conn.recv(min(4096, MAX_REQUEST + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if b"\n" in chunk:
            break
    if not data or len(data) > MAX_REQUEST or b"\n" not in data:
        raise PhoneKeyError("request missing newline or too large")
    line = bytes(data).split(b"\n", 1)[0]
    value = json.loads(line.decode("utf-8"))
    if not isinstance(value, dict):
        raise PhoneKeyError("request must be a JSON object")
    return value


def _reply(conn: socket.socket, value: dict[str, Any]) -> None:
    payload = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"
    conn.sendall(payload)


class PhoneKeyService:
    def __init__(self, socket_path: str | Path, registry_path: str | Path, uid: int | None = None):
        self.socket_path = Path(socket_path)
        self.registry = MultiUserRegistry(registry_path)
        self.verifier = ChallengeVerifier(self.registry, ttl_seconds=15)
        self.uid = os.getuid() if uid is None else uid
        self.server: socket.socket | None = None

    def _dispatch(self, request: dict[str, Any]) -> dict[str, Any]:
        op = request.get("op")
        username = request.get("username")
        if not isinstance(username, str) or not username or len(username) > 256 or "/" in username or "\x00" in username:
            raise PhoneKeyError("invalid username")
        if op == "list_devices":
            data = self.registry._read()
            devices = data.get("users", {}).get(username, {})
            return {"ok": True, "devices": [
                {"device_id": device_id, "enabled": item.get("enabled") is True}
                for device_id, item in sorted(devices.items())
            ]}
        if op == "issue_challenge":
            device_id = request.get("device_id")
            if not isinstance(device_id, str) or not device_id:
                raise PhoneKeyError("device_id required")
            c = self.verifier.issue(username, device_id)
            return {"ok": True, "challenge": {
                "challenge_id": c.challenge_id, "username": c.username,
                "device_id": c.device_id, "nonce": c.nonce,
                "issued_at": c.issued_at, "expires_at": c.expires_at,
                "signed_message_base64": __import__("base64").b64encode(c.signed_message()).decode("ascii")
            }}
        if op == "verify_challenge":
            values = (request.get("challenge_id"), request.get("device_id"), request.get("signature_base64"))
            if not all(isinstance(v, str) and v for v in values):
                raise PhoneKeyError("challenge_id, device_id and signature_base64 required")
            self.verifier.verify(values[0], username, values[1], values[2])
            return {"ok": True, "verified": True}
        if op == "revoke_device":
            device_id = request.get("device_id")
            if not isinstance(device_id, str) or not device_id:
                raise PhoneKeyError("device_id required")
            self.registry.revoke(username, device_id)
            return {"ok": True, "revoked": True}
        raise PhoneKeyError("unsupported operation")

    def serve_forever(self) -> None:
        self.socket_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent_stat = self.socket_path.parent.stat()
        if parent_stat.st_uid != self.uid or stat.S_IMODE(parent_stat.st_mode) & 0o077:
            raise RuntimeError("runtime socket directory must be owned by this user and mode 0700")
        if self.socket_path.exists() or self.socket_path.is_symlink():
            if not self.socket_path.is_socket():
                raise RuntimeError("refusing to replace a non-socket path")
            self.socket_path.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server = server
        server.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o600)
        server.listen(16)
        try:
            while True:
                conn, _ = server.accept()
                with conn:
                    try:
                        if _peer_uid(conn) != self.uid:
                            raise PhoneKeyError("peer UID not authorized")
                        request = _read_request(conn)
                        _reply(conn, self._dispatch(request))
                    except (PhoneKeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
                        _reply(conn, {"ok": False, "error": str(exc)})
                    except (OSError, TimeoutError):
                        try:
                            _reply(conn, {"ok": False, "error": "IPC transport error"})
                        except OSError:
                            pass
        finally:
            server.close()
            try:
                self.socket_path.unlink()
            except FileNotFoundError:
                pass


def main() -> int:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    home = os.path.expanduser("~")
    if not runtime or not os.path.isabs(runtime):
        print("phonekeyd: XDG_RUNTIME_DIR is not set", file=sys.stderr)
        return 2
    socket_path = Path(runtime) / "phonekey" / "phonekeyd.sock"
    registry_path = Path(home) / ".local/share/phonekey/devices.json"
    try:
        PhoneKeyService(socket_path, registry_path).serve_forever()
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        print(f"phonekeyd: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
