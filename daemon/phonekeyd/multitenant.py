"""Multi-user device registry and one-shot Ed25519 challenge verification.

This module verifies phone identity only. It does not unlock GNOME Keyring or modify PAM.
"""
from __future__ import annotations
import base64
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class PhoneKeyError(Exception):
    """Expected registry or authentication failure."""


@dataclass(frozen=True)
class Device:
    username: str
    device_id: str
    public_key: bytes


class MultiUserRegistry:
    """Device registry scoped first by Linux username, then device ID."""
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self._write({"schema": 1, "users": {}})

    def _read(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PhoneKeyError("device registry unavailable or corrupt") from exc
        if data.get("schema") != 1 or not isinstance(data.get("users"), dict):
            raise PhoneKeyError("unsupported registry schema")
        return data

    def _write(self, data: dict[str, Any]) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream, sort_keys=True, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def enroll(self, username: str, device_id: str, public_key_b64: str) -> None:
        if not username or username.startswith("-") or "/" in username or "\x00" in username:
            raise PhoneKeyError("invalid Linux username")
        if not device_id or len(device_id) > 128:
            raise PhoneKeyError("invalid device ID")
        try:
            key = base64.b64decode(public_key_b64, validate=True)
            Ed25519PublicKey.from_public_bytes(key)
        except Exception as exc:
            raise PhoneKeyError("public key must be valid Ed25519") from exc
        with self._lock:
            data = self._read()
            devices = data["users"].setdefault(username, {})
            if device_id in devices:
                raise PhoneKeyError("device already enrolled for this user")
            devices[device_id] = {"public_key": public_key_b64, "enabled": True}
            self._write(data)

    def get(self, username: str, device_id: str) -> Device:
        with self._lock:
            data = self._read()
            item = data["users"].get(username, {}).get(device_id)
            if not item or item.get("enabled") is not True:
                raise PhoneKeyError("device not enrolled for this Linux user")
            try:
                key = base64.b64decode(item["public_key"], validate=True)
            except Exception as exc:
                raise PhoneKeyError("invalid stored public key") from exc
            return Device(username, device_id, key)

    def revoke(self, username: str, device_id: str) -> None:
        with self._lock:
            data = self._read()
            item = data["users"].get(username, {}).get(device_id)
            if not item:
                raise PhoneKeyError("device not found for this user")
            item["enabled"] = False
            self._write(data)


@dataclass(frozen=True)
class Challenge:
    challenge_id: str
    username: str
    device_id: str
    nonce: str
    issued_at: int
    expires_at: int

    def signed_message(self) -> bytes:
        return "\n".join(("phonekey-auth-v1", self.challenge_id, self.username,
                          self.device_id, self.nonce, str(self.issued_at),
                          str(self.expires_at))).encode("utf-8")


class ChallengeVerifier:
    """Short-lived, single-use challenges with username/device binding."""
    def __init__(self, registry: MultiUserRegistry, ttl_seconds: int = 15, clock=time.time):
        if not 1 <= ttl_seconds <= 60:
            raise ValueError("challenge TTL must be between 1 and 60 seconds")
        self.registry, self.ttl, self.clock = registry, ttl_seconds, clock
        self._pending: dict[str, Challenge] = {}
        self._lock = threading.Lock()

    def issue(self, username: str, device_id: str) -> Challenge:
        self.registry.get(username, device_id)
        now = int(self.clock())
        challenge = Challenge(secrets.token_urlsafe(24), username, device_id,
                              secrets.token_urlsafe(32), now, now + self.ttl)
        with self._lock:
            self._purge(now)
            self._pending[challenge.challenge_id] = challenge
        return challenge

    def verify(self, challenge_id: str, username: str, device_id: str,
               signature_b64: str) -> bool:
        now = int(self.clock())
        with self._lock:
            challenge = self._pending.pop(challenge_id, None)
        if challenge is None:
            raise PhoneKeyError("challenge missing, expired, or already used")
        if now > challenge.expires_at or now < challenge.issued_at:
            raise PhoneKeyError("challenge expired or clock moved backwards")
        if (challenge.username, challenge.device_id) != (username, device_id):
            raise PhoneKeyError("challenge belongs to another user or device")
        device = self.registry.get(username, device_id)
        try:
            signature = base64.b64decode(signature_b64, validate=True)
            Ed25519PublicKey.from_public_bytes(device.public_key).verify(
                signature, challenge.signed_message())
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise PhoneKeyError("signature verification failed") from exc
        except Exception as exc:
            raise PhoneKeyError("invalid signature encoding") from exc
        return True

    def _purge(self, now: int) -> None:
        for key in [k for k, v in self._pending.items() if now > v.expires_at]:
            self._pending.pop(key, None)
