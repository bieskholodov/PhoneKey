"""Validate a PhoneKey Android enrollment QR payload and enroll it for the current Linux user.

Usage:
  python -m phonekeyd.enroll_qr --registry ~/.local/share/phonekey/devices.json < qr-payload.json

This command does not grant login access by itself: it enrolls only the public key
for the invoking Linux user and requires an explicit local invocation.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .multitenant import MultiUserRegistry, PhoneKeyError, load_public_key


def enroll_payload(payload_text: str, username: str, registry: MultiUserRegistry) -> tuple[str, str]:
    if len(payload_text.encode("utf-8")) > 16_384:
        raise PhoneKeyError("QR payload is too large")
    try:
        payload = json.loads(payload_text)
    except (json.JSONDecodeError, TypeError) as exc:
        raise PhoneKeyError("QR content is not valid JSON") from exc
    if not isinstance(payload, dict) or payload.get("type") != "phonekey-enroll-v1":
        raise PhoneKeyError("unsupported QR payload type")
    device_id = payload.get("device_id")
    algorithm = payload.get("algorithm")
    public_key_b64 = payload.get("public_key_der_base64")
    fingerprint = payload.get("fingerprint_sha256")
    if not isinstance(device_id, str) or not device_id or len(device_id) > 128:
        raise PhoneKeyError("invalid device ID")
    if any(ord(ch) < 0x20 for ch in device_id):
        raise PhoneKeyError("device ID contains control characters")
    if algorithm != "ECDSA-P256-SHA256":
        raise PhoneKeyError("unsupported QR key algorithm")
    if not isinstance(public_key_b64, str) or len(public_key_b64) > 4096:
        raise PhoneKeyError("invalid public key encoding")
    if not isinstance(fingerprint, str) or len(fingerprint) != 95:
        raise PhoneKeyError("invalid SHA-256 fingerprint")
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
        key = load_public_key(public_key_b64)
    except Exception as exc:
        raise PhoneKeyError("invalid public key") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise PhoneKeyError("QR key is not ECDSA P-256")
    actual = ":".join(f"{byte:02X}" for byte in hashlib.sha256(raw).digest())
    if actual != fingerprint:
        raise PhoneKeyError("public-key fingerprint does not match QR payload")
    registry.enroll(username, device_id, public_key_b64)
    return device_id, actual


def main() -> int:
    parser = argparse.ArgumentParser(description="Enroll a PhoneKey public key from decoded QR JSON")
    parser.add_argument("--registry", type=Path, default=Path.home() / ".local/share/phonekey/devices.json")
    args = parser.parse_args()
    try:
        payload = sys.stdin.read(16_385)
        registry = MultiUserRegistry(args.registry)
        device_id, fingerprint = enroll_payload(payload, getpass.getuser(), registry)
    except (PhoneKeyError, OSError) as exc:
        print(f"PhoneKey enrollment failed: {exc}", file=sys.stderr)
        return 1
    print("PhoneKey public key enrolled for Linux user:", getpass.getuser())
    print("Device ID:", device_id)
    print("SHA-256 fingerprint:", fingerprint)
    print("Compare this fingerprint with the phone screen before trusting the device.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
