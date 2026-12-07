"""Enroll a PhoneKey device by decoding a QR image with zbarimg.

Install zbar-tools on Debian, save/export the phone's enrollment QR as an image,
then run:
  python -m phonekeyd.scan_enroll phonekey-qr.png

The fingerprint must be compared with the fingerprint shown on the phone and
typed exactly before the key is enrolled. This enrolls a public key only; it
does not enable PAM or unlock the GNOME Keyring.
"""
from __future__ import annotations

import argparse
import getpass
import shutil
import subprocess
import sys
from pathlib import Path

from .enroll_qr import enroll_payload
from .multitenant import MultiUserRegistry, PhoneKeyError


def decode_qr_image(image_path: Path) -> str:
    executable = shutil.which("zbarimg")
    if not executable:
        raise PhoneKeyError("zbarimg not found; install Debian package zbar-tools")
    path = image_path.expanduser().resolve()
    if not path.is_file():
        raise PhoneKeyError(f"QR image does not exist: {path}")
    try:
        result = subprocess.run(
            [executable, "--raw", "--quiet", str(path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except subprocess.TimeoutExpired as exc:
        raise PhoneKeyError("QR decoding timed out") from exc
    if result.returncode != 0 or not result.stdout.strip():
        detail = result.stderr.strip()
        raise PhoneKeyError("no QR code could be decoded" + (f": {detail}" if detail else ""))
    payload = result.stdout.strip()
    if len(payload.encode("utf-8")) > 16_384:
        raise PhoneKeyError("QR payload is too large")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Decode and enroll a PhoneKey QR image")
    parser.add_argument("image", type=Path, help="path to an image containing the phone's enrollment QR")
    parser.add_argument("--registry", type=Path, default=Path.home() / ".local/share/phonekey/devices.json")
    args = parser.parse_args()
    try:
        payload = decode_qr_image(args.image)
        # Validate first without modifying the registry by using a temporary in-memory-like
        # registry is unnecessary; enroll_payload writes, so preview/approval is performed
        # by checking the payload's key fingerprint before invoking it below.
        import json
        import base64
        import hashlib
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        data = json.loads(payload)
        if not isinstance(data, dict) or data.get("type") != "phonekey-enroll-v1":
            raise PhoneKeyError("unsupported QR payload type")
        encoded = data.get("public_key_der_base64")
        if not isinstance(encoded, str):
            raise PhoneKeyError("QR has no public key")
        raw = base64.b64decode(encoded, validate=True)
        key = serialization.load_der_public_key(raw)
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise PhoneKeyError("QR key is not ECDSA P-256")
        fingerprint = ":".join(f"{b:02X}" for b in hashlib.sha256(raw).digest())
        print("Device ID:", data.get("device_id", "(invalid)"))
        print("QR fingerprint:", fingerprint)
        print("Compare this value with the fingerprint displayed on the phone.")
        typed = input("Type the full fingerprint to approve enrollment: ").strip().upper()
        if typed != fingerprint:
            raise PhoneKeyError("fingerprint confirmation did not match; nothing enrolled")
        registry = MultiUserRegistry(args.registry)
        device_id, verified = enroll_payload(payload, getpass.getuser(), registry)
    except (PhoneKeyError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"PhoneKey enrollment failed: {exc}", file=sys.stderr)
        return 1
    print("Enrolled public key for Linux user:", getpass.getuser())
    print("Device ID:", device_id)
    print("SHA-256 fingerprint:", verified)
    print("This does not enable PAM or unlock the GNOME Keyring.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
