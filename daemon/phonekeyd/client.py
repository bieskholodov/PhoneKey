"""Small CLI client for the PhoneKey per-user Unix-socket service."""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from pathlib import Path


def request(payload: dict) -> dict:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime:
        raise RuntimeError("XDG_RUNTIME_DIR is not set; run inside the user's session")
    path = Path(runtime) / "phonekey" / "phonekeyd.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(4.0)
        client.connect(str(path))
        client.sendall(json.dumps(payload, separators=(",", ":")).encode() + b"\n")
        data = bytearray()
        while len(data) <= 16384:
            chunk = client.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
            if b"\n" in chunk:
                break
    if not data or len(data) > 16384:
        raise RuntimeError("invalid service response")
    result = json.loads(bytes(data).split(b"\n", 1)[0])
    if not result.get("ok"):
        raise RuntimeError(result.get("error", "request rejected"))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(prog="phonekeyctl")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    sub.add_parser("devices")
    issue = sub.add_parser("challenge")
    issue.add_argument("device_id")
    revoke = sub.add_parser("revoke")
    revoke.add_argument("device_id")
    args = parser.parse_args()
    username = os.environ.get("USER") or __import__("getpass").getuser()
    try:
        if args.command == "status":
            result = request({"op": "list_devices", "username": username})
            print("PhoneKey service is running.")
            print(f"Registered devices: {len(result['devices'])}")
        elif args.command == "devices":
            result = request({"op": "list_devices", "username": username})
            print(json.dumps(result["devices"], ensure_ascii=False, indent=2))
        elif args.command == "challenge":
            result = request({"op": "issue_challenge", "username": username, "device_id": args.device_id})
            print(json.dumps(result["challenge"], ensure_ascii=False, indent=2))
        else:
            result = request({"op": "revoke_device", "username": username, "device_id": args.device_id})
            print("Device revoked.")
        return 0
    except Exception as exc:
        print(f"phonekeyctl: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
