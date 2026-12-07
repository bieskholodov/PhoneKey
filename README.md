# PhoneKey — multi-user prototype

Independent prototype for per-Linux-user Android device authorization, intended to eventually integrate with GNOME login and GNOME Keyring.

## Status

This is **not a finished unlock application**. The Python core implements per-user device registration, Ed25519 challenge verification, single-use challenges, expiration and revocation. Android pairing, Bluetooth/network transport, PAM integration, GNOME Keyring secret release, installer and signed APK/DEB are not implemented yet. The PAM source is a non-operational stub. Do not install it or change /etc/pam.d based on this prototype.

## Tests

From daemon/: python3 -m venv .venv; . .venv/bin/activate; pip install -r requirements.txt; PYTHONPATH=. python -m unittest discover -s tests -v

See docs/MULTI_USER.md and docs/PROTOCOL.md. Phone authorization alone does not decrypt GNOME Keyring; a separately designed and reviewed secret-release mechanism is required.