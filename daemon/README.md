# PhoneKey daemon core

This is a testable Python core for per-Linux-user device registration and Ed25519 challenge verification. It is not yet a daemon or a PAM/keyring integration.

Implemented: username-scoped device registry, Ed25519 public-key validation, 15-second one-use challenges, signature checks, revocation, atomic registry writes with mode 0600.

Not implemented: QR/Bluetooth pairing, network listener, OS peer authorization, Android protocol, PAM integration, GNOME Keyring secret delivery, systemd service, or packaging. Do not install this as a PAM module.

Run tests from this directory:
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. python -m unittest discover -s tests -v
