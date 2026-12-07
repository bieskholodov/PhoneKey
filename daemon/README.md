# PhoneKey daemon core

This is a testable Python core plus a persistent per-user Unix-socket service for device registration and short-lived challenge verification. It is not a PAM or GNOME Keyring unlock integration.

Implemented: username-scoped device registry, Ed25519 public-key validation, 15-second one-use challenges, signature checks, revocation, atomic registry writes with mode 0600.

The per-user service is installed as a systemd user unit and authorizes local IPC peers by Linux UID (`SO_PEERCRED`). It supports listing/revoking enrolled devices and issuing/verifying one-use challenges. Enable it with `systemctl --user enable --now phonekeyd.service`; inspect it with `phonekeyctl status`, `phonekeyctl devices`, `phonekeyctl challenge DEVICE_ID`, and `phonekeyctl revoke DEVICE_ID`.\n\nStill not implemented: connecting this persistent service to the Android app's network protocol, secure transfer of a GNOME Keyring secret, PAM integration, and an end-to-end unlock flow. Do not install or enable a PAM module with this prototype. Password login remains unchanged.

Run tests from this directory:
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. python -m unittest discover -s tests -v
