# PhoneKey

Development project for phone-assisted authentication on Debian GNOME and Android.

## Current status: pairing and signature-test prototype

- Debian GTK4 application builds as an installable `.deb` and displays a temporary QR for pairing.
- Android app builds as a debug APK, scans the Debian QR, verifies the pinned temporary TLS certificate, asks for explicit user confirmation, and sends the phone's public key to Debian over HTTPS.
- The Android app creates a non-exportable ECDSA P-256 key in Android Keystore. Signing operations require system owner authentication (strong biometric or device credential).
- The Python core verifies short-lived, single-use signatures and isolates device registrations by Linux username.
- The Debian desktop app can now issue a 30-second one-use HTTPS challenge for the single enabled enrolled phone. Android validates the pinned TLS certificate, asks for explicit confirmation, requires system owner authentication, signs the challenge with its Android Keystore key, and submits the signature for verification.

The current prototype pairs devices and can perform an end-to-end signature test while the desktop user session is already running. It **does not authenticate the GNOME login session or unlock GNOME Keyring**. The signature-test HTTPS listener is temporary and exists only while the test QR is active; it is not a persistent login service or PAM integration.

## Build / test

- Python core: see `daemon/README.md`.
- Debian package and Android debug APK are built by GitHub Actions and uploaded as short-lived workflow artifacts.
- See `docs/PROTOCOL.md` for pairing details and protocol limitations.

## Security boundary

Do not install the PAM stub or modify PAM configuration with this prototype. Password login must remain available. A phone signature does not decrypt GNOME Keyring; any future keyring integration needs a separately designed and reviewed secret-release mechanism, a recovery-tested installer, and tests on a separate account or VM.
