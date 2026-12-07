# PhoneKey

Development project for phone-assisted authentication on Debian GNOME.

## Current status: development prototype

The Android app creates a non-exportable ECDSA P-256 key in Android Keystore. Signing requires system owner authentication for each operation (strong biometric or device credential). The app currently contains a local-only signing test; it does not connect to Debian and does not unlock GNOME Keyring.

The Python daemon core verifies short-lived, single-use signatures and isolates device registrations by Linux username. A GitHub Actions workflow builds a debug APK for testing; a debug APK is not a release build and is not suitable for distribution.

## Build / test

- Python core: see daemon/README.md.
- Android debug APK is built by the Android debug build GitHub Actions workflow and uploaded as a short-lived workflow artifact.
- Read docs/PROTOCOL.md for protocol limitations.

## Security boundary

Do not install the PAM stub or modify PAM configuration with this prototype. Password login must remain available. A phone signature does not decrypt GNOME Keyring; any future keyring integration needs a separately designed and reviewed secret-release mechanism, a recovery-tested installer, and tests on a separate account or VM.
