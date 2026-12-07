# PhoneKey

Development project for phone-assisted authentication on Debian GNOME and Android.

## Current status: pairing, signature test, and manual keyring-unlock prototype

- Debian GTK4 application builds as an installable `.deb` and displays a temporary QR for pairing.
- Android app builds as a debug APK, scans the Debian QR, verifies the pinned temporary TLS certificate, asks for explicit user confirmation, and sends the phone's public key to Debian over HTTPS.
- The Android app creates a non-exportable ECDSA P-256 key in Android Keystore. Signing operations require system owner authentication (strong biometric or device credential).
- The Python core verifies short-lived, single-use signatures and isolates device registrations by Linux username.
- The Debian desktop app can now issue a 30-second one-use HTTPS challenge for the single enabled enrolled phone. Android validates the pinned TLS certificate, asks for explicit confirmation, requires system owner authentication, signs the challenge with its Android Keystore key, and submits the signature for verification.

The desktop app pairs devices and supports phone-authorized GNOME Keyring unlock after login. The package adds a GNOME autostart entry that opens PhoneKey and displays a short-lived unlock QR; the user scans it with the phone and confirms with the Android system credential/biometric. The Android app can encrypt the Login Keyring password with AES-GCM under an authentication-gated Android Keystore key. During unlock, it sends the secret only through certificate-pinned TLS; PhoneKey does not write it to disk. The persistent per-user `phonekeyd` service is also packaged, but its IPC API is not yet connected to the Android network flow.

## Build / test

- Python core and persistent service: see `daemon/README.md`. After installing the package, enable the user service with `systemctl --user enable --now phonekeyd.service`; use `phonekeyctl status` to check it.
- Debian package and Android debug APK are built by GitHub Actions and uploaded as short-lived workflow artifacts.
- See `docs/PROTOCOL.md` for pairing details and protocol limitations.

## Security boundary

Do not install a PAM module or modify PAM configuration with this prototype. The current keyring action is initiated manually from the PhoneKey desktop app after login and is not GDM/PAM login authentication. Keep password login available. The encrypted phone vault requires a one-time entry of the existing Login Keyring password on the phone; test this on a non-critical account first. Automatic post-login QR handoff, end-to-end testing on the user's Debian session, production release signing, recovery testing, and a security review remain outstanding.
