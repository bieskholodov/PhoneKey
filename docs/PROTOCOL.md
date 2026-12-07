# PhoneKey protocol status

## Implemented development components

- Android P-256 ECDSA key pair stored in Android Keystore; private key is non-exportable.
- The key is configured to require system owner authentication for every signing operation (strong biometric or device credential).
- The app includes a local-only signing test that invokes Android's system authentication prompt.
- Debian verifier accepts ECDSA P-256 SubjectPublicKeyInfo DER public keys and legacy raw Ed25519 keys.
- Challenges bind Linux username, device ID, nonce, issue time and expiry; default lifetime is 15 seconds and each challenge can be consumed once.
- Registry is scoped by Linux username and device ID and supports device revocation.

## QR enrollment payload v1

The Android app can display a QR JSON object with these fields: `type=phonekey-enroll-v1`, `device_id`, `algorithm=ECDSA-P256-SHA256`, `public_key_der_base64`, and `fingerprint_sha256`. The Debian-side `python -m phonekeyd.enroll_qr` command accepts decoded QR JSON on standard input, validates the P-256 key and fingerprint, and enrolls it only for the invoking Linux user. The operator must compare the displayed fingerprint on the phone with the CLI output. This is a local enrollment helper, not a network pairing protocol or a complete login system. For image-based enrollment on Debian, install `zbar-tools`, save/export the QR as an image, then run `python -m phonekeyd.scan_enroll /path/to/phonekey-qr.png`. The command prints the key fingerprint and requires typing the full fingerprint before it writes the registry. It never enables PAM or unlocks the keyring.

Example:
```sh
python -m phonekeyd.enroll_qr --registry ~/.local/share/phonekey/devices.json < decoded-phonekey-qr.json
```

The QR content is public-key material only; never put passwords, private keys, keyring secrets, or reusable login tokens into QR codes.

## Local QR image enrollment\n\nInstall the decoder on Debian with `sudo apt install zbar-tools`. Save the enrollment QR shown by the phone as a PNG/JPEG image, then run from the repository's `daemon` directory with the Python dependencies installed:\n\n```sh\nPYTHONPATH=. python -m phonekeyd.scan_enroll ~/Downloads/phonekey-qr.png\n```\n\nCompare the printed SHA-256 fingerprint with the phone screen and type the complete fingerprint exactly. A mismatch aborts without enrolling. The registry is stored in `~/.local/share/phonekey/devices.json` with restrictive file permissions. This path only enrolls a public key for the current Linux user.\n\n## Challenge signature encoding

The Python verifier signs/verifies the UTF-8 bytes of seven newline-separated fields:
1. \`phonekey-auth-v1\`
2. challenge ID
3. Linux username
4. device ID
5. random nonce
6. issued-at Unix timestamp (decimal)
7. expiry Unix timestamp (decimal)

The eventual transport implementation must reject CR/LF and control characters in username/device identifiers, validate all message sizes, and use the exact same byte sequence on Android and Linux. Do not accept client-provided timestamps or identity fields without comparing them to the server-side challenge record.

## Not implemented — do not enable login

1. Pairing flow that authenticates the desktop to the phone and verifies the desktop's identity.
2. Authenticated encrypted transport between Android and Debian.
3. A network/local IPC daemon and authenticated pairing CLI.
4. PAM integration and a separately reviewed GNOME Keyring secret-release/unlock mechanism.
5. Debian package, Android APK build/signing and recovery-tested installer.

A signature proves possession of the enrolled phone key after the phone's authentication gate; it does not itself decrypt GNOME Keyring. Do not modify PAM or install the current PAM stub. Preserve password login and test any future PAM integration in a VM with recovery access first.
