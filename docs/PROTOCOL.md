# PhoneKey protocol status

## Implemented development components

- Android P-256 ECDSA key pair stored in Android Keystore; private key is non-exportable.
- Signing key requires system owner authentication for each signing operation (strong biometric or device credential).
- Debian GTK4 desktop app can display a short-lived pairing QR. It starts a temporary HTTPS listener on a random high port, uses a temporary self-signed ECDSA certificate, and places the certificate DER and SHA-256 fingerprint in the QR.
- Android scans the desktop QR, verifies the certificate fingerprint, asks the user to confirm the Linux username, address and certificate fingerprint, then submits its public key over HTTPS with certificate pinning and a random one-time pairing token.
- Debian validates the submitted P-256 public key and its fingerprint, then stores it in `~/.local/share/phonekey/devices.json` scoped to the current Linux username, with restrictive permissions.
- Pairing expires after five minutes and accepts one successful registration. The listener rejects oversized payloads, wrong tokens, expired sessions and duplicate device IDs.
- Python core supports a per-user device registry, revocation, and 15-second single-use challenges. ECDSA P-256 and legacy raw Ed25519 public keys are supported by the verifier.

## Pairing flow

1. Launch PhoneKey on Debian and click **Показать QR для подключения телефона**.
2. On Android, tap **Сканировать QR-код**.
3. Confirm the computer identity and certificate fingerprint on the phone only if the QR is shown by the local PhoneKey desktop app.
4. After successful pairing, the Debian registry contains only the phone's public key and device ID. The phone's private key never leaves Android Keystore.

Both devices should be on the same trusted local network. Pairing QR contents are time-limited but can still be observed by anyone who can view the screen; do not share screenshots. Cancel the pairing session when finished.

## Interactive signature test

The desktop app can create a one-use HTTPS challenge for a specifically selected enabled enrolled P-256 device, allowing multiple enrolled phones without confusing their identities. The challenge QR includes the username, device ID, nonce, timestamps, temporary TLS certificate and its SHA-256 fingerprint. Android checks the certificate fingerprint, checks that the device ID matches its local identity, asks for explicit user confirmation, signs the exact newline-separated challenge message using the Android Keystore key after system owner authentication, and posts the signature over certificate-pinned HTTPS. Debian verifies the signature against the enrolled public key, rejects a replay, and accepts only within the 30-second window.

This is an end-to-end cryptographic test in an already-running desktop session. It is **not** a login authenticator: the listener is temporary, depends on the user's graphical session, and does not provide systemd lifecycle management or login-time IPC.

## Not implemented — do not enable login

1. Android-to-persistent-service network transport. The per-user `phonekeyd` systemd unit now exists and provides same-UID Unix-socket IPC with `SO_PEERCRED`; it supports listing/revoking devices and issuing/verifying short-lived challenges.
2. End-to-end device testing of the Android Keystore AES-GCM vault and the phone-authorized GNOME Keyring unlock action on a real Debian 13 GNOME session.
3. Automatic phone discovery/approval after login. The GNOME autostart entry now opens PhoneKey and creates a 30-second QR automatically; the user still scans it and confirms on the phone.
4. PAM/GDM login authentication, production release signing, recovery-tested installer and security review.

A phone signature proves possession of the enrolled phone key after the phone's authentication gate; it does not itself decrypt GNOME Keyring. **Do not modify PAM or install the current PAM stub.** Preserve password login and test any future PAM integration in a VM with recovery access first.

## Challenge signature encoding

The Python verifier signs/verifies UTF-8 bytes of seven newline-separated fields:
1. `phonekey-auth-v1`
2. challenge ID
3. Linux username
4. device ID
5. random nonce
6. issued-at Unix timestamp (decimal)
7. expiry Unix timestamp (decimal)

Any future transport must reject CR/LF and control characters in identifiers, validate message sizes, use the exact same byte sequence on Android and Linux, and compare identity fields to the server-side challenge record. Never trust client-supplied timestamps or identity fields without that comparison.
