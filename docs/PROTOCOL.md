# PhoneKey protocol status

## Implemented in the development branch

- Android creates a P-256 ECDSA key pair in Android Keystore.
- The Android private key is non-exportable; the UI displays the DER-encoded public key as Base64 and its SHA-256 fingerprint.
- The Debian-side Python verifier accepts ECDSA P-256 public keys encoded as X.509 SubjectPublicKeyInfo DER, as well as the prototype's legacy raw Ed25519 keys.
- Authentication challenges are bound to Linux username, device ID, nonce, issue time and expiry, expire after 15 seconds by default, and are single-use.
- The registry supports multiple Linux usernames and multiple devices per username; revocation is per user/device pair.

## Still not implemented — do not use for login

1. Pairing flow that authenticates the computer to the phone.
2. Authenticated encrypted transport between Android and Debian.
3. Phone-side biometric/device-credential confirmation before signing.
4. Network or local IPC daemon, pairing CLI, packaging, or installer.
5. PAM integration and GNOME Keyring secret release/unlock.

## Required security properties

1. Never export the phone private key.
2. Pair with a short-lived single-use nonce and verify the desktop identity.
3. Use an authenticated encrypted channel (TLS 1.3 with pinned identity or a reviewed Noise implementation).
4. Bind signed challenges to a fresh nonce, request ID, Linux username, device ID, session context and short expiry.
5. Reject replayed, expired and context-mismatched requests.
6. Require explicit user approval before releasing any secret.
7. Do not log secrets or pass them through command-line arguments or environment variables.
8. Preserve password login if the phone is unavailable.
9. Test PAM changes in a VM with recovery access before touching the main system.

A signature proves possession of the enrolled phone key; it does not itself decrypt GNOME Keyring. Keyring unlocking requires a separately designed and reviewed secret-release mechanism. The current Android screen is an identity-key prototype, not a login authenticator.
