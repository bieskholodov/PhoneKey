# Protocol requirements

1. Generate the phone private key in Android Keystore; never export it.
2. Pair with a short-lived single-use nonce and verify the desktop identity.
3. Use an authenticated encrypted channel (TLS 1.3 with pinned identity or reviewed Noise implementation).
4. Bind signed challenges to a fresh nonce, request ID, Linux username, device ID, session context and short expiry.
5. Reject replayed, expired and context-mismatched requests.
6. Require explicit user approval before releasing any secret.
7. Do not log secrets or pass them through command-line arguments or environment variables.
8. Preserve password login if the phone is unavailable.
9. Test PAM changes in a VM with recovery access before touching the main system.

A signature alone cannot unlock GNOME Keyring. Secret release needs a separately designed and reviewed mechanism.
