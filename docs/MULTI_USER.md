# Multi-user model

PhoneKey uses the identity tuple (Linux username, device ID, Ed25519 public key). A phone registered for one Linux account must not authenticate another account. Each account may enroll multiple devices and revoke them individually.

The current Python core verifies phone identity only. A valid signature does not decrypt GNOME Keyring. A separate reviewed secret-release design is required. Normal password login and manual keyring unlock must remain available.
