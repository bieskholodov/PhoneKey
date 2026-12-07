# PhoneKey Android — PulseUnlock pairing prototype

This is an Android/Kotlin client foundation for the PulseUnlock 4.x local pairing protocol. It includes QR/manual-code decoding, UDP beacon discovery, AES-GCM packet encryption/decryption compatible with the desktop implementation, and encrypted-at-rest storage backed by Android Keystore.

## Build

Open `android-client/` in Android Studio or run:

```bash
gradle assembleDebug
```

The CI workflow builds a debug APK. A release APK requires a signing key configured separately.

## Current scope

- Camera QR scanning works offline using CameraX and the bundled ML Kit barcode model (does not require Google Play Services).
- Accepts the JSON QR payload and the grouped Base32 pairing code used by the desktop CLI.
- Local UDP beacon discovery and the TCP pairing handshake use the desktop protocol constants and AES packet format.
- The pairing response is stored encrypted with an Android Keystore AES key.

**This is not yet a complete unlock client.** Pairing is only the first protocol phase. The phone-side unlock listener, device discovery/notifications, biometric-gated unlock response, and end-to-end interoperability tests still need implementation before it can safely replace the official PulseUnlock app. Do not configure desktop login to depend on this prototype.

## Protocol references

Based on the public desktop source:
- `common/src/connection/Packets.h`
- `common/src/connection/BaseConnection.cpp`
- `common/src/connection/pairing/PairingStructs.h`
- `common/src/connection/pairing/PairingServer.cpp`
- `common/src/connection/pairing/UDPPairingBroadcaster.cpp`
- `common/src/utils/CryptUtils.cpp`

Desktop pairing protocol version is currently `4.0.0`. Recheck upstream before testing against a newer desktop release.
