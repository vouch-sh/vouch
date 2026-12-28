# App Attest fixtures

`macos-developer-id.attestation.b64` is the base64url of an attestation object
Apple's App Attest service returned on 2026-12-27 to a `sh.vouch.cli` build
signed with Vouch's Developer ID, on a Mac with System Integrity Protection and
Full Security on.

- It attests to `SHA-256("vouch-1960-spike")`.
- Its leaf certificate is valid from 2026-12-26T23:25:45Z to
  2026-12-29T23:25:45Z, so the tests choose the time they verify it at.
- `attStmt.receipt` was replaced with an empty byte string. The server does not
  read it.

It pins what the test CA cannot: Apple's real chain (a P-384 root and
intermediate, and a P-256 leaf), and the exact bytes of Apple's certificate and
authenticator data extensions.

Nothing in it is secret. It holds public certificates, a public key whose
private half never left that Mac's Secure Enclave, and Vouch's App ID.
