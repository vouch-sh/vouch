# Cryptographic Posture

Which algorithm protects what in a Vouch deployment, where the FIPS-validated cryptographic
module is used, and how that lines up with the NIST dates for retiring pre-quantum algorithms.
Use this page to answer a security questionnaire or to plan around those dates.

You never choose an algorithm in Vouch. There is no setting, flag or opt-in for one: each release
uses the algorithm Vouch considers the safe default at the time, and moves deployments to a new
one through an ordinary upgrade or key rotation.

## Algorithms in use

| What | Algorithm | Post-quantum? |
|---|---|---|
| TLS key exchange (HTTPS, mTLS, outbound) | X25519MLKEM768 hybrid, falling back to X25519 or P-256 when the peer lacks it | Yes, when the peer supports it. See [TLS](../configuration/tls.md#post-quantum-key-exchange). |
| Document encryption at rest | HPKE: DHKEM(P-384), HKDF-SHA384, AES-256-GCM | No |
| Document index and audit email hashes | HMAC-SHA256 | Not affected |
| Access tokens and ID tokens | ECDSA P-256 (ES256); RSA-3072 (RS256) for clients that require it | No |
| Internal state tokens | HMAC-SHA256 | Not affected |
| SSH CA and SSH user certificates | Ed25519 | No |
| CLI client key (DPoP, client authentication) | ECDSA P-256 | No |
| WebAuthn credentials | Whatever the security key signs with: ECDSA P-256, Ed25519 or RSA | No |

"Not affected" means a symmetric or hash-based algorithm that the NIST transition does not
retire.

The one item an attacker can collect today and decrypt later is the database: documents are
encrypted with a P-384 key. Signatures cannot be forged retroactively, so the signing keys matter
from the day a capable quantum computer exists, not before. Replacing the document key with a
post-quantum hybrid is planned, and [document key rotation](../configuration/keys.md#rotation) is
the mechanism it will use: you will add the new key to `document_keys` and the server will move
the documents.

## FIPS module

On Linux, the server and the CLI are built against the AWS-LC FIPS module (`aws-lc-rs` with its
`fips` feature). Signature verification, HPKE, HMAC, hashing and TLS on the server all run in it,
including WebAuthn assertion verification for every credential type.

This applies to Linux builds only. The macOS and Windows CLI builds use the same library without
the validated module, and keys held in the Secure Enclave, a TPM or a YubiKey are governed by
that hardware's own validation. Keys held in AWS KMS are governed by KMS's.

Set `AWS_USE_FIPS_ENDPOINT` if your AWS API calls must also go to FIPS endpoints, and
`VOUCH_ALLOWED_AAGUIDS=fips-only` if the security keys themselves must be FIPS-certified (see
[Security Hardening](security-hardening.md)).

## NIST transition dates

NIST publishes the status of each algorithm and the date it changes at
[csrc.nist.gov/projects/crypto-transitions/timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines).
As read on 2027-01-02 (page last updated December 30, 2026), it says:

> Now: elliptic-curve cryptography on curves smaller than 384 bits, including P-256 and Ed25519,
> is deprecated. NIST recommends migrating off these curves now.

> After December 31, 2027: those elliptic curves are disallowed. The only exception is legacy use:
> verifying signatures and recomputing keys for information that is already protected.

> After December 31, 2028: other quantum-vulnerable public-key algorithms, such as RSA and
> elliptic-curve cryptography on P-384 and larger curves, are deprecated.

> After December 31, 2032: quantum-vulnerable public-key algorithms are planned to be generally
> disallowed.

NIST defines *deprecated* as "May still be used in the specified manner but may present some
level of security risk" and *disallowed* as "No longer allowed for the stated purpose."

Applied to the table above:

| What | Status today | Changes |
|---|---|---|
| Token signing (P-256), SSH CA and certificates (Ed25519), CLI client key (P-256) | Deprecated | Disallowed for new signatures after December 31, 2027 |
| Document encryption (P-384), RS256 ID tokens (RSA-3072) | Acceptable | Deprecated after December 31, 2028; planned to be disallowed after December 31, 2032 |
| TLS key exchange, HMAC, AES-256-GCM | Acceptable | No change scheduled |

These dates bind US federal agencies and the organizations that follow NIST guidance by policy or
contract. If yours does, the items in the first row are the ones to watch: they depend on
post-quantum signature support in OpenSSH, in the OAuth and FAPI profiles, and in AWS KMS, and
Vouch adopts each as it becomes available. This page changes with every release that changes an
algorithm.
