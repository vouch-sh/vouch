# Real-hardware attestation fixtures

`yubikey-5c-nano-fips-enterprise.attestation.b64` is a base64url WebAuthn
attestation object captured from a physical YubiKey 5C Nano FIPS (Enterprise),
AAGUID `28969c24-0487-4a46-be39-37bc6337a24f`.

Every other test in this module builds certificates with a freshly generated
key, which by construction cannot chain to `PINNED_ROOTS`. Those tests exercise
the chain-walking logic but can never catch a pinned root being dropped,
reordered, or corrupted, because they never touch one. This fixture is the only
test input that does.

What it pins:

- The leaf (`CN=Yubico U2F EE Serial 516926366`) is signed directly by
  `CN=Yubico U2F Root CA Serial 457200631`, the certificate in
  `root_certs/yubico-fido-ca-1.pem`.
- The leaf carries `id-fido-gen-ce-aaguid` (OID 1.3.6.1.4.1.45724.1.1.4),
  non-critical, wrapping the AAGUID in two OCTET STRINGs per WebAuthn Level 2
  section 8.2.1.
- The certificate AAGUID equals the authData AAGUID, so the section 8.2 step 2
  cross-check is exercised on real data rather than a constructed pair.

Contents are not sensitive. The leaf is a Yubico *batch* attestation
certificate shared across a large production run, not a device-unique one. The
credential was throwaway and non-discoverable (`residentKey: "discouraged"`),
so it was never stored on the key or bound to an account, and `rpIdHash` is the
SHA-256 of `localhost`.

## Regenerating

Serve a page over `http://localhost` (a secure context, so WebAuthn is
available) that calls:

```js
navigator.credentials.create({ publicKey: {
  challenge: crypto.getRandomValues(new Uint8Array(32)),
  rp: { name: 'capture', id: location.hostname },
  user: { id: crypto.getRandomValues(new Uint8Array(16)),
          name: 'probe', displayName: 'probe' },
  pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  authenticatorSelection: { authenticatorAttachment: 'cross-platform',
                            residentKey: 'discouraged' },
  attestation: 'direct',
}})
```

then base64url-encode `response.attestationObject`. `attestation: "direct"` is
required — under the default `"none"` conveyance the browser strips the AAGUID
and replaces the statement, per WebAuthn Level 2 section 5.1.3.

A capture from a different YubiKey model will have a different AAGUID and may
chain to a different pinned root; update the expectations in `tests.rs` to
match rather than assuming these values.

## Yubico intermediate certificates

`yubico-attestation-intermediate-b-1.pem` and `yubico-fido-attestation-b-1.pem`
are two certificates from Yubico's published intermediate bundle,
<https://developers.yubico.com/PKI/yubico-intermediate.pem>, unmodified. They
are public CA certificates and contain nothing sensitive.

YubiKeys with firmware 5.7.4 and later chain to `root_certs/yubico-ca-1.pem`
through `Yubico Attestation Intermediate B 1` and then
`Yubico FIDO Attestation B 1`. No capture from such a key is checked in, so
these two are what shows the path validation accepts that hierarchy: both mark
Basic Constraints and Key Usage critical, and the lower one carries
`pathLenConstraint` 0.

SHA-256 of the files:

```text
e3f1b94eb3579aa295d0422e8047ac0d24bfa45d71a08a24845c535b31ab0cbf  yubico-attestation-intermediate-b-1.pem
66dd1d73245925c1e5d91324726389a08631139e880207a5f94294d0c9cc72c4  yubico-fido-attestation-b-1.pem
```
