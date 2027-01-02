# Key Management

Vouch uses seven kinds of cryptographic keys. This page covers their lifecycle and rotation.

## Key Inventory

| Key | Algorithm | Purpose | Storage |
|-----|-----------|---------|---------|
| SSH CA Key | Ed25519 | Signs SSH user certificates | File, env var, S3 config, or KMS |
| OIDC Signing Key | P-256 EC (ES256) | Signs access tokens and ID tokens (default) | Env var, S3 config, or KMS |
| OIDC RSA Signing Key | RSA-3072 (RS256) | Signs ID tokens (per-client, OIDC Core conformance) | Env var, S3 config, or KMS |
| JWT Secret | HMAC-SHA256 | Signs internal state tokens (authorization codes, WebAuthn state, CSRF) | Env var, S3 config, or KMS |
| Document Encryption Key | P-384 EC (HPKE) | Encrypts the documents stored in the database | S3 config (KMS-protected) |
| TLS Certificate | EC/RSA | HTTPS transport | Env var or S3 config |
| Client Key (per-CLI) | P-256 EC (ES256) | FAPI 2.0 client auth, DPoP proofs | macOS: Secure Enclave, no fallback. Windows: TPM 2.0, no fallback. Linux: kernel keyring (keyutils), file fallback |

All of these keys use classical (pre-quantum) algorithms. See
[Cryptographic Posture](../operations/crypto-posture.md) for what that means against the NIST
transition dates, and [vouch.sh/docs/security](https://vouch.sh/docs/security/) for the reasoning. TLS key exchange is the one surface that is
already hybrid post-quantum — see [TLS, Ports, and mTLS](tls.md#post-quantum-key-exchange).

## SSH CA Key

The SSH CA key signs all SSH user certificates. Every host that trusts Vouch certificates must have the corresponding public key in `TrustedUserCAKeys`.

### Generation

```bash
ssh-keygen -t ed25519 -f ssh_ca_key -N "" -C "vouch-ca@example.com"
```

### Configuration

```bash
# Option 1: File path (raw OpenSSH PEM)
VOUCH_SSH_CA_KEY_PATH=./ssh_ca_key

# Option 2: Inline (raw or base64-encoded PEM; takes precedence over the file)
VOUCH_SSH_CA_KEY="$(base64 -i ssh_ca_key | tr -d '\n')"

# Option 3: AWS KMS (overrides Options 1 and 2)
VOUCH_SSH_CA_KMS_KEY_ID=mrk-1234abcd5678efgh

# Option 4: Disable SSH CA
VOUCH_SSH_CA_KEY_PATH=""
```

`VOUCH_SSH_CA_KEY` accepts either raw PEM or base64-encoded PEM — the server detects which by
looking for the `-----BEGIN` header. The file at `VOUCH_SSH_CA_KEY_PATH` must be raw PEM.

> **Warning**: if the file at `VOUCH_SSH_CA_KEY_PATH` does not exist, the server **generates a
> new Ed25519 CA key and writes it there** (mode `0600`, comment `vouch-ca@{rp_id}`). That is
> convenient on first install and dangerous afterwards: starting on a fresh container, an empty
> volume, or an unmounted data directory silently issues you a brand-new CA. Every host's
> `TrustedUserCAKeys` entry stops matching and users can no longer log in with newly issued
> certificates, while `/health` stays green. Prefer `VOUCH_SSH_CA_KEY` or
> `VOUCH_SSH_CA_KMS_KEY_ID` for anything beyond a single-node install — neither auto-generates.

When using KMS, the server calls `kms:Sign` with Ed25519. The KMS key must be an asymmetric signing key with `ECC_NIST_EDWARDS25519` key spec. Use a multi-region key (`mrk-` prefix) for high availability.

### Rotation

SSH CA key rotation requires coordinated updates:

1. Generate a new CA key
2. Distribute the new public key to all hosts (add to `TrustedUserCAKeys`)
3. Update the Vouch server configuration with the new private key
4. Restart the server
5. After all existing certificates expire (max 8 hours), remove the old public key from hosts

> **Important**: During rotation, keep both the old and new CA public keys in `TrustedUserCAKeys` until step 5 — removing the old key early invalidates certificates that have not yet expired.

### Public Key Distribution

Retrieve the CA public key. The endpoint returns JSON, not an authorized-keys line:

```bash
curl -s https://auth.example.com/v1/credentials/ssh/ca
# {"public_key":"ssh-ed25519 AAAA...","comment":"vouch-ca@example.com"}
```

To write a file that `sshd` can use as `TrustedUserCAKeys`, extract the `public_key` field:

```bash
curl -s https://auth.example.com/v1/credentials/ssh/ca \
  | jq -r .public_key > /etc/ssh/vouch-ca.pub
```

> Redirecting the raw response into that file writes JSON where `sshd` expects a key, and every
> certificate login then fails.

## OIDC Signing Key (ES256)

Used to sign access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) and ID tokens (default algorithm) with ES256.

### Configuration

```bash
# Option 1: Local key (base64-encoded PEM)
VOUCH_OIDC_SIGNING_KEY="$(base64 -i oidc_signing_key.pem | tr -d '\n')"

# Option 2: AWS KMS (overrides Option 1)
VOUCH_OIDC_SIGNING_KMS_KEY_ID=mrk-abcd1234efgh5678
```

If neither is set, an ephemeral key is generated on startup. This means tokens cannot be verified after a server restart unless the same key is provided.

When using KMS, the server calls `kms:Sign` with P-256 ECDSA (`ECC_NIST_P256` key spec). Use a multi-region key (`mrk-` prefix) for high availability.

### Generation

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out oidc_signing_key.pem
```

> **Note**: use `openssl genpkey`, which produces PKCS#8, rather than `openssl ecparam -genkey`,
> which produces SEC1. The server accepts only PKCS#8. Tell them apart from the PEM header on the
> first line: PKCS#8 labels it `PRIVATE KEY`, while SEC1 labels it `EC PRIVATE KEY`. If you have a
> SEC1 key, convert it:
>
> ```bash
> openssl pkey -in sec1_key.pem -out pkcs8_key.pem
> ```

### Rotation

When rotating the OIDC signing key:

1. Generate a new key
2. Update the server configuration
3. Restart the server
4. The JWKS endpoint (`/oauth/jwks`) automatically serves the new public key
5. Relying parties that cache JWKS will pick up the new key on their next refresh

## OIDC RSA Signing Key (RS256)

Used to sign ID tokens with RS256 algorithm per [OIDC Core Section 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDToken) and all AWS credential tokens. RS256 is the default `id_token_signed_response_alg` in the OIDC specification and must be supported for conformance. Clients can select RS256 via OAuth 2.0 Dynamic Client Registration (`id_token_signed_response_alg` field). The AWS token endpoint (`/v1/credentials/aws/token`) issues one RS256-signed token that serves both STS `AssumeRoleWithWebIdentity` and, as the `sso-oidc:CreateTokenWithIAM` assertion, the IAM Identity Center trusted-token-issuer contract (which rejects ES256).

Access tokens are always signed with ES256 (the OIDC Signing Key above).

### Generation

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out oidc_rsa_key.pem
```

The server rejects keys smaller than 3072 bits at startup.

### Configuration

```bash
# Option 1: Local key (base64-encoded PEM)
VOUCH_OIDC_RSA_SIGNING_KEY="$(base64 -i oidc_rsa_key.pem | tr -d '\n')"

# Option 2: AWS KMS (overrides Option 1)
VOUCH_OIDC_RSA_SIGNING_KMS_KEY_ID=mrk-rsa1234abcd5678
```

If neither is set, an ephemeral RSA-3072 key is generated on startup. This means RS256 ID tokens and AWS credential tokens cannot be verified after a server restart, and verification fails across multiple instances (each generates its own key). Any deployment using the AWS integration needs a durable key. A warning is logged when an ephemeral key is generated.

When using KMS, the key must be:
- Key spec: `RSA_3072`
- Key usage: `SIGN_VERIFY`
- Signing algorithm: `RSASSA_PKCS1_V1_5_SHA_256`

Use a multi-region key (`mrk-` prefix) for high availability.

### Rotation

When rotating the OIDC RSA signing key:

1. Generate a new RSA-3072 key
2. Update the server configuration
3. Restart the server
4. The JWKS endpoint (`/oauth/jwks`) automatically serves the new public key
5. Relying parties that cache JWKS will pick up the new key on their next refresh

## JWT Secret

Used for signing internal state tokens (authorization codes, WebAuthn challenge state, CSRF tokens) with HS256. Access tokens are signed with the OIDC signing key (ES256) per [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068).

### Configuration

```bash
# Option 1: Local secret (must be at least 32 characters)
VOUCH_JWT_SECRET="$(openssl rand -base64 48)"

# Option 2: AWS KMS HMAC (eliminates the need for VOUCH_JWT_SECRET)
VOUCH_JWT_HMAC_KMS_KEY_ID=mrk-5678abcd1234efgh
```

When using KMS, the server uses `kms:GenerateMac` and `kms:VerifyMac` with HMAC-SHA256. The KMS key must be a `HMAC_256` key type. Use a multi-region key (`mrk-` prefix) for high availability.

### Generation (local secret)

```bash
openssl rand -base64 48
```

### Rotation

Changing the JWT secret (or KMS key) invalidates all existing sessions. Users must re-authenticate.

1. Generate a new secret or KMS key
2. Update `VOUCH_JWT_SECRET` or `VOUCH_JWT_HMAC_KMS_KEY_ID`
3. Restart the server
4. All users must run `vouch login` again

## Document Encryption Key

Encrypts the documents in the database (users, sessions, authenticators, OAuth clients and
secrets, SCIM tokens, per-org signing keys) with HPKE. The private key is encrypted by a KMS key
and stored in the S3 config; the server decrypts it with `kms:Decrypt` at startup and holds it in
memory for the lifetime of the process.

### Provisioning

```bash
vouch-server generate-document-key --kms-key-id mrk-<your-kms-key-id>
```

KMS generates a P-384 key pair and returns the private key already encrypted; the plaintext
private key never exists outside KMS and the running server. The command prints a `document_keys`
list holding the new key:

```json
{
  "document_keys": [
    {
      "kms_key_id": "mrk-<your-kms-key-id>",
      "encrypted_private_key": "<base64-encoded KMS ciphertext>",
      "algorithm": "p384",
      "public_key": "<base64-encoded public key>",
      "key_id": "3fa9c1d2a0b4e6f8",
      "is_primary": false
    }
  ]
}
```

`key_id` is how the server's logs and error messages refer to this key. It and `public_key` are
there for you; the server ignores them, so paste the entry in whole. You do not choose the
algorithm: `p384` is the only one, and Vouch changes it for you in a later release.

### Configuration

For a new deployment, merge the output into the S3 config and change `"is_primary"` to `true`.
Exactly one entry in `document_keys` must be primary: it is the key new documents are encrypted
with. The command prints `false` because a key added to a running deployment must not become
primary straight away; see [Rotation](#rotation).

Set the key before the server first starts on a new database. Adding a document key to a database
that already holds unencrypted documents is refused at startup, and so is removing it from one
that holds encrypted documents.

A deployment provisioned before `document_keys` existed has a single `document_key` block holding
the same fields. It keeps working unchanged. To move it to the list, upgrade every server first,
then put the block in `document_keys` with `"is_primary": true` and delete `document_key`.

### Rotation

SSH CA key rotation requires coordinated updates:

1. Generate a new CA key
2. Distribute the new public key to all hosts (add to `TrustedUserCAKeys`)
3. Update the Vouch server configuration with the new private key
4. Restart the server
5. After all existing certificates expire (max 8 hours), remove the old public key from hosts

> **Important**: During rotation, keep both the old and new CA public keys in `TrustedUserCAKeys` until step 5 — removing the old key early invalidates certificates that have not yet expired.

### Public Key Distribution

Retrieve the CA public key. The endpoint returns JSON, not an authorized-keys line:

```bash
curl -s https://auth.example.com/v1/credentials/ssh/ca
# {"public_key":"ssh-ed25519 AAAA...","comment":"vouch-ca@example.com"}
```

To write a file that `sshd` can use as `TrustedUserCAKeys`, extract the `public_key` field:

```bash
curl -s https://auth.example.com/v1/credentials/ssh/ca \
  | jq -r .public_key > /etc/ssh/vouch-ca.pub
```

> Redirecting the raw response into that file writes JSON where `sshd` expects a key, and every
> certificate login then fails.

## OIDC Signing Key (ES256)

Used to sign access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) and ID tokens (default algorithm) with ES256.

### Configuration

```bash
# Option 1: Local key (base64-encoded PEM)
VOUCH_OIDC_SIGNING_KEY="$(base64 -i oidc_signing_key.pem | tr -d '\n')"

# Option 2: AWS KMS (overrides Option 1)
VOUCH_OIDC_SIGNING_KMS_KEY_ID=mrk-abcd1234efgh5678
```

If neither is set, an ephemeral key is generated on startup. This means tokens cannot be verified after a server restart unless the same key is provided.

When using KMS, the server calls `kms:Sign` with P-256 ECDSA (`ECC_NIST_P256` key spec). Use a multi-region key (`mrk-` prefix) for high availability.

### Generation

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out oidc_signing_key.pem
```

> **Note**: use `openssl genpkey`, which produces PKCS#8, rather than `openssl ecparam -genkey`,
> which produces SEC1. The server accepts only PKCS#8. Tell them apart from the PEM header on the
> first line: PKCS#8 labels it `PRIVATE KEY`, while SEC1 labels it `EC PRIVATE KEY`. If you have a
> SEC1 key, convert it:
>
> ```bash
> openssl pkey -in sec1_key.pem -out pkcs8_key.pem
> ```

### Rotation

When rotating the OIDC signing key:

1. Generate a new key
2. Update the server configuration
3. Restart the server
4. The JWKS endpoint (`/oauth/jwks`) automatically serves the new public key
5. Relying parties that cache JWKS will pick up the new key on their next refresh

## OIDC RSA Signing Key (RS256)

Used to sign ID tokens with RS256 algorithm per [OIDC Core Section 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDToken) and all AWS credential tokens. RS256 is the default `id_token_signed_response_alg` in the OIDC specification and must be supported for conformance. Clients can select RS256 via OAuth 2.0 Dynamic Client Registration (`id_token_signed_response_alg` field). The AWS token endpoint (`/v1/credentials/aws/token`) issues one RS256-signed token that serves both STS `AssumeRoleWithWebIdentity` and, as the `sso-oidc:CreateTokenWithIAM` assertion, the IAM Identity Center trusted-token-issuer contract (which rejects ES256).

Access tokens are always signed with ES256 (the OIDC Signing Key above).

### Generation

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out oidc_rsa_key.pem
```

The server rejects keys smaller than 3072 bits at startup.

### Configuration

```bash
# Option 1: Local key (base64-encoded PEM)
VOUCH_OIDC_RSA_SIGNING_KEY="$(base64 -i oidc_rsa_key.pem | tr -d '\n')"

# Option 2: AWS KMS (overrides Option 1)
VOUCH_OIDC_RSA_SIGNING_KMS_KEY_ID=mrk-rsa1234abcd5678
```

If neither is set, an ephemeral RSA-3072 key is generated on startup. This means RS256 ID tokens and AWS credential tokens cannot be verified after a server restart, and verification fails across multiple instances (each generates its own key). Any deployment using the AWS integration needs a durable key. A warning is logged when an ephemeral key is generated.

When using KMS, the key must be:
- Key spec: `RSA_3072`
- Key usage: `SIGN_VERIFY`
- Signing algorithm: `RSASSA_PKCS1_V1_5_SHA_256`

Use a multi-region key (`mrk-` prefix) for high availability.

### Rotation

When rotating the OIDC RSA signing key:

1. Generate a new RSA-3072 key
2. Update the server configuration
3. Restart the server
4. The JWKS endpoint (`/oauth/jwks`) automatically serves the new public key
5. Relying parties that cache JWKS will pick up the new key on their next refresh

## JWT Secret

Used for signing internal state tokens (authorization codes, WebAuthn challenge state, CSRF tokens) with HS256. Access tokens are signed with the OIDC signing key (ES256) per [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068).

### Configuration

```bash
# Option 1: Local secret (must be at least 32 characters)
VOUCH_JWT_SECRET="$(openssl rand -base64 48)"

# Option 2: AWS KMS HMAC (eliminates the need for VOUCH_JWT_SECRET)
VOUCH_JWT_HMAC_KMS_KEY_ID=mrk-5678abcd1234efgh
```

When using KMS, the server uses `kms:GenerateMac` and `kms:VerifyMac` with HMAC-SHA256. The KMS key must be a `HMAC_256` key type. Use a multi-region key (`mrk-` prefix) for high availability.

### Generation (local secret)

```bash
openssl rand -base64 48
```

### Rotation

Changing the JWT secret (or KMS key) invalidates all existing sessions. Users must re-authenticate.

1. Generate a new secret or KMS key
2. Update `VOUCH_JWT_SECRET` or `VOUCH_JWT_HMAC_KMS_KEY_ID`
3. Restart the server
4. All users must run `vouch login` again

## Document Encryption Key

Encrypts the documents in the database (users, sessions, authenticators, OAuth clients and
secrets, SCIM tokens, per-org signing keys) with HPKE. The private key is encrypted by a KMS key
and stored in the S3 config; the server decrypts it with `kms:Decrypt` at startup and holds it in
memory for the lifetime of the process.

### Provisioning

```bash
vouch-server generate-document-key --kms-key-id mrk-<your-kms-key-id>
```

KMS generates a P-384 key pair and returns the private key already encrypted; the plaintext
private key never exists outside KMS and the running server. The command prints a JSON block:

```json
{
  "kms_key_id": "mrk-<your-kms-key-id>",
  "encrypted_private_key": "<base64-encoded KMS ciphertext>",
  "algorithm": "p384",
  "public_key": "<base64-encoded public key>",
  "key_id": "3fa9c1d2a0b4e6f8"
}
```

`key_id` is how the server's logs and error messages refer to this key. It and `public_key` are
there for you; the server ignores them, so paste the block in whole. You do not choose the
algorithm: `p384` is the only one, and Vouch changes it for you in a later release.

### Configuration

A deployment with one key puts the block in the S3 config as `document_key`:

```json
{
  "document_key": {
    "kms_key_id": "mrk-<your-kms-key-id>",
    "encrypted_private_key": "<base64-encoded KMS ciphertext>"
  }
}
```

Set it before the server first starts on a new database. Adding a document key to a database that
already holds unencrypted documents is refused at startup, and so is removing it from one that
holds encrypted documents.

### Rotation

To replace the document key, list both keys under `document_keys` with exactly one of them
`is_primary`. The **primary** key is the only one new documents are encrypted with. Every other
key in the list is **secondary**: the server uses it only to read documents that have not been
moved to the primary key yet. The server moves them itself, in the background.

Document keys are read at startup only, so each step below ends with restarting every server.

1. **Upgrade first.** Every server must run a release that understands `document_keys` before
   you use it. An older server ignores the list and starts with no document key at all.

2. **Generate the new key** with `generate-document-key` and note its `key_id`.

3. **Add the new key beside the current one.** Add the printed entry to `document_keys` as it is
   (if the deployment still has a `document_key` block, move that into the list first). The
   current key stays primary:

   ```json
   {
     "document_keys": [
       { "kms_key_id": "mrk-...", "encrypted_private_key": "<current>", "is_primary": true },
       { "kms_key_id": "mrk-...", "encrypted_private_key": "<new>", "is_primary": false }
     ]
   }
   ```

   Restart every server. Each logs the keys it loaded:

   ```text
   Document encryption initialized (KMS HPKE): ..., primary document key 77b0e4aa5c1d2e3f
   Secondary document key 3fa9c1d2a0b4e6f8 loaded: ...
   ```

   Do not skip this step. Servers restart one at a time, and a server that has not loaded the new
   key cannot read what another server writes with it.

4. **Make the new key primary.** Set `"is_primary"` to `true` on the new entry and `false` on
   the old one, and restart every server. New documents are now encrypted with the new key, and the background task moves the
   existing ones: up to 5,000 documents per cleanup cycle (`cleanup_interval_minutes`, 15 by
   default). It logs its progress each cycle and once when it has finished:

   ```text
   Document re-seal: moved 5000 documents to the primary document key this cycle, 2911 remain
   Document re-seal: 2911 documents remain on secondary key 77b0e4aa5c1d2e3f
   Document re-seal: complete, every document is sealed with the primary document key ...
   ```

5. **Remove the old key from the list** once the server has logged `Document re-seal: complete`
   and your audit retention period has passed (see below). Restart every server.

6. **Keep the old entry and its KMS key** somewhere safe for as long as you keep database backups
   taken before step 5. Restoring one of those backups needs the old key: add its entry back to
   the list and the server reads the restored documents and moves them again.

After step 3 you cannot go back to a release that predates `document_keys`: such a server cannot
read documents written since.

#### What the server refuses to do

A mistake in the key list is caught at startup, before anything is written. The server does not
start, and the log says what to put back:

| You did | Startup error | Fix |
|---|---|---|
| Replaced the key with a new one instead of adding it | `none of the configured document keys can open the stored documents` | Add the previous key back to `document_keys` without `is_primary`. |
| Removed a key before the re-seal finished | `stored documents are sealed with document key <key_id>, which is not configured` | Add that key's entry back. Remove it only after `Document re-seal: complete`. |
| Removed every document key | `the database holds encrypted documents, but no document key is configured` | Restore the key. |
| Marked no entry, or more than one, `is_primary` | `document_keys must have exactly one entry with "is_primary": true` | Mark exactly one. |
| Set both `document_key` and `document_keys` | `S3 config has both document_key and document_keys` | Move the block into the list and delete `document_key`. |

None of these loses data: restoring the configuration restores the deployment. The one thing that
cannot be undone is deleting a KMS key that documents or backups still depend on.

#### Audit search by email

Audit events are not re-written by a rotation. Each event stores a keyed hash of the email
address, and the hashing key is derived from the document key that was primary when the event was
recorded. While the old key is in the list, searching audit events by email finds events recorded
under either key. After you remove it, a search by email no longer finds events recorded before
the rotation. Those events are still there and still match searches by user ID, domain, event
type and date.

Authentication and OAuth events are deleted after `auth_events_retention_days` and
`oauth_events_retention_days`. Keeping the old key in the list for that long after step 4 means
no search misses them. Administrative and organization events are kept indefinitely, so removing
the old key always ends email search over the older ones.

### How documents record their key

Every document row records the HPKE cipher suite it was sealed with, as a prefix on the stored
encapsulated key using the RFC 9180 codepoints (`hpke:0011:0002:0002:` for the current
DHKEM(P-384) + HKDF-SHA384 + AES-256-GCM suite). Under `document_keys` the prefix also carries the
`key_id` of the key that sealed the row. That is what lets rows under different keys, and later
under different algorithms, coexist in one database, and what lets the server tell exactly which
keys the stored documents still need.

## Per-Org Issuer Signing Keys

Vouch can give an organization its own OIDC issuer host with a dedicated signing key set, so that
a token issued for one organization does not verify against another's JWKS. This only activates on
a deployment that has both document encryption (a KMS-backed `document_key` in the S3 config) and
an organization that has claimed an issuer subdomain — the shape used by the hosted Vouch service.

A single-organization self-hosted deployment does not use it: every token is signed with the
platform keys described above.

> **Startup invariant**: if any issuer subdomain is claimed in the database but document
> encryption is *not* configured, the server refuses to start. Per-org private keys are never
> stored in plaintext, so the encrypting document store is a hard requirement. See
> [Troubleshooting](../operations/troubleshooting.md#the-server-wont-start).

## TLS Certificate

See [TLS Configuration](tls.md) for details on TLS certificate management and hot-reload.
