# Troubleshooting

## The server won't start

Vouch fails fast: rather than starting in a half-configured state, it validates everything at boot
and exits with a message naming the problem. Read the last line of output — it is almost always
specific enough to act on.

The full list of fatal conditions is in
[Startup Validation](../reference/environment-variables.md#startup-validation). The ones that come
up most:

**`No upstream IdP configured. Set VOUCH_IDPS=<slug>[,<slug>...]`**
At least one identity provider is mandatory. Set `VOUCH_IDPS` plus that slug's
`VOUCH_IDP_<SLUG>_*` variables. Remember that hyphens in a slug become underscores in the variable
names: `corp-saml` → `VOUCH_IDP_CORP_SAML_*`.

**`Refusing to start: the configured document keys cannot read the stored documents`**
The document keys in the S3 configuration do not match the documents in the database, usually
because a key was replaced or removed during a rotation. Nothing has been written. The rest of the
message names the key to put back; see
[what the server refuses to do](../configuration/keys.md#what-the-server-refuses-to-do).

**`Failed to configure IdP '<id>'`**
Discovery or metadata could not be fetched at startup. Check that the issuer or metadata URL is
reachable *from the server* and returns what it should:

```bash
curl -s "$VOUCH_IDP_GOOGLE_ISSUER/.well-known/openid-configuration" | jq .issuer
```

If the IdP uses an internal certificate authority, set `VOUCH_EXTRA_CA_CERTS` to a PEM bundle
containing it. If the discovery document's `issuer` field differs from what you configured — even
by a trailing slash — they must be made to match.

**`VOUCH_JWT_SECRET must be at least 32 characters`**
Generate one with `openssl rand -base64 48`. A secret made of one repeated character is also
rejected, and one with fewer than 8 distinct bytes logs a warning.

**`Partial TLS configuration: set both VOUCH_TLS_CERT and VOUCH_TLS_KEY ... or neither.`**
Both or neither. Setting only one is always a mistake, so it is refused rather than silently
serving plaintext.

**`Duplicate IdP slug '<id>'`**
Two entries in `VOUCH_IDPS` (or `idps[].id` in S3) share a slug. Rename one.

**Wildcard CORS rejected**
`VOUCH_CORS_ORIGINS=*` is invalid. UI routes use credentialed cookie sessions, and the CORS
specification forbids wildcard origins with credentials. List origins explicitly.

**`issuer subdomains are claimed but document encryption is not configured`**
An organization claimed an issuer subdomain while a document encryption key was configured, and
that key is now absent. Per-organization signing keys are never stored in plaintext, so the server
will not start without the key that decrypts them. Restore the `document_key` block in your S3
configuration, or release the subdomains before starting.

**`Failed to fetch S3 configuration`**
S3 configuration is enabled and the object could not be fetched or parsed. Unlike runtime polling —
which fails open and keeps the running configuration — startup fails closed. Check the bucket name,
key, region, and that the instance role has `s3:GetObject` and `s3:HeadObject`.

**`Failed to start mTLS listener`**
The mTLS listener starts automatically whenever TLS is configured, and a bind failure on its port
is fatal. The most common cause is another process on the port; change it with `VOUCH_MTLS_PORT`.

**The server starts but binds the wrong port.**
Not an error. When TLS is configured, `VOUCH_LISTEN_ADDR` is ignored and the server binds 443 and
80. See [Ports and Endpoints](../reference/ports-and-endpoints.md).

**Port 80 fails to bind but the server keeps running.**
Also expected: this is logged as a warning, not a fatal error, and you lose only the HTTP→HTTPS
redirect. On Linux, binding below 1024 needs `CAP_NET_BIND_SERVICE`.

## Common Issues

### Server Connection Issues

**"Connection refused" or timeouts**

1. Check server health: `curl -k https://auth.example.com/health`
2. Check DNS resolution: `dig auth.example.com`
3. Check TLS: `openssl s_client -connect auth.example.com:443`
4. Check firewall rules (port 443 must be accessible)

### Client Registration Issues

**`This version of vouch is too old` or `vouch_os is required`**

`VOUCH_REQUIRE_APP_ATTEST` is on and the CLI does not report its operating system. Upgrade `vouch`,
then run `vouch login`.

**`this server only accepts the signed vouch release on macOS`**

`VOUCH_REQUIRE_APP_ATTEST` is on and the Mac runs an unsigned build, such as one compiled from
source, or has not registered since the setting was turned on. Install the signed release, then run
`vouch login`.

**`Apple App Attest failed` or `Apple App Attest did not answer`**

`VOUCH_REQUIRE_APP_ATTEST` is on and the Mac cannot reach Apple. Allow `*.appattest.apple.com` on
port 443 and exempt it from TLS inspection. On a closed network, turn the setting off.

**`App Attest is not available`**

`VOUCH_REQUIRE_APP_ATTEST` is on and the Mac probably runs a version older than macOS 27. Upgrade macOS.
If it is already on macOS 27, reinstall `vouch`.

**`access_denied` naming Client Attestation, at `vouch login` or `vouch enroll`**

The organization enabled the `client_attestation` policy, and the client did not prove that it is the
signed `vouch` release. Linux, Windows, and third-party apps never can.

**`vouch_attestation was refused`**

Apple's proof did not verify. The server logs the reason at `warn`: search the log for
`Client attestation refused`. If it names System Integrity Protection and Full Security, turn both on.

### Windows TPM Issues

`vouch` on Windows keeps its client key in the PC's TPM and does not log in without one. The key
cannot be copied to another PC.

**`vouch keeps its client key in this PC's TPM, and the TPM did not work`**

Run `tpm.msc` on the PC. It should say that the TPM is ready for use, with specification version 2.0.

- **No compatible TPM found on a PC**: turn it on in the UEFI (BIOS) settings. It may be called
  Intel PTT, AMD fTPM, or Security Device.
- **No compatible TPM found on a virtual machine**: add a virtual TPM to the VM. This includes
  Windows Server VMs and cloud desktops.

**A user must log in again after the TPM was cleared or replaced, or on another virtual desktop**

The old key only worked with the old TPM. `vouch login` creates a new key and registers it.

### SCIM Provisioning Issues

**User not de-provisioned**
- Verify the SCIM bearer token is valid and not expired
- Check the SCIM audit log for errors
- Confirm the IdP is sending DELETE requests to the correct endpoint

**SCIM token rejected**
- Tokens are shown once at creation and cannot be retrieved after
- Generate a new token via the admin API (`POST /api/v1/org/scim-tokens`) and update the IdP configuration

### Mutual-TLS Client Authentication Issues

A client whose certificate fails authentication receives only `invalid_client`. The server logs
the reason at `warn` with the client ID: search the log for `mTLS client authentication failed`.

**`certificate chain not trusted` for a client using `tls_client_auth`**

The client's certificate does not chain to a CA in `VOUCH_MTLS_CLIENT_CA_CERTS`, has expired or
is not yet valid, or carries an extended key usage without client authentication. Check the chain
against the same bundle the server loads:

```bash
openssl verify -purpose sslclient -CAfile /etc/vouch/mtls-client-cas.pem \
  -untrusted intermediates.pem client.crt
```

A self-signed certificate never passes; register such a client with
`self_signed_tls_client_auth` and its certificate in the JWKS `x5c` instead.

**`tls_client_auth is not enabled`**

`VOUCH_MTLS_CLIENT_CA_CERTS` is not set, so the server cannot validate any `tls_client_auth`
certificate. Set it to the bundle of CAs that issue your clients' certificates and restart. See
[TLS, Ports, and mTLS](../configuration/tls.md#client-certificate-authorities-for-tls_client_auth).

**`subject mismatch` for a client using `tls_client_auth`**

The registered `tls_client_auth_subject_dn` must be the **RFC 4514** string
representation of the certificate subject, which lists RDNs in the reverse of
their DER order. OpenSSL prints that order only when you ask for it:

```bash
openssl x509 -in client.crt -noout -subject -nameopt rfc2253
```

The default `-subject` output, the `Subject:` line in `-text`, and
`-nameopt oneline` all print the **opposite** RDN order, so pasting any of them
for a subject with two or more RDNs gives `subject mismatch`. For example, a
certificate issued with `-subj '/O=Acme/CN=foo'` prints `O=Acme, CN=foo` by
default but must be registered as `CN=foo,O=Acme`.

When the registered value matches only after reversing the RDN order, the
server logs a warning naming this as the cause — search the log for
`RDN order reversed`.

Spacing and attribute-name case are *not* significant: `O = Acme`, `o=acme`,
and `O=Acme` all compare equal, as does a multi-valued RDN written
`CN=foo + O=Acme` or `CN=foo+O=Acme`.

### Identity Provider Issues

**"Failed to fetch upstream OIDC discovery document"**

1. Verify the configured `VOUCH_IDP_<SLUG>_ISSUER` is correct and reachable: `curl -s $VOUCH_IDP_<SLUG>_ISSUER/.well-known/openid-configuration | jq .issuer`
2. Verify the issuer URL uses HTTPS (HTTP is only allowed for `localhost`)
3. Confirm the server can make outbound HTTPS requests (firewall, proxy)

**"Issuer mismatch" during OIDC discovery**
- The `issuer` field in the discovery document must exactly match `VOUCH_IDP_<SLUG>_ISSUER` (trailing slashes matter)
- Some providers require a trailing slash (e.g., Auth0: `https://tenant.auth0.com/`)
- Entra `/organizations/v2.0` is special-cased — its `{tenantid}` template issuer is accepted
- Entra `/common/v2.0` is rejected at startup; use `/organizations/v2.0` or a single-tenant URL (see [Microsoft Entra ID](../idp/entra-id.md))

**"Failed to fetch SAML IdP metadata"**
- Verify the configured `VOUCH_IDP_<SLUG>_METADATA_URL` is correct and reachable
- Verify the URL returns XML, not an HTML login page
- Confirm the server can make outbound HTTPS requests

**SAML signature verification errors**
- Confirm the IdP's signing certificate in the metadata is current and not expired
- Confirm the server clock is NTP-synchronized — SAML assertions have time-based validity windows (5 minutes of skew tolerance is common)
- Verify the IdP assertion signing algorithm matches what the server expects

**"Duplicate IdP slug"**
- Every entry in `VOUCH_IDPS` / `idps[].id` must be unique. Rename one of them.

### AWS Credential Issues

**`aws_identity_unsupported` (HTTP 422) from `vouch credential aws`**

The AWS token carries the user's email as the STS source identity and as the
`vouch:Email` session tag, and AWS refuses some characters email addresses
allow:

- Source identity: ASCII letters, digits, and `_+=,.@-`, 2 to 256 characters.
  An apostrophe (`o'malley@…`), a non-ASCII letter (`jürgen@…`), or a space
  is refused.
- Session tag values: letters, digits, spaces, and `_.:/=+-@`, 1 to 256
  characters. An apostrophe is refused. Vouch never sets a tag with an empty
  value: a blank org domain or agent name omits that tag, and a blank email
  refuses the token.

The token also names the STS role session (the
`https://aws.amazon.com/role_session_name` claim) with the first 64 characters
of the same email, so it follows the source-identity rule. STS rejects a
request whose `RoleSessionName` differs from the claim. It also caps the role
session at one hour (the `https://aws.amazon.com/session_duration` claim):
STS issues the shorter of that and any `DurationSeconds` the caller requests,
so credentials minted from the token never last longer than one hour.

Vouch refuses the token instead of rewriting the value, because the source
identity is what CloudTrail records and trust policies match. The
`vouch:Agent` tag, which an AI agent's DPoP proof names, is held to the same
tag rule. The only fix is an email address in the upstream IdP that AWS
accepts.

**Which AI agent session made an AWS call**

When the CLI detects an AI coding agent, the AWS token carries four session
tags, all transitive, which CloudTrail records under `principalTags`:

| Tag | Value |
|-----|-------|
| `vouch:AccessType` | `ai` |
| `vouch:Agent` | The agent's name, e.g. `claude-code` |
| `vouch:AgentSession` | The agent's own session ID (Claude Code's `CLAUDE_CODE_SESSION_ID`, Codex's `CODEX_THREAD_ID`, Amp's `AMP_THREAD_ID`); omitted when the agent exports none |
| `vouch:AgentEvidence` | `env` (an agent environment variable), `process` (an agent among the CLI's parent processes, by its binary or by the script an interpreter such as `node` or `python` runs), or `env+process` |

The nested `vouch` claim carries the same values as `vouch/agent`,
`vouch/agent_session`, and `vouch/agent_evidence` for an IAM OIDC provider
that maps trusted identity propagation runtime claims.

Every one of these is the CLI's own assertion. Use them to trace a call back
to an agent transcript, or to deny agents; never grant access on them.

**`vouch` cannot reach the agent on a Mac**

On macOS, a release build of `vouch-agent` serves only a `vouch` binary signed
by the same team. It closes any other connection to `agent.sock` and records
`connection_rejected` with the reason `code signature mismatch` in
`~/.local/state/vouch/audit.log`. This stops another program run by the same
user, such as an AI agent, from reading the session token or a credential
cached for the person.

A `vouch` built from source is refused the same way: run the `vouch-agent`
from the same build. An agent built from source checks only the user ID, as
agents on Linux do. The SSH agent socket, `ssh-agent.sock`, also checks only
the user ID, because `ssh` itself connects to it.

## Debug Logging

Enable verbose logging for troubleshooting:

```bash
# Server
RUST_LOG=debug vouch-server
```

For component-specific logging:

```bash
RUST_LOG=vouch_server=debug
```

## Getting Help

- [GitHub Issues](https://github.com/vouch-sh/vouch/issues) — Bug reports
- [GitHub Discussions](https://github.com/vouch-sh/vouch/discussions) — Questions
- [Security Issues](https://vouch.sh/docs/) — Security vulnerabilities
