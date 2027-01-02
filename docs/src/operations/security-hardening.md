# Security Hardening

Vouch ships with secure defaults, so most of this page is describing behavior you get for free —
worth knowing because it shapes what you will see in logs and support tickets. Two sections
describe controls you must opt into: authenticator policy and trusted proxies.

## Authenticator policy

Vouch only issues credentials to a hardware security key it can prove is genuine, and there is no
setting that relaxes that. Every registration must satisfy both checks below; the only thing you
configure is whether to narrow it further to specific models.

**Attestation format.** Only `packed` and `fido-u2f` are accepted. Everything else is rejected at
registration with a 400 — `none` (software authenticators and browser-synced passkeys), the
platform formats `tpm`, `apple`, `android-key` and `android-safetynet` (Windows Hello, Touch ID,
Android), and any identifier not on that list. Format identifiers are matched case-sensitively, so
`Packed` is not `packed`.

**Attestation certificate.** The authenticator must present an `x5c` chain that validates against
a pinned Yubico root. Self-attestation is rejected, and so is a chain that is present but does not
verify — a self-signed certificate offered in `x5c` is refused exactly like no certificate at all.
This is what makes the `hardware_verified` claim in issued tokens a statement Vouch can support,
so it is not configurable.

The chain is validated as an RFC 5280 certification path, not only as a run of signatures. Every
certificate must be inside its validity period at the moment the registration request arrives,
must name the certificate above it as its issuer, and must carry no critical extension the server
does not process. Every certificate that issues another must be a CA certificate (`cA` TRUE, and
`keyCertSign` when a Key Usage extension is present) and must respect any path length constraint
above it, including the pinned root's own. A registration that fails any of these gets the same
`attestation_chain_invalid` 400 as a chain that does not reach a pinned root; the specific reason
is in the server log line `Rejected registration: x5c chain validation failed`.

Two operational consequences:

- **The server clock matters at registration.** A clock far enough off to fall outside a
  certificate's validity period rejects genuine keys. Yubico's attestation certificates are valid
  from 2014 or later and run to 2050 or have no expiry, so ordinary drift is harmless.
- **An authenticator whose attestation certificate has expired cannot be newly registered.**
  Credentials registered before the expiry keep working: the chain is examined only at
  registration, never at login.

The practical consequence: **Vouch enrolls YubiKeys.** Authenticators from other vendors chain to
their own vendor roots, which are not pinned, and are rejected at registration.

### Restricting which authenticator models may enroll

```bash
# Any authenticator with a valid attestation chain (default)
VOUCH_ALLOWED_AAGUIDS=

# Only FIPS-certified YubiKey models
VOUCH_ALLOWED_AAGUIDS=fips-only

# Any YubiKey 5 series model, including FIPS, Enterprise, and Bio Multi-protocol
VOUCH_ALLOWED_AAGUIDS=yubikey-5

# An explicit allowlist of AAGUIDs
VOUCH_ALLOWED_AAGUIDS=cb69481e-8ff7-4039-93ec-0a2729a154a8,d8522d9f-575b-4866-88a9-ba99fa02f35b
```

The AAGUID identifies an authenticator *model*, not an individual device. The two keywords are
maintained lists: `fips-only` matches FIPS-certified YubiKeys, `yubikey-5` matches the YubiKey 5
series (excluding the Security Key series and Bio FIDO Edition). Anything else is parsed as a
comma-separated list of AAGUID UUIDs, and a malformed entry is a fatal startup error.

The AAGUID is read from the `id-fido-gen-ce-aaguid` extension of the verified attestation
certificate, never from the client-supplied `authData`. A chain that validates but carries no such
extension proves the key is genuine without saying which model it is, so it yields no AAGUID and
is rejected whenever a policy is configured.

If your organization has a contractual FIPS requirement for the authenticator itself, `fips-only`
is the control that enforces it. Nothing else in Vouch does.

> Restricting AAGUIDs affects enrollment. Users who already enrolled a now-disallowed model keep
> working; tighten the policy before rolling out keys, not after.

### What the certificate is checked against

The leaf is checked against the certificate requirements in WebAuthn Level 2 section 8.2.1, in
addition to the chain terminating at a pinned Yubico root:

- the certificate is X.509 version 3;
- if it carries a Basic Constraints extension, `cA` is false;
- if it carries the `id-fido-gen-ce-aaguid` extension, that extension is not marked critical and
  its value is the AAGUID wrapped in two OCTET STRINGs.

A malformed AAGUID extension fails the registration rather than being skipped. When `authData`
also carries an AAGUID, the two are cross-checked and a disagreement fails the registration. There
is no setting for any of this.

## Client attestation

`vouch` registers itself as an OAuth client the first time it logs in to a server. By default the
server does not check that the client is genuine. Set `VOUCH_REQUIRE_APP_ATTEST=true` to require
proof from Macs:

```bash
VOUCH_REQUIRE_APP_ATTEST=true
```

In the [S3 configuration document](../reference/s3-config-schema.md), set `"require_app_attest": true`.
The document overrides the variable. Restart the server to apply a change to either.

`vouch` on macOS must then prove, using Apple App Attest, that it is the signed release. The server
checks Apple's certificate chain, the application ID, and that the proof covers the client key being
registered.

| Client | Off (default) | On |
|--------|---------------|----|
| Signed `vouch` release on macOS | Registers without a proof | Registers with a proof |
| Unsigned `vouch` build on macOS | Registers | Refused |
| `vouch` on Linux or Windows | Registers | Registers without a proof; these platforms offer none |
| `vouch` too old to report its operating system, on any platform | Registers | Refused until upgraded |

**The setting alone does not keep an imitation of `vouch` out.** The operating system is self-reported,
so an imitation can say that it runs on Linux and register without a proof. The setting makes Macs
supply proof; the [`client_attestation` policy](../admin/policies.md#preconfigured-policies) acts on
it, for each organization that enables it. The policy refuses logins and enrollments from every client
without a proof, which includes the genuine `vouch` on Linux and Windows.

Turn the setting on if any organization on the server uses the policy. Leave it off on a closed
network, where Macs cannot reach Apple. At startup the server logs
`App Attest: required for vouch on macOS`, with the application ID it accepts, or
`App Attest: not required`.

Two values are built into the server and cannot be configured:

- **Application ID:** `V62ZX68ELA.sh.vouch.cli`, which is Vouch's Apple team ID and the bundle
  identifier. The server does not pin the Developer ID certificate itself, so renewing that
  certificate does not affect attestation.
- **Root certificate:** Apple App Attestation Root CA, SHA-256 fingerprint
  `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32`.

The proof describes the Mac when it registered. The server stores the result, not Apple's evidence, and
reads it again at each login and token exchange. Changing the client's keys ends the attestation. Other
OAuth clients are unaffected.

- **Macs need macOS 27 or later**, with System Integrity Protection and Full Security on. Older Macs
  cannot make the proof and are refused.
- **Turning it on affects Macs that are already registered.** The signed release registers again,
  with a proof, at the next `vouch login`. Until then the server refuses its token exchanges, but its
  current session can still get SSH, AWS, and GitHub credentials until it expires.
- **Macs must reach Apple.** Registration needs `*.appattest.apple.com` on port 443, without TLS
  inspection. Later logins do not contact Apple unless `vouch` has to register again.
- **It does not identify the Mac or its user**, and does not stop malware that runs the genuine `vouch`.

## Rate limiting

Three tiers, applied per resolved client using a GCRA limiter. A client is an IPv4 address, or an
IPv6 /64, since one host can use a whole /64 (the per-client connection cap counts the same way).
**The limits are compile-time constants; there is no environment variable to tune them.**

| Tier | Burst | Sustained | Applies to |
|------|-------|-----------|------------|
| Authentication | 8 | 1 per 2s | `/oauth/token`, `/oauth/par`, `/oauth/fido2/challenge`, `/oauth/device`, `/oauth/register*`, `/v1/keys/register/*`, `/login/webauthn/*`, `/enroll/webauthn/*` |
| Credential issuance | 15 | 1 per 2s | `/v1/credentials/ssh`, `/v1/credentials/aws/token`, `/v1/credentials/github/token` |
| General | 20 | 1 per 1s | `/oauth/authorize`, `/oauth/logout`, `/oauth/introspect`, `/oauth/revoke`, `/api/v1/org/*`, `/scim/v2/*`, `/v1/keys*`, `/api/v1/applications*`, `/api/webhooks/github`, `/admin/*`, public SSH CA and KRL reads |

The bursts are sized for real client behavior: a full FAPI 2.0 login makes several rapid calls to
authentication endpoints, and `kubectl` spawns parallel credential processes at startup — hence the
larger credential burst.

Every response carries `x-ratelimit-limit` and `x-ratelimit-remaining`. A rejected request gets
**429** with `retry-after` and `x-ratelimit-after`. Each limiter forgets a client about a minute
after its burst has fully replenished, so its memory tracks recent clients, not every client since
startup.

Not rate-limited at all: `/health`, `/health/ready`, `/metrics`, `/`, `/static/*`, `/oauth/jwks`,
`/oauth/userinfo`, `/oauth/callback`, `/saml/acs`, and the `.well-known` endpoints.

> **Rate limiting keys on client IP, so it depends on
> [`VOUCH_TRUSTED_PROXIES`](../configuration/reverse-proxy.md).** Behind an unconfigured proxy,
> every user shares one bucket and a moderately busy deployment will 429 everyone at once. This is
> the single most common cause of unexplained 429s.

## Response headers

Applied to every response, with no configuration:

| Header | Value |
|--------|-------|
| `X-Frame-Options` | `DENY` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=()` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `X-DNS-Prefetch-Control` | `off` |
| `Cache-Control` | `no-cache` (API routes additionally get `no-store, must-revalidate`) |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` — **only when TLS is configured** |

HSTS is emitted only when Vouch itself terminates TLS. If you terminate at a proxy, the proxy must
add HSTS.

### Content Security Policy

```
default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self';
font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self';
form-action 'self' <IdP origins>
```

No `unsafe-inline` and no nonces — every script and stylesheet is served from the origin.

`form-action` is widened at startup with the origin of each configured identity provider. This is
required, not decorative: Chromium enforces `form-action` across redirects, so the `POST /device`
→ IdP redirect is blocked without it. Adding an IdP therefore changes the CSP, which takes effect
on restart.

## CORS

- **API routes** allow any origin with credentials disabled. Safe because they authenticate with
  headers and bodies, never cookies.
- **UI routes** are same-origin by default. `VOUCH_CORS_ORIGINS` opts in specific origins with
  credentials enabled.
- **`/oauth/authorize` and `/oauth/logout` send no CORS headers at all**, under either setting.
  RFC 9700 §2.6: "CORS MUST NOT be supported at the authorization endpoint, as the client does
  not access this endpoint directly; instead, the client redirects the user agent to it." Both
  are reached by top-level browser navigation, which does not consult CORS, so nothing that
  worked before stops working.

`VOUCH_CORS_ORIGINS=*` is a **fatal startup error**. UI routes use credentialed cookie sessions,
and the CORS specification forbids combining wildcard origins with credentials. List origins
explicitly.

## Request limits

| Limit | Value |
|-------|-------|
| Global request timeout | 10 seconds (408 on expiry) |
| Global body limit | 256 KiB |
| Credential issuance | 8 KiB |
| SCIM, `/oauth/authorize`, SAML ACS | 64 KiB |
| Enroll and login WebAuthn | 32 KiB |
| GitHub webhook | 1 MiB |
| TLS handshake | 5 seconds (connection closed) |
| HTTP/1 request head, and idle keep-alive between requests | 10 seconds (connection closed) |
| HTTP/2 connection with no request in flight | 10 seconds (GOAWAY, then closed) |
| HTTP/2 keep-alive ping | every 20 seconds; closed if unacknowledged for 20 seconds |
| Open connections (HTTPS and mTLS) | 10,000 (`VOUCH_MAX_CONNECTIONS`); further connections wait to be accepted. Port 80 draws from its own pool |
| Open connections per client address (IPv6: per /64) | 64 (`VOUCH_MAX_CONNECTIONS_PER_IP`); further connections closed. Trusted TCP peers exempt on the HTTPS port and port 80; the mTLS port never exempts its TCP peer. A PROXY header's source is never exempt |

## Server-side request forgery

Before fetching any URL a *client* controls — an OAuth client's `jwks_uri` at dynamic registration,
or a JAR `request_uri` — Vouch resolves the hostname and rejects the request if **any** A or AAAA
record points somewhere non-global: loopback, RFC 1918, link-local (including
`169.254.169.254`), CGNAT, multicast, documentation and benchmarking ranges, and the IPv6
equivalents.

This matters because `POST /oauth/register` is unauthenticated, so the `jwks_uri` fetch happens
before any client has proven anything.

Loopback is permitted only when TLS is *not* configured, i.e. local development. Cloud metadata
addresses stay blocked even then.

The upstream IdP discovery and SAML metadata fetches are deliberately exempt — those URLs come from
your configuration, not from a client, and legitimately point at internal hosts.

## Certification test mode

```bash
VOUCH_CERTIFICATION_TEST_TOKEN=<token>
```

**Never set this in production.** It exists for running the OpenID Foundation conformance suite,
and it does three things:

1. Registers `/certification/complete-login` and `/certification/deny-login` — a **login bypass**
   that mints a session for a synthetic user with no FIDO2 credential.
2. **Disables all rate limiting**, globally.
3. Relaxes the requirement that at least one upstream IdP be configured.

The server logs a warning to the `security` target at startup when it is active. If you find that
warning in a production log, treat it as an incident: see the
[Security Incident Runbook](incident-runbook.md).

## Hardening checklist

- [ ] `VOUCH_JWT_SECRET` is at least 32 random characters, or KMS HMAC is used instead
- [ ] Durable `VOUCH_OIDC_SIGNING_KEY` and `VOUCH_OIDC_RSA_SIGNING_KEY` — not the ephemeral defaults
- [ ] SSH CA key provisioned explicitly, so it cannot be silently auto-generated
- [ ] `VOUCH_ALLOWED_DOMAINS` set, so enrollment is not open to any domain
- [ ] Client IP preserved if anything fronts the server — `VOUCH_TRUSTED_PROXIES` for a proxy that terminates TLS, or client IP preservation on a TCP-passthrough target group
- [ ] `VOUCH_CERTIFICATION_TEST_TOKEN` **unset**
- [ ] `VOUCH_METRICS_BEARER_TOKEN` set to a strong random value if metrics are scraped
- [ ] `VOUCH_REQUIRE_APP_ATTEST=true` if an organization uses the `client_attestation` policy
- [ ] `VOUCH_ALLOWED_AAGUIDS` set if you restrict enrollment to particular authenticator models
      (verified attestation chains are always required and need no configuration)
- [ ] TLS terminated in Vouch where possible; HSTS present either way
- [ ] Database and S3 configuration encrypted at rest with least-privilege access
