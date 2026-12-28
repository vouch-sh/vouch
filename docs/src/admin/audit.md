# Audit Events

Every authentication, credential issuance, and administrative action is recorded as an audit
event. Events are stored in the `audit_events` table and browsable at `/admin/audit`.

Email addresses are masked to domain only, with an HMAC column alongside so you can correlate a
user's activity without the log itself holding their address. Events are enriched with the country
code, ASN, and network organization resolved from the client IP.

> The GeoIP databases are compiled into the server binary. They cannot be refreshed independently —
> new geolocation data arrives with a new Vouch release.

## Audit Events

<!-- generated:audit-events:begin — do not edit by hand; generated from the AuditEventKind registry (crates/vouch-server/src/db/audit.rs) and i18n/en-US/vouch-server.ftl. Regenerate with `make docs-gen`. -->

### Authentication and key lifecycle

| Event Type | Description |
|------------|-------------|
| `login_success` | User authenticated — FIDO2 passkey login, or a returning user signing in on the website via the upstream IdP (the latter has no `authenticator_id`) |
| `login_failed` | Failed authentication attempt |
| `enrollment` | User enrolled their first hardware key |
| `logout` | User logged out (including RFC 7009 token revocation) |
| `key_registered` | Additional hardware key registered (`vouch register`) |
| `key_removed` | Hardware key removed |
| `key_renamed` | Hardware key renamed |
| `device_auth_approved` | Browser approved a CLI device-authorization request |
| `key_registration_replay` | Replayed key-registration link rejected (possible attack) |
| `identity_bound` | Upstream IdP identity (issuer + subject) bound to an account on its first IdP login; `data.idp_issuer` names the issuer |
| `identity_bind_refused` | IdP sign-in refused: the asserted email matched an account already bound to a different subject at the same issuer (possible upstream email reassignment); `data.idp_issuer` names the issuer |

### Credential issuance

| Event Type | Description |
|------------|-------------|
| `ssh_credential` | SSH certificate issued; `data` includes the serial, principals, requesting agent, and expiry |
| `aws_credential` | AWS OIDC token issued; `data` includes the pinned IAM `role_arn` (the `https://aws.amazon.com/roles` claim), the requesting agent, and token expiry |
| `github_credential` | GitHub installation token issued or installation connected; `data` includes repositories and permissions |
| `token_exchange` | RFC 8693 token exchange (workload identity federation); `data` includes the client, audience, scope, and issued token type |

### OAuth clients

| Event Type | Description |
|------------|-------------|
| `oauth_token_issued` | Token issued at `/oauth/token` (`data.details` carries the grant type) |
| `oauth_token_revoked` | All tokens for an application revoked |
| `oauth_client_registered` | OAuth client registered (RFC 7591 or applications UI) |
| `oauth_client_updated` | OAuth client configuration updated |
| `oauth_client_deleted` | OAuth client deleted |
| `oauth_secret_added` | Client secret added |
| `oauth_secret_revoked` | Client secret revoked |

### Administration and organization

| Event Type | Description |
|------------|-------------|
| `scim_operation` | SCIM provisioning operation (`data` carries operation and resource type) |
| `admin_promote` | Org-admin role granted |
| `admin_demote` | Org-admin role removed |
| `admin_deactivate` | User account deactivated |
| `admin_activate` | User account reactivated |
| `admin_revoke_credentials` | Admin revoked a member's keys, sessions, and certificates |
| `admin_remove_user` | Admin removed a member from the organization |
| `policy_denied` | A posture or temporal policy denied credential issuance |
| `admin_policy_toggle` | Posture policy enabled or disabled |
| `admin_policy_create` | Custom posture policy created |
| `admin_policy_update` | Custom posture policy updated |
| `admin_policy_delete` | Custom posture policy deleted |
| `admin_create_scim_token` | SCIM API token created |
| `admin_delete_scim_token` | SCIM API token deleted |
| `admin_revoke_scim_token` | SCIM API token revoked |
| `org_domain_added` | Additional email domain added to the organization |
| `org_domain_verified` | Additional email domain ownership verified |
| `org_domain_removed` | Additional email domain removed by an admin |
| `org_domain_expired` | Stale additional domain removed by the cleanup task (never verified, or unverified past its TTL) |
| `org_domain_unverified` | Verified additional domain flipped to unverified after repeated DNS re-check failures |
| `org_subdomain_claimed` | Issuer subdomain claimed for the organization |
| `org_subdomain_released` | Issuer subdomain released (by an admin, or automatically when its backing domain became unverified) |
| `org_issuer_key_rotated` | Per-org issuer signing keys rotated (one event per algorithm) |
| `org_issuer_key_revoked` | Per-org previous signing keys revoked (one event per algorithm) |
| `org_issuer_key_emergency_rotation` | Emergency rotation of per-org issuer keys (one event per algorithm) |
<!-- generated:audit-events:end -->

When an AI coding agent made the request, the credential events also record
`agent` (its name), `agent_evidence` (`env`, `process`, or `env+process`: how
the CLI detected it), and `agent_session` (the agent's own session ID, when it
exports one). These come from the CLI's DPoP proof: they attribute the request,
and they prove nothing a malicious agent could not forge.

The credential events also record `client_attested`: `true` if the client proved it is the signed
`vouch` release on macOS, `false` if it did not. Linux and Windows clients are always `false`. The
field is absent when no registered client made the request. See
[Client attestation](../operations/security-hardening.md#client-attestation).

## Retention

Events fall into three retention classes. The class is a property of the event type; it is not
configurable.

| Class | Governed by | Contains |
|-------|-------------|----------|
| Authentication | `VOUCH_AUTH_EVENTS_RETENTION_DAYS` (default 90) | Logins, enrollment, logout, key and device-auth lifecycle, SCIM operations |
| OAuth and credentials | `VOUCH_OAUTH_EVENTS_RETENTION_DAYS` (default 90) | Credential issuance, token issue/revoke, client registration — the high-volume events |
| **Kept forever** | *nothing — never deleted* | Every administrative action, OAuth client and secret lifecycle, and all organization domain, subdomain, and issuer-key events |

The third class is the one to know about. Administrative and organization-lifecycle records are
**never** purged by the cleanup task, regardless of how you set the two retention variables. That
is deliberate: these are the records that answer "who granted this person admin, and when", and
they are low-volume enough to keep indefinitely. Plan database growth accordingly, and if a
regulation requires you to delete them, that is a manual database operation.

```bash
# Keep authentication events for two years, credential events for 90 days.
VOUCH_AUTH_EVENTS_RETENTION_DAYS=730
VOUCH_OAUTH_EVENTS_RETENTION_DAYS=90
```

Expired events are removed by the background cleanup task, which runs every
`VOUCH_CLEANUP_INTERVAL` minutes (default 15). Setting the interval to `0` disables cleanup
entirely, and events then accumulate without bound.

> **Retention values must not be negative.** The server rejects a negative value at startup, because
> a negative window produces a cutoff in the future — which would delete the entire audit log on the
> first cleanup pass.

## Browsing and exporting

`/admin/audit` provides a paginated view scoped to your organization, with filters for event
type, user ID, email, and a date range. A filter field left empty is ignored. The **Since** and
**Until** bounds take RFC 3339 timestamps, either UTC (`2026-01-01T13:00:00Z`) or with an offset
(`2026-01-01T08:00:00-05:00`, the same instant); anything else is reported on the page instead of
being applied.

For programmatic access — SIEM ingestion, backfills, ad hoc scripting — use the audit events
API described below. The raw `audit_events` table is still available as an operator escape
hatch:

```bash
# SQLite
sqlite3 /data/vouch.db \
  "SELECT * FROM audit_events WHERE created_at > datetime('now', '-1 day');"

# PostgreSQL
psql "$VOUCH_DATABASE_URL" -c \
  "SELECT * FROM audit_events WHERE created_at > now() - interval '1 day';"
```

Application logs are separate from audit events and go to stdout — see
[Monitoring and Metrics](../operations/monitoring.md) for structured logging and the
`x-fapi-interaction-id` correlation header.

## Audit Events API

`GET /api/v1/org/audit-events` returns audit events scoped to your organization (the primary
domain plus any verified additional domain) in ID order.

### Authentication

Two auth methods are accepted; cookie (browser session) auth is rejected outright, since this
endpoint is meant for unattended pollers as much as interactive use:

- **Org API token with the `audit:read` scope** — the token type used for SCIM provisioning,
  generalized to carry additional scopes. Mint one on `/admin/scim-tokens` (check "Also grant
  read-only audit log access") or via `POST /api/v1/org/scim-tokens` with `"audit_read": true`.
  A token minted without that option (or before this feature existed) is rejected with 403.
- **Org-admin user session** — a FIDO2-authenticated org admin's access token (`Authorization:
  Bearer` or `DPoP`), the same credential used for the other `/api/v1/org/*` endpoints.

```bash
curl -H "Authorization: Bearer $VOUCH_AUDIT_TOKEN" \
  "https://vouch.example.com/api/v1/org/audit-events"
```

### Filters

| Parameter | Description |
|-----------|-------------|
| `event_type` | Comma-separated list of event types (e.g. `login_success,login_failed`). Unknown or empty values return `400` rather than silently matching nothing. |
| `user_id` | Exact match. |
| `email` | Exact match (HMAC lookup, case-insensitive). |
| `since` / `until` | RFC 3339 timestamps; only events strictly after `since` and strictly before `until`. |
| `after` | Forward cursor: the `id` of the last event from a previous page. Returns events in **ascending** (oldest-first) order — the shape a poller wants. Takes precedence over `before`. |
| `before` | Backward cursor: the `id` of the last event from a previous page. Returns events in **descending** (newest-first) order, matching `/admin/audit`. |
| `limit` | Page size, default 500, maximum 1000. |
| `format` | `ocsf` to project events into OCSF (see below); omitted for native JSON. |

With neither `after` nor `before` set, the first call defaults to an ascending walk from the
start of retained history — a poller with no saved cursor yet can call the endpoint with no
parameters and just start following `next_cursor` forward. Pass `before` explicitly to browse
backward from the newest event instead.

### Response

Default response is a JSON envelope:

```json
{
  "events": [
    {
      "id": "01920000-...",
      "event_type": "login_success",
      "user_id": "01910000-...",
      "email_domain": "example.com",
      "email_hmac": "9f86d0...",
      "created_at": "2026-01-01T00:00:03.512Z",
      "data": { "authenticator_id": "..." }
    }
  ],
  "next_cursor": "01920000-..."
}
```

`email_hmac` is included — it is the documented correlation key for tying events to a specific
user without storing their address in the log (see "Email masking" above), and is already
org-scoped.

### Cursor semantics and delivery guarantee

`next_cursor` is present whenever there may be more matching events; pass it back as `after`
(or `before`, if you're walking backward) to continue. IDs are UUID v7 (time-ordered) and
every event is written before the request that caused it receives its response, but
concurrent requests can still commit in a different order than they minted IDs — a naive
high-water-mark poller that just tracks "the highest ID seen" can miss an event that commits
a moment after a higher ID from an overlapping request.

The API's delivery guarantee instead of ID ordering: **an event is never returned with
`created_at` newer than `now - 30s`**, regardless of the `until` you pass. A poller that
requests `after=<last cursor>` no more often than every 30 seconds, and persists the returned
`next_cursor` after each successful page, will not miss events that commit within that 30-second
window. Because pages can be byte-capped (see NDJSON below), always follow `next_cursor` until a
page comes back without one rather than assuming one poll drains everything new.

An event's ID and `created_at` are stamped together immediately before its insert, and the
insert completes before the response is sent, so a committed event's timestamp trails its
commit only by the write itself. Audit writes are best-effort, however: a write that fails
outright is logged server-side and not retried, so the event is absent rather than late —
treat the guarantee as best-effort under write-path failure rather than a hard real-time
bound.

### NDJSON

Send `Accept: application/x-ndjson` for one JSON object per line instead of the envelope.
Useful for streaming into a poller that appends to a file or pipes into `jq`. Responses are
buffered server-side and capped at 5 MiB; if a page would exceed that, the response stops at
the last complete line and a `Link: <...>; rel="next"` header carries the cursor for the rest
— always follow it the same way you'd follow `next_cursor` in the JSON envelope.

```bash
curl -H "Authorization: Bearer $VOUCH_AUDIT_TOKEN" \
     -H "Accept: application/x-ndjson" \
     "https://vouch.example.com/api/v1/org/audit-events" | jq -c .
```

### SIEM poller examples

**Microsoft Sentinel** (Codeless Connector Framework `RestApiPoller`): poll on an interval,
carry `next_cursor` forward as the `after` query parameter between polls, and treat the 30s
lag window as the platform's ingestion delay tolerance.

**Splunk / Elastic (generic HTTP poll)**: configure a REST/HTTP input against
`GET /api/v1/org/audit-events?format=ocsf` with the bearer token, checkpoint on the response's
`next_cursor`, and poll no more frequently than every 30 seconds.

### Reads are not audited

Polling this endpoint does not itself write an audit event — that would create a feedback loop
of one event per poll. Reads are logged to the application's structured log (`tracing::info!`,
token or user ID, event count) instead.

## OCSF Mapping

`?format=ocsf` projects each event into [OCSF](https://ocsf.io) 1.9.0, mapping Vouch's ~40
event types onto four Identity & Access Management classes. Native JSON stays the canonical,
lossless representation — this is a projection for SIEM ingestion, and every field Vouch
records is still present in `data`.

`status_id` is `Success` unless the event type is itself a failure (`login_failed`, for
example) or `data` carries a top-level `refusal` member. `admin_remove_user`, `admin_deactivate`,
`admin_revoke_credentials`, and a `scim_operation` delete or deactivating update are recorded
when the member's sessions and certificates were revoked but the action itself did not complete.
The row carries `"refusal": "last_admin"` when removing the organization's last active admin was
refused, or `"refusal": "persist_error"` when the final write failed; both export with
`status_id` `Failure`, and the operation can be retried. SCIM rows written by v2026.9.4 carry the
refusal inside `details` instead and export as `Success`.

Seven event types map to OCSF `activity_id: 99` ("Other") because the OCSF IAM classes have no
predefined activity for them. Per the OCSF 1.9.0 spec, when `activity_id` is `99` the
`activity_name` attribute **must** carry a source-specific label (not the literal "Other"), so
each of these events emits a distinct `activity_name` and also preserves the original Vouch
`event_type` in `unmapped.event_type` for cross-product correlation:

| Event Type | OCSF Class | `activity_id` | `activity_name` |
|------------|------------|---------------|------------------|
| `admin_promote` | Account Change (3001) | 99 | `Admin Promote` |
| `admin_demote` | Account Change (3001) | 99 | `Admin Demote` |
| `admin_revoke_credentials` | Account Change (3001) | 99 | `Admin Revoke Credentials` |
| `identity_bound` | Account Change (3001) | 99 | `Identity Bound` |
| `key_renamed` | Account Change (3001) | 99 | `Key Renamed` |
| `oauth_token_revoked` | Authorize Session (3003) | 99 | `OAuth Token Revoked` |
| `scim_operation` | Entity Management (3004) | 99 | `SCIM Operation` |

| Event Type | OCSF Class UID | OCSF Class Name |
|------------|-----------------|------------------|
| `login_success` | 3002 | Authentication |
| `login_failed` | 3002 | Authentication |
| `logout` | 3002 | Authentication |
| `device_auth_approved` | 3002 | Authentication |
| `identity_bind_refused` | 3002 | Authentication |
| `enrollment` | 3001 | Account Change |
| `identity_bound` | 3001 | Account Change |
| `key_registered` | 3001 | Account Change |
| `key_removed` | 3001 | Account Change |
| `key_renamed` | 3001 | Account Change |
| `key_registration_replay` | 3001 | Account Change |
| `admin_promote` | 3001 | Account Change |
| `admin_demote` | 3001 | Account Change |
| `admin_activate` | 3001 | Account Change |
| `admin_deactivate` | 3001 | Account Change |
| `admin_revoke_credentials` | 3001 | Account Change |
| `admin_remove_user` | 3001 | Account Change |
| `ssh_credential` | 3003 | Authorize Session |
| `aws_credential` | 3003 | Authorize Session |
| `github_credential` | 3003 | Authorize Session |
| `token_exchange` | 3003 | Authorize Session |
| `oauth_token_issued` | 3003 | Authorize Session |
| `oauth_token_revoked` | 3003 | Authorize Session |
| `scim_operation` | 3004 | Entity Management |
| `oauth_client_registered` | 3004 | Entity Management |
| `oauth_client_updated` | 3004 | Entity Management |
| `oauth_client_deleted` | 3004 | Entity Management |
| `oauth_secret_added` | 3004 | Entity Management |
| `oauth_secret_revoked` | 3004 | Entity Management |
| `policy_denied` | 3002 | Authentication |
| `admin_policy_toggle` | 3004 | Entity Management |
| `admin_policy_create` | 3004 | Entity Management |
| `admin_policy_update` | 3004 | Entity Management |
| `admin_policy_delete` | 3004 | Entity Management |
| `admin_create_scim_token` | 3004 | Entity Management |
| `admin_delete_scim_token` | 3004 | Entity Management |
| `admin_revoke_scim_token` | 3004 | Entity Management |
| `org_domain_added` | 3004 | Entity Management |
| `org_domain_verified` | 3004 | Entity Management |
| `org_domain_removed` | 3004 | Entity Management |
| `org_domain_expired` | 3004 | Entity Management |
| `org_domain_unverified` | 3004 | Entity Management |
| `org_subdomain_claimed` | 3004 | Entity Management |
| `org_subdomain_released` | 3004 | Entity Management |
| `org_issuer_key_rotated` | 3004 | Entity Management |
| `org_issuer_key_revoked` | 3004 | Entity Management |
| `org_issuer_key_emergency_rotation` | 3004 | Entity Management |

An event type this server doesn't recognize (a newer kind an older binary doesn't know about
yet) is emitted as an OCSF Base Event (`class_uid: 0`) with the raw type preserved in
`unmapped.event_type`, never a `500`.

This table and the mapping code are kept in sync by an automated test
(`ocsf_class` in `handlers/api/org/ocsf.rs`) that fails the build if they drift apart.

## Known gap: events written before the NULL-domain fix

Org scoping (both `/admin/audit` and the API) filters by `email_domain`. Four write sites used
to insert SCIM and org-lifecycle cleanup events with a `NULL` `email_domain` (they act on
behalf of an organization rather than a specific user, so had no email to derive a domain
from). Events written by those code paths **before** the fix landed remain invisible to
org-scoped reads — there is no backfill migration, since the org that wrote them is only
recoverable from application logs, not the row itself. Events written after the fix carry the
org's primary domain and are visible normally.
