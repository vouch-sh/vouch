// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Credential issuance handlers (SSH certificates, AWS tokens, GitHub tokens, etc.).

use crate::AppState;
use crate::arrival::ArrivalTime;
use crate::db::{
    self, AwsCredentialDetails, CredentialAuditEnvelope, GitHubCredentialDetails,
    SshCredentialDetails,
};
use crate::error::ServiceError;
use crate::services::integrations::aws::{AwsError, issue_aws_token};
use crate::services::integrations::github::{GitHubInstallationId, minimal_git_permissions};
use crate::services::oidc;
use axum::extract::Query;
use axum::{Json, extract::State, http::StatusCode};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use vouch_common::{
    AwsTokenResponse, GitHubStatusResponse, GitHubTokenRequest, GitHubTokenResponse,
    SshCaPublicKeyResponse, SshCertificateRequest, SshCertificateResponse,
};

use super::session::{AuthenticatedToken, HardwareVerifiedToken};
use crate::db::ClientInfo;
use crate::infra::metrics;
use crate::redact_email;
use crate::services::auth::ValidatedResourceToken;
use vouch_common::aws::Arn;

/// Whether the client `token` was issued to is attested, for the audit log.
/// `None` if no client is registered: browser sessions have none.
async fn client_attested(state: &AppState, token: &ValidatedResourceToken) -> Option<bool> {
    match db::get_oauth_client_by_client_id(&state.store, &token.client_id).await {
        Ok(client) => client.map(|client| client.is_attested()),
        Err(e) => {
            tracing::warn!("Audit event will not record client attestation: {e}");
            None
        }
    }
}

/// Issue an SSH certificate for the authenticated user.
///
/// POST /v1/credentials/ssh
///
/// Requires Bearer token authentication. Signs the provided SSH public key
/// as a user certificate with principals extracted from the user's email.
#[expect(
    clippy::disallowed_methods,
    reason = "records the issued certificate's expiry for revocation tracking"
)]
pub(crate) async fn issue_ssh_certificate(
    State(state): State<Arc<AppState>>,
    client_info: ClientInfo,
    HardwareVerifiedToken { token, user }: HardwareVerifiedToken,
    Json(request): Json<SshCertificateRequest>,
) -> Result<Json<SshCertificateResponse>, ServiceError> {
    // Check config before auth — zero-cost in-memory check avoids DB queries
    if state.ssh_ca.is_none() {
        return Err(ServiceError::api(
            StatusCode::SERVICE_UNAVAILABLE,
            "ssh_ca_not_configured",
            "SSH Certificate Authority is not configured",
        ));
    }

    let user_email = token.email.clone().unwrap_or_else(|| user.email.clone());

    // Certificate validity matches session duration
    let valid_seconds = state.config().session_hours.saturating_mul(3600);

    // Sign the certificate on a blocking thread to avoid deadlocking
    // the tokio runtime. The ssh-key crate's sign path uses
    // std::thread::scope + block_on internally, which blocks the
    // current worker thread. On a 1-vCPU instance (1 worker thread),
    // this deadlocks because hyper's I/O driver can't make progress.
    let state_clone = state.clone();
    let public_key = request.public_key.clone();
    let email = user_email.clone();
    let signed = tokio::task::spawn_blocking(move || {
        let ssh_ca = state_clone
            .ssh_ca
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("SSH CA not configured"))?;
        ssh_ca.sign_certificate(&public_key, &email, valid_seconds)
    })
    .await
    .map_err(|e| {
        tracing::error!("SSH signing task panicked: {e}");
        ServiceError::api(
            StatusCode::INTERNAL_SERVER_ERROR,
            "signing_failed",
            "Failed to sign certificate",
        )
    })?
    .map_err(|e| {
        tracing::warn!(
            "Failed to sign SSH certificate for {}: {}",
            redact_email(&user_email),
            e
        );
        ServiceError::api(
            StatusCode::BAD_REQUEST,
            "signing_failed",
            "Failed to sign certificate",
        )
    })?;

    // Record issuance for revocation tracking. If this fails, do NOT
    // return the certificate — an untracked cert cannot be revoked.
    let valid_secs_i64 = i64::try_from(valid_seconds).map_err(|_| {
        ServiceError::api(
            StatusCode::INTERNAL_SERVER_ERROR,
            "time_error",
            "Session duration overflow",
        )
    })?;
    let cert_expires_at = Timestamp::now()
        .checked_add(jiff::Span::new().seconds(valid_secs_i64))
        .map_err(|_| {
            ServiceError::api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "time_error",
                "Failed to compute certificate expiry",
            )
        })?;

    db::record_ssh_certificate_issuance(
        &state.store,
        signed.serial,
        &token.sub,
        &user_email,
        &signed.principals,
        cert_expires_at,
    )
    .await
    .map_err(|e| {
        tracing::error!(
            "Failed to record SSH certificate issuance for {}: {e}",
            redact_email(&user_email),
        );
        ServiceError::api(
            StatusCode::INTERNAL_SERVER_ERROR,
            "recording_failed",
            "Failed to record certificate issuance",
        )
    })?;

    // Record issuance as a queryable audit event alongside the
    // revocation-tracking row (which stays the load-bearing write).
    state
        .audit
        .log_credential_event(
            &token.sub,
            &user_email,
            CredentialAuditEnvelope {
                org_id: user.org_id.clone(),
                authenticator_id: token.authenticator_id.clone(),
                client_attested: client_attested(&state, &token).await,
                ..CredentialAuditEnvelope::succeeded(db::CERTIFICATE_ISSUED, &client_info)
            }
            .attributed_to(token.dpop_source.as_ref()),
            &SshCredentialDetails {
                serial: signed.serial,
                principals: signed.principals.clone(),
                cert_expires_at: Some(cert_expires_at.to_string()),
            },
        )
        .await;

    metrics::record_credential_issuance("ssh");

    tracing::info!(
        "Issued SSH certificate for {} with principals {:?}, serial {}",
        redact_email(&user_email),
        signed.principals,
        signed.serial
    );

    Ok(Json(SshCertificateResponse {
        certificate: signed.certificate,
        valid_for_seconds: signed.valid_for_seconds,
        principals: signed.principals,
        serial: signed.serial,
    }))
}

/// Get the SSH CA public key.
///
/// GET /v1/credentials/ssh/ca
///
/// Returns the CA public key in OpenSSH format. This key should be added
/// to SSH server configurations to trust certificates signed by this CA.
pub(crate) async fn get_ssh_ca_public_key(
    State(state): State<Arc<AppState>>,
) -> Result<Json<SshCaPublicKeyResponse>, ServiceError> {
    let ssh_ca = state.ssh_ca.as_ref().ok_or_else(|| {
        ServiceError::api(
            StatusCode::SERVICE_UNAVAILABLE,
            "ssh_ca_not_configured",
            "SSH Certificate Authority is not configured",
        )
    })?;

    let public_key = ssh_ca.public_key().map_err(|e| {
        tracing::error!("Failed to get CA public key: {e}");
        ServiceError::api(
            StatusCode::INTERNAL_SERVER_ERROR,
            "key_error",
            "Failed to get CA public key",
        )
    })?;

    Ok(Json(SshCaPublicKeyResponse {
        public_key,
        comment: ssh_ca.public_key_comment(),
    }))
}

// ============================================================================
// SSH Certificate Revocation
// ============================================================================

/// Response for SSH KRL (Key Revocation List) endpoint.
#[derive(Debug, Serialize)]
pub(crate) struct SshKrlResponse {
    /// List of revoked certificate serials.
    pub revoked_serials: Vec<String>,
    /// Total number of revoked certificates.
    pub total: usize,
    /// Timestamp when the list was generated.
    pub generated_at: Timestamp,
}

/// Get the SSH Key Revocation List.
///
/// GET /v1/credentials/ssh/krl
///
/// Returns a list of revoked SSH certificate serials. SSH servers can use
/// this to check if a certificate has been revoked.
///
/// This endpoint does not require authentication to allow SSH servers
/// to check revocation status without needing credentials.
#[expect(
    clippy::disallowed_methods,
    reason = "reports when the KRL was generated"
)]
pub(crate) async fn get_ssh_krl(
    State(state): State<Arc<AppState>>,
) -> Result<Json<SshKrlResponse>, ServiceError> {
    // Get all revoked certificates
    let certs = db::get_revoked_ssh_certificates(&state.store)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get revoked certificates: {e}");
            ServiceError::api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "Failed to retrieve revoked certificates",
            )
        })?;

    let revoked_serials: Vec<String> = certs.into_iter().map(|c| c.serial).collect();
    let total = revoked_serials.len();

    Ok(Json(SshKrlResponse {
        revoked_serials,
        total,
        generated_at: Timestamp::now(),
    }))
}

/// Check if a specific SSH certificate serial is revoked.
///
/// GET /v1/credentials/ssh/krl/:serial
///
/// Returns whether the certificate with the given serial is revoked.
#[expect(
    clippy::disallowed_methods,
    reason = "reports when the revocation check ran"
)]
pub(crate) async fn check_ssh_revocation(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(serial): axum::extract::Path<String>,
) -> Result<Json<SshRevocationCheckResponse>, ServiceError> {
    // Validate serial format before DB query.
    // SSH certificate serials are unsigned 64-bit integers (RFC 4253).
    if serial.is_empty() || serial.len() > 20 || !serial.chars().all(|c| c.is_ascii_digit()) {
        return Err(ServiceError::api(
            StatusCode::BAD_REQUEST,
            "invalid_serial",
            "Serial must be a numeric string (u64)",
        ));
    }
    // Canonicalize to the u64 decimal the write path stores
    // (record_ssh_certificate_issuance / revoke_all_ssh_certificates_for_user
    // both use u64::to_string()). The validator above admits leading-zero
    // forms (e.g. "012345"); without normalization the byte-equality DB
    // lookup would miss the stored "12345" and report revoked:false for a
    // genuinely revoked serial.
    let serial = serial.parse::<u64>().map(|n| n.to_string()).map_err(|_| {
        ServiceError::api(
            StatusCode::BAD_REQUEST,
            "invalid_serial",
            "Serial must be a numeric string (u64)",
        )
    })?;

    let revoked = db::is_ssh_certificate_revoked(&state.store, &serial)
        .await
        .map_err(|e| {
            tracing::error!("Failed to check revocation status: {e}");
            ServiceError::api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "Failed to check revocation status",
            )
        })?;

    Ok(Json(SshRevocationCheckResponse {
        serial,
        revoked,
        checked_at: Timestamp::now(),
    }))
}

/// Response for SSH revocation check.
#[derive(Debug, Serialize)]
pub(crate) struct SshRevocationCheckResponse {
    /// The certificate serial that was checked.
    pub serial: String,
    /// Whether the certificate is revoked.
    pub revoked: bool,
    /// Timestamp when the check was performed.
    pub checked_at: Timestamp,
}

// ============================================================================
// AWS Token Endpoint
// ============================================================================

/// Shared preamble for the AWS credential endpoints: resolve the user's email
/// and issuer. The account is active: `HardwareVerifiedToken` loaded it.
///
/// AWS federation mints an OIDC token whose claims hardcode
/// `hardware_verified: true`, so the *current session* must itself be
/// hardware-verified — otherwise a non-verified bootstrap session could be
/// laundered into a verified assertion (#451). That requirement is carried by
/// the [`HardwareVerifiedToken`] the caller had to extract.
async fn authorize_aws_token_request(
    state: &Arc<AppState>,
    token: ValidatedResourceToken,
    user: db::User,
) -> Result<AwsIssuanceContext, ServiceError> {
    // Email and federation claims come from the session snapshot, not from
    // current state.
    let user_email = token.email.clone().unwrap_or_else(|| user.email.clone());

    // Resolve the issuer for this user's AWS tokens: the org's claimed
    // issuer subdomain when one exists, otherwise the shared base URL.
    // Built from the stored label + configured base_url — never from the
    // request Host header.
    let config = state.config();
    let mut org = None;
    if let Some(org_id) = user.org_id.as_deref() {
        org = db::get_organization(&state.store, org_id)
            .await
            .map_err(|e| {
                tracing::error!("Failed to load organization {org_id}: {e}");
                ServiceError::api(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "Internal database error",
                )
            })?;
    }
    // Fail closed: an org that claimed a subdomain must never receive tokens
    // minted under the shared issuer — they would not match the org's discovery
    // document or the relying party's OIDC provider config.
    let issuer = oidc::org_issuer_or_base(&config, org.as_ref())?;

    Ok(AwsIssuanceContext {
        token,
        user_email,
        issuer,
        org,
    })
}

/// Authorization result for the AWS token endpoints: the validated resource
/// token, the resolved user email, the issuer (`iss`/`aud`) the token must be
/// minted under, and the caller's organization (for per-org signing-key
/// resolution) — both per-org when the org claimed a subdomain.
struct AwsIssuanceContext {
    token: ValidatedResourceToken,
    user_email: String,
    issuer: String,
    org: Option<db::Organization>,
}

/// Map a per-org signing-key resolution failure to a 500.
fn map_signing_key_error(e: anyhow::Error) -> ServiceError {
    tracing::error!("Failed to resolve org signing key: {e}");
    ServiceError::api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "signing_key_error",
        "Failed to resolve the signing key",
    )
}

/// Map an [`AwsError`] to a `ServiceError`.
fn map_aws_error(e: AwsError) -> ServiceError {
    match e {
        AwsError::ClaimsBuild(ref err) => {
            tracing::error!("AWS token claims build error: {err}");
            ServiceError::api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "claims_error",
                "Failed to build token claims",
            )
        }
        AwsError::TokenSign(ref err) => {
            tracing::error!("AWS token signing error: {err}");
            ServiceError::api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "token_error",
                "Failed to sign token",
            )
        }
        // The account's identity cannot be expressed in the claims STS
        // requires, so no token this server mints would be accepted.
        AwsError::UnrepresentableClaim(ref err) => {
            tracing::warn!("AWS token refused: a claim value is outside STS's constraints");
            ServiceError::api(
                StatusCode::UNPROCESSABLE_ENTITY,
                "aws_identity_unsupported",
                err.to_string(),
            )
        }
    }
}

/// Query parameters for `GET /v1/credentials/aws/token`.
#[derive(Debug, Deserialize)]
pub(crate) struct AwsTokenParams {
    /// IAM role ARN to pin the token to via the
    /// `https://aws.amazon.com/roles` claim. Optional: absent means an
    /// unpinned token (issued to CLIs that predate pinning).
    role_arn: Option<String>,
}

/// Maximum length of a role ARN, per the documented constraint on `RoleArn`
/// in STS `AssumeRoleWithWebIdentity` (and `Role.Arn` in the IAM API).
const MAX_ROLE_ARN_LEN: usize = 2048;

/// Validate a requested pin as a plausible IAM role ARN.
///
/// Rejecting malformed ARNs here (400) beats minting a token that can
/// never match its own roles claim and only fails later, opaquely, at the
/// STS exchange. The CLI validates the ARN before calling, so only broken
/// clients hit this.
fn validate_pinned_role(role_arn: &str) -> Result<(), ServiceError> {
    let is_role = role_arn.len() <= MAX_ROLE_ARN_LEN
        && Arn::parse(role_arn).is_ok_and(|arn| arn.is_iam_role());
    if is_role {
        Ok(())
    } else {
        Err(ServiceError::api(
            StatusCode::BAD_REQUEST,
            "invalid_role_arn",
            "role_arn must be an IAM role ARN (arn:<partition>:iam::<account>:role/<name>)",
        ))
    }
}

/// Get an OIDC ID token for AWS.
///
/// GET /v1/credentials/aws/token
///
/// Returns an **RS256** OIDC ID token that serves both AWS consumers: STS
/// `AssumeRoleWithWebIdentity` (the IAM role must trust the Vouch OIDC
/// provider) and IAM Identity Center `sso-oidc:CreateTokenWithIAM`, where it
/// is the `jwt-bearer` assertion (the trusted-token-issuer contract requires
/// RS256; the customer-managed application's Aud claim must be the Vouch
/// issuer URL).
///
/// When `?role_arn=` is present, the token is pinned to that role via the
/// `https://aws.amazon.com/roles` claim — STS refuses to let it assume any
/// other role. Every CLI path pins to the role its `AssumeRoleWithWebIdentity`
/// call assumes, including the Identity Center management-role hop (see the
/// `services::integrations::aws` module docs for the `CreateTokenWithIAM`
/// note).
///
/// When the DPoP proof includes a `source` custom claim (e.g., "claude-code"),
/// the issued token includes AI-specific session tags (`vouch:AccessType=AI`,
/// `vouch:Agent=<agent>`) for CloudTrail differentiation and IAM condition keys.
pub(crate) async fn get_aws_token(
    State(state): State<Arc<AppState>>,
    Query(params): Query<AwsTokenParams>,
    client_info: ClientInfo,
    HardwareVerifiedToken { token, user }: HardwareVerifiedToken,
    arrival: ArrivalTime,
) -> Result<Json<AwsTokenResponse>, ServiceError> {
    let pinned_role = params.role_arn.as_deref();
    if let Some(role_arn) = pinned_role {
        validate_pinned_role(role_arn)?;
    }

    let ctx = authorize_aws_token_request(&state, token, user).await?;

    // Issue AWS token using the session-time snapshot of aaguid and org domain.
    // Sign with the org's own RS256 key when it has a claimed subdomain, so the
    // token verifies against the org-host JWKS; otherwise the common RSA key
    // (always initialized at startup; the error branch is defensive).
    let org_keys = oidc::resolve_org_keys(&state, ctx.org.as_ref())
        .await
        .map_err(map_signing_key_error)?;
    let rsa_key = org_keys
        .as_deref()
        .map(|k| &k.signers.rs256)
        .or(state.oidc_rsa_key.as_ref())
        .ok_or_else(|| {
            tracing::error!("AWS token requested but no OIDC RSA key configured");
            ServiceError::api(
                StatusCode::NOT_IMPLEMENTED,
                "rsa_key_unavailable",
                "RS256 signing key is not configured on this server",
            )
        })?;

    // The request's arrival instant anchors the issued token's `iat`/`exp`
    // and the audit record's `token_expires_at` to the same clock reading,
    // so the signed JWT and the audit row cannot disagree by the latency
    // between the two stamps — see `arrival.rs` for the contract.
    let now = arrival.timestamp();
    let config = state.config();
    let result = issue_aws_token(
        &ctx.issuer,
        config.session_hours,
        rsa_key,
        &ctx.user_email,
        &ctx.token,
        pinned_role,
        now,
    )
    .await
    .map_err(map_aws_error)?;

    // Record issuance — including the role ARN the token is pinned to — as a
    // queryable audit event, so operators can see which role each OIDC token
    // was created for. `token_expires_at` reads the same `now` the JWT was
    // stamped from, so the audit row and the signed token report one expiry.
    let token_expires_at = i64::try_from(result.expires_in)
        .ok()
        .and_then(|secs| now.checked_add(jiff::Span::new().seconds(secs)).ok())
        .map(|t| t.to_string());
    state
        .audit
        .log_credential_event(
            &ctx.token.sub,
            &ctx.user_email,
            CredentialAuditEnvelope {
                org_id: ctx.org.as_ref().map(|o| o.id.clone()),
                authenticator_id: ctx.token.authenticator_id.clone(),
                client_attested: client_attested(&state, &ctx.token).await,
                ..CredentialAuditEnvelope::succeeded(db::TOKEN_ISSUED, &client_info)
            }
            .attributed_to(ctx.token.dpop_source.as_ref()),
            &AwsCredentialDetails {
                role_arn: pinned_role.map(str::to_string),
                token_expires_at,
            },
        )
        .await;

    metrics::record_credential_issuance("aws");

    Ok(Json(AwsTokenResponse {
        id_token: result.id_token,
        expires_in: result.expires_in,
    }))
}

// ============================================================================
// GitHub Token Endpoint
// ============================================================================

/// Get the GitHub integration status.
///
/// GET /v1/credentials/github/status
///
/// Returns whether GitHub is configured and connected for the user's organization.
pub(crate) async fn get_github_status(
    State(state): State<Arc<AppState>>,
    AuthenticatedToken { user, .. }: AuthenticatedToken,
) -> Result<Json<GitHubStatusResponse>, ServiceError> {
    // Check if GitHub App is configured
    let configured = state.github_app.is_some();

    // Get all GitHub installations for user's organization
    let github_accounts = if let Some(org_id) = &user.org_id {
        db::get_github_installations_by_org(&state.store, org_id)
            .await
            .map_err(|e| {
                tracing::error!("Failed to get GitHub installations for org {org_id}: {e}");
            })
            .unwrap_or_default()
            .into_iter()
            .map(|i| vouch_common::GitHubAccountStatus {
                login: i.github_account_login,
                account_type: i.github_account_type,
                suspended: i.suspended_at.is_some(),
                repository_selection: i.repository_selection,
                repositories: i.repositories,
            })
            .collect()
    } else {
        Vec::new()
    };

    let connected = !github_accounts.is_empty();

    Ok(Json(GitHubStatusResponse {
        configured,
        connected,
        github_accounts,
    }))
}

/// Get a GitHub installation access token.
///
/// POST /v1/credentials/github/token
///
/// Returns a short-lived GitHub installation access token that can be used
/// with Git operations. The token is scoped to the user's organization's
/// GitHub installation with minimal permissions (contents:write, metadata:read).
#[expect(
    clippy::too_many_lines,
    reason = "sequential GitHub installation token validation and issuance"
)]
pub(crate) async fn get_github_token(
    arrival: ArrivalTime,
    client_info: ClientInfo,
    State(state): State<Arc<AppState>>,
    HardwareVerifiedToken { token, user }: HardwareVerifiedToken,
    Json(request): Json<GitHubTokenRequest>,
) -> Result<Json<GitHubTokenResponse>, ServiceError> {
    // Check config before auth — zero-cost in-memory check avoids DB queries
    let github_app = state.github_app.as_ref().ok_or_else(|| {
        ServiceError::api(
            StatusCode::SERVICE_UNAVAILABLE,
            "github_not_configured",
            "GitHub App is not configured",
        )
    })?;

    // Verify user has an organization
    let org_id = user.org_id.as_ref().ok_or_else(|| {
        ServiceError::api(
            StatusCode::FORBIDDEN,
            "org_required",
            "GitHub requires organizational membership",
        )
    })?;

    // Determine which GitHub account to use
    // Priority: explicit owner > inferred from repositories > only one connected
    let github_owner = request.owner.clone().or_else(|| {
        // Try to infer from repositories (format: "owner/repo")
        request.repositories.as_ref().and_then(|repos| {
            repos
                .first()
                .and_then(|r| r.split('/').next().map(String::from))
        })
    });

    // Look up installation
    let installation = if let Some(owner) = &github_owner {
        // Specific owner requested
        db::get_github_installation_by_org_and_account(&state.store, org_id, owner)
            .await
            .map_err(|e| {
                tracing::error!(
                    "Failed to get GitHub installation for org {org_id} account {owner}: {e}"
                );
                ServiceError::api(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "Internal database error",
                )
            })?
            .ok_or_else(|| {
                ServiceError::api(
                    StatusCode::NOT_FOUND,
                    "github_not_connected",
                    format!("GitHub account '{}' is not connected", owner),
                )
            })?
    } else {
        // No specific owner - get all installations and require exactly one
        let installations = db::get_github_installations_by_org(&state.store, org_id)
            .await
            .map_err(|e| {
                tracing::error!("Failed to get GitHub installations for org {org_id}: {e}");
                ServiceError::api(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "Internal database error",
                )
            })?;

        if installations.is_empty() {
            return Err(ServiceError::api(
                StatusCode::NOT_FOUND,
                "github_not_connected",
                "Organization has not connected GitHub",
            ));
        } else if installations.len() == 1 {
            installations.into_iter().next().ok_or_else(|| {
                ServiceError::api(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Unexpected empty installations",
                )
            })?
        } else {
            let accounts: Vec<_> = installations
                .iter()
                .map(|i| i.github_account_login.as_str())
                .collect();
            return Err(ServiceError::api(
                StatusCode::BAD_REQUEST,
                "owner_required",
                format!(
                    "Multiple GitHub accounts connected. Specify 'owner': {}",
                    accounts.join(", ")
                ),
            ));
        }
    };

    // Check if installation is suspended
    if installation.suspended_at.is_some() {
        return Err(ServiceError::api(
            StatusCode::FORBIDDEN,
            "installation_suspended",
            "GitHub installation is suspended",
        ));
    }

    // Get scoped token with minimal permissions
    let permissions = minimal_git_permissions();
    let gh_token = github_app
        .get_installation_token(
            GitHubInstallationId(u64::try_from(installation.installation_id).map_err(|_| {
                ServiceError::api(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid_installation",
                    "Invalid installation ID",
                )
            })?),
            request.repositories.as_deref(),
            Some(&permissions),
        )
        .await
        .map_err(|e| {
            tracing::warn!(
                "Failed to get GitHub token for {} (org {}): {}",
                redact_email(&user.email),
                org_id,
                e
            );
            ServiceError::api(
                StatusCode::BAD_GATEWAY,
                "github_error",
                "Failed to get GitHub token",
            )
        })?;

    // Calculate expires_in from expires_at
    let expires_at: Timestamp = gh_token.expires_at.parse().unwrap_or_else(|e| {
        tracing::warn!(
            "Failed to parse token expires_at '{}': {e}",
            gh_token.expires_at
        );
        arrival.timestamp()
    });
    let now = arrival.timestamp();
    let expires_in = expires_at
        .as_second()
        .saturating_sub(now.as_second())
        .max(0)
        .unsigned_abs();

    // Log audit event
    state
        .audit
        .log_credential_event(
            &user.id,
            &user.email,
            CredentialAuditEnvelope {
                org_id: Some(org_id.to_string()),
                authenticator_id: token.authenticator_id.clone(),
                client_attested: client_attested(&state, &token).await,
                ..CredentialAuditEnvelope::succeeded(db::TOKEN_ISSUED, &client_info)
            }
            .attributed_to(token.dpop_source.as_ref()),
            &GitHubCredentialDetails {
                installation_id: Some(installation.installation_id),
                repositories: request.repositories.clone(),
                permissions: Some(gh_token.permissions.clone()),
                token_expires_at: Some(gh_token.expires_at.clone()),
                ..Default::default()
            },
        )
        .await;

    metrics::record_credential_issuance("github");

    tracing::info!(
        "Issued GitHub token for {} (org {}, installation {})",
        redact_email(&user.email),
        org_id,
        installation.installation_id
    );

    // Build response with repository names if scoped
    let repositories = gh_token
        .repositories
        .map(|repos| repos.into_iter().map(|r| r.full_name).collect());

    Ok(Json(GitHubTokenResponse {
        token: gh_token.token,
        expires_at,
        expires_in,
        permissions: gh_token.permissions,
        repositories,
    }))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use crate::db::{self, AuditEventFilter, CreateGitHubInstallationParams};
    use crate::infra::router;
    use crate::test_utils::*;
    use axum::http::StatusCode;
    use vouch_common::agent::{AgentAttribution, AgentEvidence, AgentSessionId};
    use vouch_common::jwk::JwkThumbprintKey;

    // ========================================================================
    // SSH Serial Validation Tests — Positive
    // ========================================================================

    #[tokio::test]
    async fn test_ssh_serial_valid_numeric() {
        // A valid numeric serial should pass validation (returning 200, not 400)
        let (app, _state) = test_app().await;

        let (status, _body) = http_get(&app, "/v1/credentials/ssh/krl/12345", &[]).await;

        // Should not be 400 — the serial format is valid
        assert_ne!(
            status,
            StatusCode::BAD_REQUEST,
            "Valid numeric serial should pass validation"
        );
    }

    #[tokio::test]
    async fn test_ssh_serial_valid_max_u64() {
        // Maximum u64 value (20 digits) should be accepted
        let (app, _state) = test_app().await;

        let (status, _body) =
            http_get(&app, "/v1/credentials/ssh/krl/18446744073709551615", &[]).await;

        assert_ne!(
            status,
            StatusCode::BAD_REQUEST,
            "Max u64 serial should pass validation"
        );
    }

    #[tokio::test]
    async fn test_ssh_serial_valid_zero() {
        let (app, _state) = test_app().await;

        let (status, _body) = http_get(&app, "/v1/credentials/ssh/krl/0", &[]).await;

        assert_ne!(
            status,
            StatusCode::BAD_REQUEST,
            "Zero serial should pass validation"
        );
    }

    // ========================================================================
    // SSH Serial Validation Tests — Negative
    // ========================================================================

    #[tokio::test]
    async fn test_ssh_serial_rejects_non_numeric() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/abc123", &[]).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "invalid_serial");
    }

    #[tokio::test]
    async fn test_ssh_serial_rejects_too_long() {
        // 21 digits exceeds the 20-digit maximum for u64
        let (app, _state) = test_app().await;

        let (status, body) =
            http_get(&app, "/v1/credentials/ssh/krl/123456789012345678901", &[]).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "invalid_serial");
    }

    #[tokio::test]
    async fn test_ssh_serial_rejects_negative() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/-1", &[]).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "invalid_serial");
    }

    #[tokio::test]
    async fn test_ssh_serial_rejects_hex() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/0xDEADBEEF", &[]).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "invalid_serial");
    }

    #[tokio::test]
    async fn test_ssh_serial_rejects_special_chars() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/123%3B456", &[]).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "invalid_serial");
    }

    // ========================================================================
    // SSH CA Public Key Tests
    // ========================================================================

    #[tokio::test]
    async fn test_ssh_ca_public_key_returns_key() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/ssh/ca", &[]).await;

        // SSH CA is not configured in test_app, so 503 is expected
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "ssh_ca_not_configured");
    }

    #[tokio::test]
    async fn test_ssh_ca_public_key_no_auth_required() {
        let (app, _state) = test_app().await;

        // No Authorization header — endpoint does not require auth
        let (status, _body) = http_get(&app, "/v1/credentials/ssh/ca", &[]).await;

        // 503 because SSH CA is not configured, not 401 — confirms auth is not checked
        assert_ne!(status, StatusCode::UNAUTHORIZED);
    }

    // ========================================================================
    // SSH Certificate Issuance Tests
    // ========================================================================

    #[tokio::test]
    async fn test_ssh_cert_requires_auth() {
        let (app, _state) = test_app().await;

        // /v1/* requires a valid RFC 9421 signature; the unsigned request is
        // rejected by the signature middleware before the handler's CA check.
        let body =
            serde_json::json!({ "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test" });
        let (status, resp_body) =
            http_post_json(&app, "/v1/credentials/ssh", &body.to_string(), &[]).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            resp_body.contains("signature"),
            "expected signature failure, got: {resp_body}"
        );
    }

    #[tokio::test]
    async fn test_ssh_cert_rejects_invalid_token() {
        let (app, _state) = test_app().await;

        // The garbage token has no resolvable client, so the signature
        // middleware rejects with 401 before the handler's CA check.
        let body =
            serde_json::json!({ "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test" });
        let (status, resp_body) = http_post_json(
            &app,
            "/v1/credentials/ssh",
            &body.to_string(),
            &[("Authorization", "Bearer garbage.token.value")],
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            resp_body.contains("signature"),
            "expected signature failure, got: {resp_body}"
        );
    }

    // ========================================================================
    // SSH KRL Tests
    // ========================================================================

    #[tokio::test]
    async fn test_ssh_krl_returns_empty_list() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl", &[]).await;

        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(resp["revoked_serials"], serde_json::json!([]));
        assert_eq!(resp["total"], 0);
    }

    #[tokio::test]
    async fn test_ssh_krl_no_auth_required() {
        let (app, _state) = test_app().await;

        let (status, _body) = http_get(&app, "/v1/credentials/ssh/krl", &[]).await;

        assert_eq!(status, StatusCode::OK);
    }

    // ========================================================================
    // SSH Revocation Check Tests
    // ========================================================================

    #[tokio::test]
    async fn test_ssh_revocation_check_not_revoked() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/99999", &[]).await;

        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(resp["serial"], "99999");
        assert_eq!(resp["revoked"], false);
    }

    #[tokio::test]
    async fn test_ssh_serial_rejects_empty() {
        let (app, _state) = test_app().await;

        // An empty path segment routes to /v1/credentials/ssh/krl which is the
        // KRL list endpoint, not the per-serial endpoint — expect 200 not a crash
        let (status, _body) = http_get(&app, "/v1/credentials/ssh/krl/", &[]).await;

        assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    // ------------------------------------------------------------------------
    // SSH serial canonicalization — regressions for the leading-zero
    // byte-equality mismatch. The write path (record_ssh_certificate_issuance /
    // revoke_all_ssh_certificates_for_user) stores serials only as the canonical
    // u64::to_string(); the per-serial read path must normalize to the same form
    // before the byte-equality DB lookup, or a validator-accepted non-canonical
    // decimal of a revoked serial (e.g. "012345" for stored "12345") reports
    // revoked:false — contradicting the canonical-form answer and the KRL list.
    // ------------------------------------------------------------------------

    /// Primary regression: a validator-accepted non-canonical (leading-zero)
    /// decimal of a revoked serial must report `revoked: true` and echo back the
    /// canonical serial, matching the canonical-form answer for the same u64.
    /// Before the fix, `GET .../krl/12345` returned `revoked:true` while
    /// `GET .../krl/012345` returned `{serial:"012345", revoked:false}`.
    #[tokio::test]
    async fn test_ssh_revocation_check_leading_zero_matches_canonical_for_revoked() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "leadzero@example.com").await;
        let serial: u64 = 12_345;
        let expires_at = jiff::Timestamp::now()
            .checked_add(jiff::Span::new().hours(8))
            .expect("future expires_at");
        db::record_ssh_certificate_issuance(
            &state.store,
            serial,
            &user.id,
            "leadzero@example.com",
            &["leadzero".to_string()],
            expires_at,
        )
        .await
        .expect("record issuance");
        db::revoke_user_credentials(&state.store, &user.id, None, None)
            .await
            .expect("revoke user credentials");

        // Canonical form: revoked.
        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/12345", &[]).await;
        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(resp["serial"], "12345");
        assert_eq!(resp["revoked"], true);

        // Non-canonical leading-zero form: same logical u64, must agree AND echo
        // back the canonical serial so the response signals which value was
        // actually looked up (the raw input used to be echoed back unchanged).
        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/012345", &[]).await;
        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(
            resp["serial"], "12345",
            "leading-zero input must be echoed back as the canonical u64 decimal"
        );
        assert_eq!(
            resp["revoked"], true,
            "leading-zero form of a revoked serial must match the canonical-form answer"
        );
    }

    /// `"0"` is already canonical and must round-trip unchanged; `"00"` denotes
    /// the same u64 and must normalize to the canonical `"0"`. Guards the
    /// zero-special-case (the write path stores `0u64.to_string() == "0"`).
    #[tokio::test]
    async fn test_ssh_revocation_check_zero_forms_canonical() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/0", &[]).await;
        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(resp["serial"], "0");
        assert_eq!(resp["revoked"], false);

        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/00", &[]).await;
        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(
            resp["serial"], "0",
            "\"00\" must normalize to canonical \"0\""
        );
        assert_eq!(resp["revoked"], false);
    }

    /// The per-serial endpoint must not contradict the KRL list for the same
    /// logical serial. After revoking serial 12345, the KRL list contains the
    /// canonical `"12345"`, and the per-serial endpoint — queried with a
    /// leading-zero form of the same logical serial — must agree it is revoked.
    /// This is the cross-endpoint consistency the bug report flagged as a
    /// codebase inconsistency (`get_ssh_krl` returns canonical strings; the
    /// per-serial endpoint used to return the opposite answer for a
    /// validator-accepted non-canonical formatting of the same u64).
    #[tokio::test]
    async fn test_per_serial_endpoint_agrees_with_krl_list_for_same_logical_serial() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "krl-agree@example.com").await;
        let serial: u64 = 12_345;
        let expires_at = jiff::Timestamp::now()
            .checked_add(jiff::Span::new().hours(8))
            .expect("future expires_at");
        db::record_ssh_certificate_issuance(
            &state.store,
            serial,
            &user.id,
            "krl-agree@example.com",
            &["krl-agree".to_string()],
            expires_at,
        )
        .await
        .expect("record issuance");
        db::revoke_user_credentials(&state.store, &user.id, None, None)
            .await
            .expect("revoke");

        // KRL list returns the canonical stored string.
        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl", &[]).await;
        assert_eq!(status, StatusCode::OK);
        let list: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        let revoked_serials = list["revoked_serials"]
            .as_array()
            .expect("revoked_serials array");
        assert!(
            revoked_serials.iter().any(|s| s == "12345"),
            "KRL list must contain the canonical revoked serial, got: {revoked_serials:?}"
        );

        // Per-serial endpoint queried with a leading-zero form must agree with
        // the KRL list for the same logical serial.
        let (status, body) = http_get(&app, "/v1/credentials/ssh/krl/00012345", &[]).await;
        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(resp["serial"], "12345");
        assert_eq!(resp["revoked"], true);
    }

    // ========================================================================
    // AWS Token Tests
    // ========================================================================

    #[tokio::test]
    async fn test_aws_token_requires_auth() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/aws/token", &[]).await;

        // /v1/* requires a valid RFC 9421 signature; an unsigned request is
        // rejected by the signature middleware before the handler runs.
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            body.contains("signature"),
            "expected signature failure, got: {body}"
        );
    }

    #[tokio::test]
    async fn test_aws_token_rejects_invalid_token() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", "Bearer garbage.token.value")],
        )
        .await;

        // The garbage token has no resolvable client, so the signature
        // middleware rejects the request with 401 before the handler runs.
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            body.contains("signature"),
            "expected signature failure, got: {body}"
        );
    }

    #[tokio::test]
    async fn test_aws_token_returns_token_for_valid_session() {
        use base64::Engine;

        let state = test_app_state_with_rsa_key().await;
        let config = state.config();
        let app = router::build_app(state.clone(), &config).expect("build app");

        let user = create_test_user(&state.store, "user@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert!(resp["expires_in"].is_number());
        let id_token = resp["id_token"].as_str().expect("id_token string");

        // RS256, so the one token serves both AssumeRoleWithWebIdentity and
        // the Identity Center CreateTokenWithIAM assertion.
        let header_b64 = id_token.split('.').next().expect("jwt header");
        let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header_b64)
            .expect("base64url header");
        let header: serde_json::Value = serde_json::from_slice(&header_bytes).expect("header JSON");
        assert_eq!(header["alg"], "RS256");
    }

    // STS refuses an apostrophe in `SourceIdentity` and in tag values
    // (ValidationError, measured 2026-10-09). The account can hold no usable
    // AWS token, so the endpoint says why instead of minting one STS rejects.
    #[tokio::test]
    async fn test_aws_token_refused_for_email_sts_rejects() {
        let state = test_app_state_with_rsa_key().await;
        let config = state.config();
        let app = router::build_app(state.clone(), &config).expect("build app");

        let user = create_test_user(&state.store, "o'malley@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("aws_identity_unsupported"), "{body}");
        assert!(body.contains("o'malley@example.com"), "{body}");
    }

    /// The AWS token's signed `exp` claim must agree with the `token_expires_at`
    /// recorded in the `aws_credential` audit event for the same request.
    /// Commit addbaecd left `OidcIdTokenClaimsBuilder::build` on
    /// `Timestamp::now()` while the handler's audit `token_expires_at` read
    /// a separate `Timestamp::now()`, so the signed JWT and the audit row
    /// could disagree about the token's expiry. The fix threads the request's
    /// `arrival` into both, so the two records share one instant.
    #[tokio::test]
    async fn test_aws_token_exp_matches_audit_token_expires_at() {
        use base64::Engine;

        let state = test_app_state_with_rsa_key().await;
        let config = state.config();
        let app = router::build_app(state.clone(), &config).expect("build app");

        let user = create_test_user(&state.store, "aws-audit@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::OK,
            "AWS token request should succeed: {body}"
        );
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        let id_token = resp["id_token"].as_str().expect("id_token string");

        // Decode the signed JWT's `exp` claim (Unix seconds).
        let payload_b64 = id_token.split('.').nth(1).expect("jwt payload");
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("base64url payload");
        let claims: serde_json::Value =
            serde_json::from_slice(&payload_bytes).expect("payload JSON");
        let jwt_exp = claims["exp"].as_i64().expect("ID token exp present");

        // The audit row's `token_expires_at` must agree with the JWT's `exp`.
        let events = state
            .audit
            .query_events(&AuditEventFilter {
                event_types: Some(vec!["aws_credential".to_string()]),
                ..Default::default()
            })
            .await
            .expect("query audit events");
        assert_eq!(events.len(), 1, "one AWS token request -> one audit event");
        let data: serde_json::Value = serde_json::from_str(&events[0].data).expect("event data");
        let token_expires_at_str = data["token_expires_at"]
            .as_str()
            .expect("token_expires_at present in audit event");
        let token_expires_at: jiff::Timestamp = token_expires_at_str
            .parse()
            .expect("parse RFC 3339 timestamp");
        assert_eq!(
            token_expires_at.as_second(),
            jwt_exp,
            "audit token_expires_at ({}) must equal the issued JWT's exp ({jwt_exp}) — \
             both are anchored on the request's arrival instant",
            token_expires_at.as_second(),
        );
    }

    /// The audit event says whether the client was attested, and says nothing
    /// for a session that no registered client holds.
    #[tokio::test]
    async fn test_aws_token_audit_records_client_attestation() {
        let state = test_app_state_with_rsa_key().await;
        let config = state.config();
        let app = router::build_app(state.clone(), &config).expect("build app");
        let user = create_test_user(&state.store, "aws-attested@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;

        // Both clients register the key the test harness signs with; only the
        // second attested to it.
        let mut client_ids = Vec::new();
        let mut attested_jkt = None;
        for _ in 0..2 {
            let client = create_test_client(
                &state.store,
                &user.id,
                TestClientSpec {
                    jwks: TestJwks::Shared,
                    attested_jkt: attested_jkt.take(),
                    ..Default::default()
                },
            )
            .await;
            attested_jkt = db::get_oauth_client_by_client_id(&state.store, &client.client_id)
                .await
                .expect("query client")
                .and_then(|client| client.keys)
                .and_then(|keys| keys.inline()?.keys.first()?.thumbprint());
            assert!(
                attested_jkt.is_some(),
                "the shared test key has a thumbprint"
            );
            client_ids.push(client.client_id);
        }

        let mut recorded = Vec::new();
        for client_id in &client_ids {
            let token = create_test_session_with(
                &state,
                TestSessionSpec {
                    user_id: &user.id,
                    email: &user.email,
                    auth_id: Some(&auth_id),
                    client_id: Some(client_id),
                    ..Default::default()
                },
            )
            .await;
            let (status, body) = http_get(
                &app,
                "/v1/credentials/aws/token",
                &[("Authorization", &format!("Bearer {token}"))],
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let events = state
                .audit
                .query_events(&AuditEventFilter {
                    event_types: Some(vec!["aws_credential".to_string()]),
                    ..Default::default()
                })
                .await
                .expect("query audit events");
            let newest = events
                .iter()
                .max_by_key(|event| event.id.clone())
                .expect("an audit event");
            let data: serde_json::Value = serde_json::from_str(&newest.data).expect("event data");
            recorded.push(data.get("client_attested").cloned());
        }
        assert_eq!(recorded, [Some(false.into()), Some(true.into())]);
    }

    /// Generate an EC P-256 DPoP key pair and return the signer + public JWK.
    /// Used by the GitHub end-to-end audit test below to build a DPoP-bound
    /// session whose proof carries an AI `source` claim.
    fn generate_dpop_key_pair() -> (aws_lc_rs::signature::EcdsaKeyPair, serde_json::Value) {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("generate DPoP key");
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("parse DPoP key");
        let pub_bytes = key_pair.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(pub_bytes.get(1..33).expect("x coordinate"));
        let y = URL_SAFE_NO_PAD.encode(pub_bytes.get(33..65).expect("y coordinate"));
        let jwk = serde_json::json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y });
        (key_pair, jwk)
    }

    /// Build and sign a DPoP proof JWT (RFC 9449 §4.2) carrying an optional
    /// agent attribution in the `source*` claims, for the given
    /// method/URI/nonce/access token.
    fn create_dpop_proof_with_source(
        key: &aws_lc_rs::signature::EcdsaKeyPair,
        jwk: &serde_json::Value,
        method: &str,
        uri: &str,
        nonce: Option<&str>,
        access_token: Option<&str>,
        source: Option<&AgentAttribution>,
    ) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let header = serde_json::json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": jwk });
        let header_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("serialize header"));

        let mut claims = serde_json::json!({
            "jti": uuid::Uuid::now_v7().to_string(),
            "htm": method,
            "htu": uri,
            "iat": jiff::Timestamp::now().as_second(),
        });
        if let Some(obj) = claims.as_object_mut() {
            if let Some(n) = nonce {
                obj.insert("nonce".to_string(), serde_json::json!(n));
            }
            if let Some(tok) = access_token {
                let ath = URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(
                    &aws_lc_rs::digest::SHA256,
                    tok.as_bytes(),
                ));
                obj.insert("ath".to_string(), serde_json::json!(ath));
            }
            if let Some(agent) = source {
                obj.insert("source".to_string(), serde_json::json!(agent.name));
                obj.insert(
                    "source_evidence".to_string(),
                    serde_json::json!(agent.evidence),
                );
                if let Some(session) = &agent.session {
                    obj.insert("source_session".to_string(), serde_json::json!(session));
                }
            }
        }
        let claims_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("serialize claims"));

        let signing_input = format!("{header_b64}.{claims_b64}");
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let sig = key
            .sign(&rng, signing_input.as_bytes())
            .expect("sign DPoP proof");
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        format!("{signing_input}.{sig_b64}")
    }

    // ------------------------------------------------------------------------
    // End-to-end GitHub token issuance with an AI-attributed DPoP proof.
    //
    // The GitHub handler's success path is otherwise unreachable in a hermetic
    // test: `GitHubApp::get_installation_token` posts to a hardcoded
    // `https://api.github.com/app/installations/{id}/access_tokens`. This test
    // intercepts that call with `GitHubMock`, so no real egress occurs. It is the direct regression
    // catcher for the bug: the GitHub audit row's `agent` must carry the DPoP
    // proof's `source` claim, mirroring the SSH and AWS siblings.
    // ------------------------------------------------------------------------

    /// End-to-end GitHub token issuance with a DPoP proof carrying
    /// `source: "claude-code"` must record `agent: "claude-code"` on the
    /// `github_credential` audit row. Direct regression catcher for the bug:
    /// the GitHub handler used `..Default::default()` and left `agent` null
    /// while its SSH and AWS siblings set `agent: token.dpop_source.clone()`.
    #[tokio::test]
    async fn test_github_token_audit_agent_attributed_from_dpop_source() {
        // 1. In-process TLS mock for the installation-token endpoint.
        let mock = GitHubMock::spawn(|_| async {
            (
                200,
                serde_json::json!({
                    "token": "ghs_test_installation_token",
                    "expires_at": "2099-01-01T00:00:00Z",
                    "permissions": {"contents": "write", "metadata": "read"}
                }),
            )
        })
        .await;

        // 2. AppState with a loaded GitHubApp wired to the mock client.
        let state = test_app_state_with_github_app(mock.client()).await;
        let config = state.config();
        let app = router::build_app(state.clone(), &config).expect("build app");

        // 3. Org + user + installation DB row (owner "acme").
        let org = create_test_org(&state.store, "example.com").await;
        let user =
            create_test_user_in_org(&state.store, "gh-agent@example.com", &org.id, false).await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let perms = std::collections::HashMap::from([
            ("contents".to_string(), "write".to_string()),
            ("metadata".to_string(), "read".to_string()),
        ]);
        db::create_github_installation(
            &state.store,
            &CreateGitHubInstallationParams {
                org_id: &org.id,
                installation_id: 7,
                github_account_login: "acme",
                github_account_type: "Organization",
                permissions: &perms,
                repository_selection: "selected",
                installed_by_user_id: Some(&user.id),
            },
        )
        .await
        .expect("create installation");

        // 4. DPoP-bound, hardware-verified session + proof carrying source.
        let (key, jwk) = generate_dpop_key_pair();
        let jkt = JwkThumbprintKey::from_json(&jwk)
            .expect("test JWK carries the required members")
            .thumbprint();
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                binding: TestBinding::Dpop(&jkt),
                ..Default::default()
            },
        )
        .await;

        let nonce = db::generate_dpop_nonce(&state.store, 300)
            .await
            .expect("generate nonce");
        let resource_uri = format!("{}/v1/credentials/github/token", state.config().base_url);
        let proof = create_dpop_proof_with_source(
            &key,
            &jwk,
            "POST",
            &resource_uri,
            Some(&nonce),
            Some(&token),
            Some(&AgentAttribution {
                name: "claude-code".to_string(),
                session: Some(AgentSessionId::parse("sess-42").expect("valid session ID")),
                evidence: AgentEvidence::EnvAndProcess,
            }),
        );

        // 5. POST /v1/credentials/github/token with owner=acme.
        let body = serde_json::json!({ "owner": "acme", "repositories": [] });
        let body_str = body.to_string();
        let auth = format!("DPoP {token}");
        let (status, resp_body) = http_post_json(
            &app,
            "/v1/credentials/github/token",
            &body_str,
            &[("Authorization", &auth), ("DPoP", &proof)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "DPoP-bound GitHub token request should succeed: {resp_body}"
        );

        // 6. The github_credential audit row must carry the AI agent attribution.
        let events = state
            .audit
            .query_events(&AuditEventFilter {
                event_types: Some(vec!["github_credential".to_string()]),
                ..Default::default()
            })
            .await
            .expect("query audit events");
        assert_eq!(
            events.len(),
            1,
            "one GitHub token request -> one audit event"
        );
        let data: serde_json::Value =
            serde_json::from_str(&events[0].data).expect("parse event data");
        assert_eq!(
            data["agent"], "claude-code",
            "GitHub credential audit row must carry the DPoP proof's source claim as agent"
        );
        assert_eq!(data["agent_session"], "sess-42");
        assert_eq!(data["agent_evidence"], "env+process");
        // Sibling fields are unchanged: the fix touches only the audit row's
        // `agent`, not the issued token or the rest of the audit payload.
        assert_eq!(data["event_type"], "token_issued");
        assert_eq!(data["org_id"], org.id);
        assert_eq!(data["installation_id"], 7);
        assert_eq!(data["success"], true);
    }

    /// Without an RSA key in AppState the handler fails closed with 501.
    /// Startup always initializes the key, so this exercises the defensive
    /// branch rather than a reachable production state.
    #[tokio::test]
    async fn test_aws_token_without_rsa_key_returns_501() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "norsa@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "rsa_key_unavailable");
    }

    /// Regression for #451: a non-hardware-verified bootstrap session
    /// for a user who **already has a registered key** (so
    /// `authenticator_id = Some(_)` from the session record) must NOT
    /// be exchangeable for an AWS WIF token. The previous gate checked
    /// `authenticator_id.is_none()` and let this case through, allowing
    /// the handler to mint an ID token asserting `hardware_verified: true`.
    #[tokio::test]
    async fn test_aws_token_rejects_bootstrap_session_with_existing_key() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "bootstrap@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                verification: TestVerification::NotVerified,
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "hardware_required");
    }

    /// A plain bootstrap session (no authenticator yet, `hardware_verified=false`)
    /// must also be rejected. Confirms the `#[serde(default)]` fail-closed
    /// behavior of the access-token claim end-to-end.
    #[tokio::test]
    async fn test_aws_token_rejects_bootstrap_session_without_key() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "newuser@example.com").await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                verification: TestVerification::NotVerified,
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "hardware_required");
    }

    #[tokio::test]
    async fn test_aws_token_returns_token_for_org_user() {
        let state = test_app_state_with_rsa_key().await;
        let config = state.config();
        let app = router::build_app(state.clone(), &config).expect("build app");

        let org = create_test_org(&state.store, "example.com").await;
        let user =
            create_test_user_in_org(&state.store, "orguser@example.com", &org.id, false).await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert!(resp["id_token"].is_string());
        assert!(resp["expires_in"].is_number());
    }

    /// Decode a JWT payload (middle part) without signature verification.
    fn decode_jwt_payload(token: &str) -> serde_json::Value {
        use base64::Engine;
        let payload_b64 = token.split('.').nth(1).expect("jwt payload");
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("base64url payload");
        serde_json::from_slice(&payload_bytes).expect("payload JSON")
    }

    /// `?role_arn=` pins the token: the ARN must appear as a single-element
    /// array in the `https://aws.amazon.com/roles` claim.
    #[tokio::test]
    async fn test_aws_token_pins_role_from_query() {
        let state = test_app_state_with_rsa_key().await;
        let config = state.config();
        let app = router::build_app(state.clone(), &config).expect("build app");

        let user = create_test_user(&state.store, "pinned@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token?role_arn=arn%3Aaws%3Aiam%3A%3A111122223333%3Arole%2FExample",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        let claims = decode_jwt_payload(resp["id_token"].as_str().expect("id_token string"));
        assert_eq!(
            claims["https://aws.amazon.com/roles"],
            serde_json::json!(["arn:aws:iam::111122223333:role/Example"]),
        );
    }

    /// Without `?role_arn=` the roles claim is absent — the pre-pinning
    /// token shape older CLIs and the Identity Center path rely on.
    #[tokio::test]
    async fn test_aws_token_without_query_omits_roles_claim() {
        let state = test_app_state_with_rsa_key().await;
        let config = state.config();
        let app = router::build_app(state.clone(), &config).expect("build app");

        let user = create_test_user(&state.store, "unpinned@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        let claims = decode_jwt_payload(resp["id_token"].as_str().expect("id_token string"));
        assert!(
            claims.get("https://aws.amazon.com/roles").is_none(),
            "roles claim must be absent without a pin request"
        );
    }

    /// A `role_arn` that does not parse as an ARN is rejected with 400
    /// before any token is minted.
    #[tokio::test]
    async fn test_aws_token_rejects_malformed_role_arn() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "badarn@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token?role_arn=not-an-arn",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "invalid_role_arn");
    }

    /// A syntactically valid ARN that is not an IAM role (e.g. an IAM user)
    /// is rejected — the claim only makes sense for roles.
    #[tokio::test]
    async fn test_aws_token_rejects_non_role_arn() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "userarn@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token?role_arn=arn%3Aaws%3Aiam%3A%3A111122223333%3Auser%2FBob",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "invalid_role_arn");
    }

    /// An ARN at exactly the length cap passes; one byte over fails.
    #[test]
    fn test_validate_pinned_role_length_boundary() {
        let prefix = "arn:aws-us-gov:iam::123456789012:role/";
        let filler = "a".repeat(super::MAX_ROLE_ARN_LEN.saturating_sub(prefix.len()));
        let at_cap = format!("{prefix}{filler}");
        assert_eq!(at_cap.len(), super::MAX_ROLE_ARN_LEN);
        assert!(super::validate_pinned_role(&at_cap).is_ok());

        let over_cap = format!("{at_cap}a");
        assert!(super::validate_pinned_role(&over_cap).is_err());
    }

    // ========================================================================
    // GitHub Status Tests
    // ========================================================================

    #[tokio::test]
    async fn test_github_status_requires_auth() {
        let (app, _state) = test_app().await;

        let (status, body) = http_get(&app, "/v1/credentials/github/status", &[]).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "unauthorized");
    }

    #[tokio::test]
    async fn test_github_status_not_configured() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "ghstatus@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/github/status",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(resp["configured"], false);
    }

    #[tokio::test]
    async fn test_github_status_no_org_returns_empty() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "ghnoorg@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let (status, body) = http_get(
            &app,
            "/v1/credentials/github/status",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        let resp: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        // Field is omitted when empty (skip_serializing_if = "Vec::is_empty")
        let accounts = resp["github_accounts"].as_array();
        assert!(
            accounts.is_none() || accounts.unwrap().is_empty(),
            "Expected no github_accounts for user without org"
        );
    }

    // ========================================================================
    // GitHub Token Tests
    // ========================================================================

    #[tokio::test]
    async fn test_github_token_not_configured() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "ghtoken@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        let body = serde_json::json!({ "repositories": [] });
        let (status, resp_body) = http_post_json(
            &app,
            "/v1/credentials/github/token",
            &body.to_string(),
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let error: serde_json::Value = serde_json::from_str(&resp_body).expect("Valid JSON");
        assert_eq!(error["code"], "github_not_configured");
    }

    #[tokio::test]
    async fn test_github_token_requires_auth() {
        let (app, _state) = test_app().await;

        // /v1/* requires a valid RFC 9421 signature; the unsigned request is
        // rejected by the signature middleware before the handler's config check.
        let body = serde_json::json!({ "repositories": [] });
        let (status, resp_body) =
            http_post_json(&app, "/v1/credentials/github/token", &body.to_string(), &[]).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            resp_body.contains("signature"),
            "expected signature failure, got: {resp_body}"
        );
    }

    // ========================================================================
    // Deactivated User Credential Denial Tests (Issue #252)
    // ========================================================================

    #[tokio::test]
    async fn test_deactivated_user_cannot_get_aws_token() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "deactivated-aws@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        // Deactivate the user
        db::update_user_active_status(&state.store, &user.id, false)
            .await
            .expect("deactivate user");

        let (status, body) = http_get(
            &app,
            "/v1/credentials/aws/token",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "unauthorized");
        assert_eq!(error["message"], "User account is deactivated");
    }

    #[tokio::test]
    async fn test_deactivated_user_cannot_get_github_status() {
        let (app, state) = test_app().await;

        let user = create_test_user(&state.store, "deactivated-gh@example.com").await;
        let auth_id = create_test_authenticator(&state.store, &user.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &user.id,
                email: &user.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;

        db::update_user_active_status(&state.store, &user.id, false)
            .await
            .expect("deactivate user");

        let (status, body) = http_get(
            &app,
            "/v1/credentials/github/status",
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let error: serde_json::Value = serde_json::from_str(&body).expect("Valid JSON");
        assert_eq!(error["code"], "unauthorized");
        assert_eq!(error["message"], "User account is deactivated");
    }
}
