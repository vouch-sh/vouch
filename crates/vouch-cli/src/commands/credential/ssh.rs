// SPDX-License-Identifier: Apache-2.0 OR MIT
//! SSH certificate credential command.
//!
//! Generates a local SSH keypair (if not exists), requests a certificate
//! from the Vouch server, and stores the certificate alongside the key.

use anyhow::{Context, Result};
use ssh_key::{
    LineEnding, PrivateKey, PublicKey, certificate::Certificate, private::Ed25519Keypair,
};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use vouch_agent::AgentClient;
use vouch_cli::{tr, tr_args, tr_println};
use vouch_common::{SshCertificateRequest, SshCertificateResponse};
use zeroize::Zeroizing;

use crate::client::VouchClient;
use crate::server_url::ServerUrl;
use crate::utils;
use vouch_cli::fapi::ClientKey;
use vouch_common::{fs, paths};

/// Default SSH key filename (without extension).
const DEFAULT_KEY_NAME: &str = "id_ed25519_vouch";

/// What happened when ensuring a keypair exists.
pub(crate) enum KeypairAction {
    /// An existing keypair was loaded.
    Loaded(PublicKey),
    /// A new keypair was generated.
    Generated(PublicKey),
}

impl KeypairAction {
    /// Get the public key regardless of action.
    pub(crate) fn public_key(&self) -> &PublicKey {
        match self {
            Self::Loaded(pk) | Self::Generated(pk) => pk,
        }
    }
}

/// Get the SSH directory path (~/.ssh).
pub(crate) fn ssh_dir() -> Result<PathBuf> {
    let home = paths::home_dir().context(tr!("err-could-not-determine-home-directory"))?;
    Ok(home.join(".ssh"))
}

/// Get the default SSH key path.
pub(crate) fn default_key_path() -> Result<PathBuf> {
    Ok(ssh_dir()?.join(DEFAULT_KEY_NAME))
}

/// Generate an Ed25519 key from the aws-lc-rs system RNG.
///
/// ssh-key's own `PrivateKey::random` takes a `rand_core` RNG, whose OS-backed
/// source panics when the OS RNG fails. Drawing the seed here keeps one RNG in
/// the CLI and turns that failure into an error.
fn generate_ed25519_key() -> Result<PrivateKey> {
    let mut seed = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(seed.as_mut()).map_err(|_| anyhow::anyhow!("system RNG failure"))?;
    Ok(PrivateKey::from(Ed25519Keypair::from_seed(&seed)))
}

/// Generate a new Ed25519 SSH keypair if it doesn't exist.
/// Returns what action was taken (loaded existing vs generated new).
pub(crate) fn ensure_keypair(key_path: &Path) -> Result<KeypairAction> {
    let pub_path = key_path.with_added_extension("pub");

    // Releases <= v2026.6.1 wrote the public key with the final extension
    // replaced (`prod_key.pem` -> `prod_key.pub`) rather than appended
    // (`prod_key.pem.pub`). Migrate it so the lookup below finds the existing
    // keypair instead of regenerating — and overwriting — the private key.
    let old_pub_path = key_path.with_extension("pub");
    if key_path.exists() && !pub_path.exists() && old_pub_path.exists() {
        tracing::info!(
            old_path = %old_pub_path.display(),
            new_path = %pub_path.display(),
            "Migrating SSH public key to new location"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "a move to the new name, guarded by `!pub_path.exists()`; nothing is replaced"
        )]
        std::fs::rename(&old_pub_path, &pub_path).with_context(|| {
            format!(
                "failed to migrate public key {} to {}",
                old_pub_path.display(),
                pub_path.display()
            )
        })?;
    }

    if key_path.exists() && pub_path.exists() {
        // Load existing public key
        let pub_key_str = std::fs::read_to_string(&pub_path).with_context(|| {
            tr_args!("err-failed-read-2", value = pub_path.display().to_string())
        })?;
        let pub_key = PublicKey::from_openssh(&pub_key_str).map_err(|e| {
            anyhow::anyhow!(tr_args!("err-failed-parse-public-key", e = e.to_string()))
        })?;
        return Ok(KeypairAction::Loaded(pub_key));
    }

    // Ensure .ssh directory exists with secure permissions
    utils::ensure_secure_dir(&ssh_dir()?)?;

    // Generate new keypair
    let private_key = generate_ed25519_key()
        .map_err(|e| anyhow::anyhow!(tr_args!("err-failed-generate-ssh-key", e = e.to_string())))?;

    // Save private key (atomic + secure permissions)
    let private_key_str = private_key.to_openssh(LineEnding::LF).map_err(|e| {
        anyhow::anyhow!(tr_args!(
            "err-failed-serialize-private-key",
            e = e.to_string()
        ))
    })?;
    fs::atomic_write_secure(key_path, private_key_str.as_bytes())
        .with_context(|| tr_args!("err-failed-write-5", value = key_path.display().to_string()))?;

    // Save public key (atomic)
    let public_key = private_key.public_key();
    let pub_key_str = public_key.to_openssh().map_err(|e| {
        anyhow::anyhow!(tr_args!(
            "err-failed-serialize-public-key",
            e = e.to_string()
        ))
    })?;
    fs::atomic_write(&pub_path, format!("{pub_key_str}\n").as_bytes())
        .with_context(|| tr_args!("err-failed-write-5", value = pub_path.display().to_string()))?;

    Ok(KeypairAction::Generated(public_key.clone()))
}

/// How the SSH certificate was obtained.
pub(crate) enum ProvisionOutcome {
    /// Certificate served from on-disk cache; no server call.
    Cached,
    /// Certificate freshly issued from the server.
    Issued,
    /// Certificate freshly issued; a new keypair was also generated.
    IssuedWithNewKeypair,
}

/// Result of SSH certificate provisioning.
pub(crate) struct SshProvisionResult {
    /// Path to the private key.
    pub key_path: PathBuf,
    /// Path to the certificate file.
    pub cert_path: PathBuf,
    /// Certificate details (from server or reconstructed from disk).
    pub response: SshCertificateResponse,
    /// How the certificate was obtained.
    pub outcome: ProvisionOutcome,
}

/// Format seconds as a duration string via the `credential-ssh-duration`
/// Fluent key. Numeric arms ride through `FluentValue::Number` so a future
/// locale can swap "Xh Ym" for "X時間Y分" etc. without a Rust change.
fn format_duration(secs: u64) -> String {
    // 3600 and 60 are non-zero; unwrap_or arms are unreachable.
    let hours = secs.checked_div(3600).unwrap_or(0);
    let minutes = (secs % 3600).checked_div(60).unwrap_or(0);
    tr_args!("credential-ssh-duration", hours = hours, minutes = minutes)
}

/// Check if an existing certificate on disk was issued to `email` by
/// `server` and is still valid with enough time remaining.
///
/// Returns `Some(SshProvisionResult)` if the certificate exists, its key ID
/// names `email` and `server`'s relying party, it is not expired, and it has
/// more than `SSH_CERT_REFRESH_THRESHOLD_SECS` remaining. Returns `None`
/// otherwise so the caller falls through to server issuance. The on-disk
/// certificate outlives `vouch logout`, so without the key-ID check the next
/// user to log in on this account would be handed the previous user's.
fn check_existing_certificate(
    key_path: &Path,
    email: &str,
    server: &str,
) -> Option<SshProvisionResult> {
    // Verify the private key still exists — a cert without its key
    // is useless
    if !key_path.exists() {
        tracing::debug!("Private key missing, skipping certificate cache");
        return None;
    }

    let cert_path_str = format!("{}-cert.pub", key_path.display());
    let cert_data = std::fs::read_to_string(&cert_path_str).ok()?;
    let cert = Certificate::from_openssh(cert_data.trim()).ok()?;

    if !vouch_common::ssh_cert_issued_to(cert.key_id(), email, Some(server)) {
        tracing::debug!(
            key_id = cert.key_id(),
            "Cached SSH certificate was not issued to the current session"
        );
        return None;
    }

    let valid_before = cert.valid_before();
    let valid_before_i64 = i64::try_from(valid_before).unwrap_or(i64::MAX);
    #[expect(
        clippy::disallowed_methods,
        reason = "the CLI has no request clock; this reads local wall time"
    )]
    let now_unix = jiff::Timestamp::now().as_second();

    if valid_before_i64 <= now_unix {
        tracing::debug!("Cached SSH certificate is expired");
        return None;
    }

    let remaining_secs = valid_before_i64.saturating_sub(now_unix);
    if remaining_secs <= vouch_common::SSH_CERT_REFRESH_THRESHOLD_SECS {
        tracing::debug!(
            remaining_secs,
            threshold = vouch_common::SSH_CERT_REFRESH_THRESHOLD_SECS,
            "Cached SSH certificate is below refresh threshold"
        );
        return None;
    }

    tracing::debug!(remaining_secs, "Using cached SSH certificate");

    let principals: Vec<String> = cert
        .valid_principals()
        .iter()
        .map(|s| s.to_string())
        .collect();
    let response = SshCertificateResponse {
        certificate: cert_data.trim().to_string(),
        valid_for_seconds: u64::try_from(remaining_secs).unwrap_or(0),
        principals,
        serial: cert.serial(),
    };

    Some(SshProvisionResult {
        key_path: key_path.to_path_buf(),
        cert_path: PathBuf::from(cert_path_str),
        response,
        outcome: ProvisionOutcome::Cached,
    })
}

/// Core provisioning: ensure keypair, request cert from server, write
/// cert to disk. No stdout output — callers decide what to print.
///
/// An existing on-disk certificate is reused only when `session_email` is
/// known and the certificate was issued to it by `server`; with no known
/// identity a certificate is always issued.
///
/// When `fapi_key` is provided, the client uses it directly for DPoP
/// proof generation instead of reloading from the keychain. This avoids
/// a storage round-trip that can fail on some platforms.
pub(crate) async fn provision_ssh_certificate(
    server: &ServerUrl,
    session_email: Option<&str>,
    key_path: Option<&str>,
    fapi_key: Option<ClientKey>,
    force: bool,
) -> Result<SshProvisionResult> {
    // Determine key path
    let key_path = match key_path {
        Some(p) => PathBuf::from(p),
        None => default_key_path()?,
    };

    // Check if existing certificate is still valid (skip server call)
    if !force
        && let Some(email) = session_email
        && let Some(cached) = check_existing_certificate(&key_path, email, server.as_str())
    {
        return Ok(cached);
    }

    // Ensure keypair exists
    let action = ensure_keypair(&key_path)?;
    let outcome = match action {
        KeypairAction::Generated(_) => ProvisionOutcome::IssuedWithNewKeypair,
        KeypairAction::Loaded(_) => ProvisionOutcome::Issued,
    };
    let public_key = action.public_key();
    let pub_key_str = public_key.to_openssh().map_err(|e| {
        anyhow::anyhow!(tr_args!("err-failed-format-public-key", e = e.to_string()))
    })?;

    // Request certificate from server
    let mut client = VouchClient::new(server).await?;
    if let Some(key) = fapi_key {
        client.set_fapi_key(key);
    }
    let request = SshCertificateRequest {
        public_key: pub_key_str,
    };

    let response: SshCertificateResponse = client
        .post_authenticated("/v1/credentials/ssh", &request)
        .await
        .context(tr!("err-failed-get-ssh-certificate"))?;

    // Save certificate (atomic)
    let cert_path = PathBuf::from(format!("{}-cert.pub", key_path.display()));
    fs::atomic_write(&cert_path, format!("{}\n", response.certificate).as_bytes()).with_context(
        || {
            tr_args!(
                "err-failed-write-5",
                value = cert_path.display().to_string()
            )
        },
    )?;

    Ok(SshProvisionResult {
        key_path,
        cert_path,
        response,
        outcome,
    })
}

/// Auto-provision SSH certificate after authentication (best-effort).
///
/// When `fapi_key` is provided, passes it to the client so DPoP proofs
/// are generated without reloading from the keychain.
/// Returns `true` if provisioning succeeded.
pub(crate) async fn auto_provision(
    server: &ServerUrl,
    email: &str,
    #[cfg_attr(
        not(unix),
        expect(unused_variables, reason = "parameter consumed only under cfg(unix)")
    )]
    expires_at: &str,
    fapi_key: Option<ClientKey>,
) -> bool {
    match provision_ssh_certificate(server, Some(email), None, fapi_key, false).await {
        Ok(result) => {
            // Store in agent with session linkage (Unix only)
            #[cfg(unix)]
            if let Ok(mut agent) = AgentClient::connect().await {
                // Best-effort agent push; SSH cert is already on disk.
                let _stored = agent
                    .store_ssh_credentials_with_session(
                        &result.key_path.to_string_lossy(),
                        &result.cert_path.to_string_lossy(),
                        Some(expires_at),
                        Some(server.as_str()),
                    )
                    .await;
            }

            match result.outcome {
                ProvisionOutcome::Cached => {
                    tr_println!(
                        "credential-ssh-cached-line",
                        duration = format_duration(result.response.valid_for_seconds)
                    );
                }
                ProvisionOutcome::IssuedWithNewKeypair => {
                    tr_println!(
                        "credential-ssh-generated-keypair",
                        path = result.key_path.display().to_string()
                    );
                    tr_println!(
                        "credential-ssh-issued-line",
                        duration = format_duration(result.response.valid_for_seconds)
                    );
                }
                ProvisionOutcome::Issued => {
                    tr_println!(
                        "credential-ssh-issued-line",
                        duration = format_duration(result.response.valid_for_seconds)
                    );
                }
            }
            true
        }
        Err(e) => {
            let err_str = format!("{e}");
            // Silence errors that indicate the server doesn't
            // support SSH certs
            if err_str.contains("404") || err_str.contains("501") {
                tracing::debug!("Server does not support SSH certificates: {e}");
            } else {
                tracing::warn!("Auto SSH provisioning failed: {e}");
                tr_println!("credential-ssh-not-provisioned", reason = e.to_string());
            }
            false
        }
    }
}

/// The email of the agent's live session, when that session is for
/// `server`. `None` when the agent is not running, has no session, or holds
/// one for another server, in which case no on-disk certificate is reused.
async fn agent_session_email(
    #[cfg_attr(
        not(unix),
        expect(unused_variables, reason = "parameter consumed only under cfg(unix)")
    )]
    server: &str,
) -> Option<String> {
    #[cfg(unix)]
    {
        let mut agent = AgentClient::connect().await.ok()?;
        let info = agent.get_session().await.ok()?;
        (info.server_url.as_deref() == Some(server)).then_some(info.user_email)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Run the SSH credential command.
///
/// This command:
/// 1. Generates an SSH keypair if it doesn't exist
/// 2. Requests a certificate from the Vouch server
/// 3. Stores the certificate alongside the key
pub(crate) async fn run(server: &ServerUrl, key_path: Option<&str>, force: bool) -> Result<()> {
    let session_email = agent_session_email(server.as_str()).await;
    let result =
        provision_ssh_certificate(server, session_email.as_deref(), key_path, None, force).await?;

    if matches!(result.outcome, ProvisionOutcome::Cached) {
        // Ensure agent has credentials loaded even for a cached cert.
        // Uses store_ssh_credentials (without session linkage) because
        // `run()` is invoked standalone and has no session context.
        // The agent's lazy-load and background refresh handle session
        // association independently.
        #[cfg(unix)]
        if let Ok(mut agent_client) = AgentClient::connect().await {
            let key_str = result.key_path.to_string_lossy().to_string();
            let cert_str = result.cert_path.to_string_lossy().to_string();
            // Best-effort agent push; SSH cert is already on disk.
            let _stored = agent_client
                .store_ssh_credentials(&key_str, &cert_str)
                .await;
        }

        tr_println!(
            "credential-ssh-cached-display",
            cert_path = result.cert_path.display().to_string(),
            serial = result.response.serial.to_string(),
            principals = result.response.principals.join(", "),
            remaining = format_duration(result.response.valid_for_seconds),
        );
        return Ok(());
    }

    if matches!(result.outcome, ProvisionOutcome::IssuedWithNewKeypair) {
        tr_println!(
            "credential-ssh-keypair-created",
            private_path = result.key_path.display().to_string(),
            public_path = result
                .key_path
                .with_added_extension("pub")
                .display()
                .to_string(),
        );
    }

    println!();
    tr_println!(
        "credential-ssh-issued-display",
        cert_path = result.cert_path.display().to_string(),
        serial = result.response.serial.to_string(),
        principals = result.response.principals.join(", "),
        valid_for = format_duration(result.response.valid_for_seconds),
    );

    // Try to store credentials in the agent (Unix only)
    #[cfg(unix)]
    {
        if let Ok(mut agent_client) = AgentClient::connect().await {
            let key_str = result.key_path.to_string_lossy().to_string();
            let cert_str = result.cert_path.to_string_lossy().to_string();
            if agent_client
                .store_ssh_credentials(&key_str, &cert_str)
                .await
                .is_ok()
            {
                println!();
                // Compute the actual XDG socket path for the hint message.
                // If resolution fails (no home/cache dir) we skip the hint
                // rather than printing a stale legacy path.
                if let Ok(socket_path) = vouch_agent::ssh_agent_socket_path() {
                    let socket_str = socket_path.display().to_string();
                    tr_println!(
                        "credential-ssh-agent-loaded",
                        socket_path = socket_str.as_str(),
                    );
                }
            }
        } else {
            println!();
            tr_println!(
                "credential-ssh-hint-add-config",
                key_path = result.key_path.display().to_string(),
                cert_path = result.cert_path.display().to_string(),
            );
        }
    }
    #[cfg(not(unix))]
    {
        println!();
        tr_println!(
            "credential-ssh-hint-add-config",
            key_path = result.key_path.display().to_string(),
            cert_path = result.cert_path.display().to_string(),
        );
    }

    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use ssh_key::certificate::Builder;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_nonce() -> [u8; Builder::RECOMMENDED_NONCE_SIZE] {
        let mut nonce = [0u8; Builder::RECOMMENDED_NONCE_SIZE];
        aws_lc_rs::rand::fill(&mut nonce).unwrap();
        nonce
    }

    /// The session the tests reuse certificates for.
    const EMAIL: &str = "alice@example.com";
    const SERVER: &str = "https://vouch.example.com";

    /// Create a test certificate issued to [`EMAIL`] by [`SERVER`] with the
    /// given validity window and write it to `cert_path`. Also writes the
    /// private key to `key_path`.
    fn write_test_cert(key_path: &Path, cert_path: &Path, valid_after: u64, valid_before: u64) {
        let key_id = vouch_common::ssh_cert_key_id(EMAIL, "vouch.example.com");
        write_test_cert_with_key_id(key_path, cert_path, valid_after, valid_before, &key_id);
    }

    /// As [`write_test_cert`], with the certificate key ID `key_id`.
    fn write_test_cert_with_key_id(
        key_path: &Path,
        cert_path: &Path,
        valid_after: u64,
        valid_before: u64,
        key_id: &str,
    ) {
        let ca_key = generate_ed25519_key().unwrap();
        let user_key = generate_ed25519_key().unwrap();

        // Write private key
        let key_str = user_key.to_openssh(LineEnding::LF).unwrap();
        std::fs::write(key_path, key_str.as_bytes()).unwrap();

        // Build and sign certificate
        let mut builder = Builder::new(
            test_nonce(),
            user_key.public_key(),
            valid_after,
            valid_before,
        )
        .unwrap();
        builder.serial(42).unwrap();
        builder.key_id(key_id).unwrap();
        builder.valid_principal("testuser").unwrap();

        let cert = builder.sign(&ca_key).unwrap();
        let cert_str = cert.to_openssh().unwrap();
        std::fs::write(cert_path, format!("{cert_str}\n")).unwrap();
    }

    fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn test_check_existing_certificate_valid() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519_vouch");
        let cert_path_str = format!("{}-cert.pub", key_path.display());
        let cert_path = Path::new(&cert_path_str);

        let now = now_unix();
        // Certificate valid for 8 hours — well above the 1-hour
        // threshold
        write_test_cert(&key_path, cert_path, now - 60, now + 8 * 3600);

        let result = check_existing_certificate(&key_path, EMAIL, SERVER);
        assert!(result.is_some(), "expected cache hit for valid cert");

        let result = result.unwrap();
        assert!(matches!(result.outcome, ProvisionOutcome::Cached));
        assert_eq!(result.response.serial, 42);
        assert_eq!(result.response.principals, vec!["testuser"]);
        assert!(result.response.valid_for_seconds > 7 * 3600);
    }

    /// A certificate left on disk by another user's session, or minted by
    /// another server, is never reused: `vouch logout` leaves it in place,
    /// and the next login would otherwise push it into the agent.
    #[test]
    fn test_check_existing_certificate_other_session_not_reused() {
        let now = now_unix();
        for (case, key_id) in [
            ("other user", "bob@example.com@vouch.example.com"),
            ("other server", "alice@example.com@vouch.other.example"),
            ("not a Vouch key ID", "test@example.com"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let key_path = dir.path().join("id_ed25519_vouch");
            let cert_path_str = format!("{}-cert.pub", key_path.display());
            write_test_cert_with_key_id(
                &key_path,
                Path::new(&cert_path_str),
                now - 60,
                now + 8 * 3600,
                key_id,
            );

            assert!(
                check_existing_certificate(&key_path, EMAIL, SERVER).is_none(),
                "{case}: a certificate with key ID {key_id:?} must be re-issued"
            );
        }
    }

    #[test]
    fn test_check_existing_certificate_expired() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519_vouch");
        let cert_path_str = format!("{}-cert.pub", key_path.display());
        let cert_path = Path::new(&cert_path_str);

        let now = now_unix();
        // Certificate expired 10 minutes ago
        write_test_cert(&key_path, cert_path, now - 3600, now - 600);

        let result = check_existing_certificate(&key_path, EMAIL, SERVER);
        assert!(result.is_none(), "expected None for expired cert");
    }

    #[test]
    fn test_check_existing_certificate_below_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519_vouch");
        let cert_path_str = format!("{}-cert.pub", key_path.display());
        let cert_path = Path::new(&cert_path_str);

        let now = now_unix();
        // Certificate has 30 minutes remaining — below the 1-hour
        // threshold
        write_test_cert(&key_path, cert_path, now - 3600, now + 30 * 60);

        let result = check_existing_certificate(&key_path, EMAIL, SERVER);
        assert!(result.is_none(), "expected None when below threshold");
    }

    #[test]
    fn test_check_existing_certificate_at_threshold_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519_vouch");
        let cert_path_str = format!("{}-cert.pub", key_path.display());
        let cert_path = Path::new(&cert_path_str);

        let now = now_unix();
        // Certificate has exactly 1 hour remaining — at the boundary
        // (uses <=, so exactly-at-threshold should return None)
        write_test_cert(&key_path, cert_path, now - 3600, now + 3600);

        let result = check_existing_certificate(&key_path, EMAIL, SERVER);
        assert!(
            result.is_none(),
            "expected None at exact threshold boundary"
        );
    }

    #[test]
    fn test_check_existing_certificate_missing_key() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519_vouch");
        let cert_path_str = format!("{}-cert.pub", key_path.display());
        let cert_path = Path::new(&cert_path_str);

        let now = now_unix();
        // Write cert but NOT the private key
        let ca_key = generate_ed25519_key().unwrap();
        let user_key = generate_ed25519_key().unwrap();
        let mut builder = Builder::new(
            test_nonce(),
            user_key.public_key(),
            now - 60,
            now + 8 * 3600,
        )
        .unwrap();
        builder.serial(1).unwrap();
        builder.key_id("test").unwrap();
        builder.valid_principal("testuser").unwrap();
        let cert = builder.sign(&ca_key).unwrap();
        std::fs::write(cert_path, cert.to_openssh().unwrap()).unwrap();

        let result = check_existing_certificate(&key_path, EMAIL, SERVER);
        assert!(
            result.is_none(),
            "expected None when private key is missing"
        );
    }

    #[test]
    fn test_check_existing_certificate_no_cert_file() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("id_ed25519_vouch");

        // Write private key but no cert file
        let user_key = generate_ed25519_key().unwrap();
        let key_str = user_key.to_openssh(LineEnding::LF).unwrap();
        std::fs::write(&key_path, key_str.as_bytes()).unwrap();

        let result = check_existing_certificate(&key_path, EMAIL, SERVER);
        assert!(result.is_none(), "expected None when cert file is missing");
    }

    /// Write a keypair to disk, returning the generated key. The public key
    /// is written to `pub_path`, letting tests choose the old (replaced
    /// extension) or new (appended extension) location.
    fn write_test_keypair(key_path: &Path, pub_path: &Path) -> PrivateKey {
        let key = generate_ed25519_key().unwrap();
        let key_str = key.to_openssh(LineEnding::LF).unwrap();
        std::fs::write(key_path, key_str.as_bytes()).unwrap();
        let pub_str = key.public_key().to_openssh().unwrap();
        std::fs::write(pub_path, format!("{pub_str}\n")).unwrap();
        key
    }

    #[test]
    fn test_ensure_keypair_migrates_old_style_pub_path() {
        // Releases <= v2026.6.1 wrote `prod_key.pub` for `prod_key.pem`.
        // ensure_keypair must find it, migrate it to `prod_key.pem.pub`,
        // and load the existing keypair instead of regenerating.
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("prod_key.pem");
        let old_pub_path = dir.path().join("prod_key.pub");
        let new_pub_path = dir.path().join("prod_key.pem.pub");

        let key = write_test_keypair(&key_path, &old_pub_path);
        let private_before = std::fs::read(&key_path).unwrap();

        let action = ensure_keypair(&key_path).unwrap();

        assert!(
            matches!(action, KeypairAction::Loaded(_)),
            "expected existing keypair to be loaded, not regenerated"
        );
        assert_eq!(action.public_key(), key.public_key());
        assert_eq!(
            std::fs::read(&key_path).unwrap(),
            private_before,
            "private key must not be overwritten"
        );
        assert!(new_pub_path.exists(), "public key migrated to new location");
        assert!(!old_pub_path.exists(), "old public key location removed");
    }

    #[test]
    fn test_ensure_keypair_loads_new_style_pub_path() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("prod_key.pem");
        let pub_path = dir.path().join("prod_key.pem.pub");

        let key = write_test_keypair(&key_path, &pub_path);
        let private_before = std::fs::read(&key_path).unwrap();

        let action = ensure_keypair(&key_path).unwrap();

        assert!(matches!(action, KeypairAction::Loaded(_)));
        assert_eq!(action.public_key(), key.public_key());
        assert_eq!(std::fs::read(&key_path).unwrap(), private_before);
        assert!(pub_path.exists());
    }

    #[test]
    fn test_format_duration() {
        assert_eq!(format_duration(0), "0h 0m");
        assert_eq!(format_duration(3600), "1h 0m");
        assert_eq!(format_duration(5400), "1h 30m");
        assert_eq!(format_duration(8 * 3600 + 15 * 60), "8h 15m");
        assert_eq!(format_duration(59), "0h 0m");
        assert_eq!(format_duration(60), "0h 1m");
    }
}
