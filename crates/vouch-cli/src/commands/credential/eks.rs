// SPDX-License-Identifier: Apache-2.0 OR MIT
//! EKS credential command.
//!
//! Generates a Kubernetes bearer token for EKS authentication using a
//! presigned STS `GetCallerIdentity` URL. This eliminates the need for
//! `aws eks get-token` as a runtime dependency.
//!
//! Protocol:
//! 1. Exchange Vouch session for STS credentials (OIDC → STS)
//! 2. Build a presigned `GetCallerIdentity` URL with `x-k8s-aws-id` header
//! 3. Base64url-encode it, prepend `k8s-aws-v1.`
//! 4. Output as Kubernetes `ExecCredential` JSON

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use vouch_cli::tr;

use crate::commands::credential::aws::{
    StsRequest, detect_agent_source, exchange_for_sts_credentials,
};
use crate::commands::credential::cache;
use crate::integrations::aws;
use crate::integrations::aws::sigv4::{
    PresignedUrlParams, build_presigned_url, validate_sigv4_input,
};
use crate::server_url::ServerUrl;
use vouch_common::agent::AgentAttribution;

/// EKS presigned URL validity: 60 seconds (matches `aws eks get-token`).
const EKS_TOKEN_EXPIRES_SECONDS: u64 = 60;

/// Safety margin subtracted from the presigned URL lifetime.
///
/// The presigned STS URL embedded in the token expires after
/// `EKS_TOKEN_EXPIRES_SECONDS`. We cache for slightly less to ensure
/// the URL is still valid when EKS calls STS to verify it.
const EKS_EXPIRY_MARGIN_SECONDS: i64 = 15;

/// Run the EKS credential command.
///
/// Outputs a Kubernetes `ExecCredential` JSON to stdout for use as a
/// kubeconfig exec-based credential plugin.
pub(crate) async fn run(
    server: &ServerUrl,
    cluster_name: &str,
    region: Option<&str>,
    role: Option<&str>,
) -> Result<()> {
    validate_sigv4_input(cluster_name, "cluster name")?;

    let resolved = aws::resolve_role_and_region(role, region)?;
    let (role_arn, region_name) = (resolved.role_arn.as_str(), resolved.region.as_str());

    // Detect agent context BEFORE the cache lookup. Folding the source into
    // the cache key ensures agent and non-agent invocations never share a
    // cached entry, which would otherwise hand the agent credentials minted
    // without ReadOnlyAccess / `vouch:AccessType=ai` tags (issue #426).
    let agent = detect_agent_source();
    let agent_key = agent.as_ref().map(AgentAttribution::cache_discriminator);
    let key = cache_key(cluster_name, region_name, role_arn, agent_key.as_deref());
    let data = cache::get_or_fetch(&key, "EKS token", || async {
        let token = generate_eks_token(
            server,
            cluster_name,
            region_name,
            resolved.target(),
            agent.as_ref(),
        )
        .await?;
        let exec_cred = build_exec_credential(&token)?;
        let expires_at = expiration_rfc3339()?;
        Ok((exec_cred, expires_at))
    })
    .await?;

    let json = serde_json::to_string(&data).context(tr!("err-failed-serialize-execcredential"))?;
    // Machine-readable JSON output: stays English (consumed by kubectl/aws eks).
    println!("{json}");
    Ok(())
}

/// The token cache key. Cluster names are unique only within a region, and
/// the token is presigned for one region's STS endpoint.
fn cache_key(cluster_name: &str, region: &str, role_arn: &str, agent: Option<&str>) -> String {
    let agent_suffix = agent.map_or(String::new(), |src| format!(":agent:{src}"));
    format!("eks:{cluster_name}:{region}:{role_arn}{agent_suffix}")
}

/// Generate a `k8s-aws-v1.` bearer token for EKS.
async fn generate_eks_token(
    server: &ServerUrl,
    cluster_name: &str,
    region: &str,
    role: aws::RoleTarget<'_>,
    agent_source: Option<&AgentAttribution>,
) -> Result<String> {
    let result = exchange_for_sts_credentials(StsRequest {
        server,
        role,
        region,
        management_role: None,
        agent_source,
    })
    .await?;

    // Build presigned STS GetCallerIdentity URL with cluster ID
    let sts_endpoint = format!("https://sts.{region}.{}", result.domain_suffix);
    let presigned = build_presigned_url(&PresignedUrlParams {
        method: "GET",
        endpoint: &sts_endpoint,
        path: "/",
        query_params: &[("Action", "GetCallerIdentity"), ("Version", "2011-06-15")],
        extra_signed_headers: &[("x-k8s-aws-id", cluster_name)],
        service: "sts",
        region,
        creds: &result.credentials,
        expires_seconds: EKS_TOKEN_EXPIRES_SECONDS,
    });

    // Base64url encode (no padding) and prepend prefix
    let encoded = URL_SAFE_NO_PAD.encode(presigned.as_bytes());
    Ok(format!("k8s-aws-v1.{encoded}"))
}

/// Build the Kubernetes `ExecCredential` JSON value.
fn build_exec_credential(token: &str) -> Result<serde_json::Value> {
    let expiration = expiration_rfc3339()?;
    Ok(serde_json::json!({
        "kind": "ExecCredential",
        "apiVersion": "client.authentication.k8s.io/v1",
        "status": {
            "token": token,
            "expirationTimestamp": expiration,
        }
    }))
}

/// Compute the expiration timestamp as RFC 3339.
///
/// The lifetime matches the presigned STS URL validity minus a safety
/// margin, so cached tokens are never served after the URL expires.
fn expiration_rfc3339() -> Result<String> {
    #[expect(
        clippy::cast_possible_wrap,
        reason = "EKS_TOKEN_EXPIRES_SECONDS is bounded to <2^63 by AWS EKS token TTL"
    )]
    let ttl_seconds = (EKS_TOKEN_EXPIRES_SECONDS as i64).saturating_sub(EKS_EXPIRY_MARGIN_SECONDS);
    #[expect(
        clippy::disallowed_methods,
        reason = "the CLI has no request clock; this reads local wall time"
    )]
    let expires = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(ttl_seconds))
        .context(tr!("err-failed-compute-eks-token-expiration"))?;
    Ok(expires.to_string())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    #[test]
    fn test_build_exec_credential_shape() {
        let token = "k8s-aws-v1.aHR0cHM6Ly9zdHM";
        let cred = build_exec_credential(token).expect("should build");

        assert_eq!(cred["kind"], "ExecCredential");
        assert_eq!(cred["apiVersion"], "client.authentication.k8s.io/v1");
        assert_eq!(cred["status"]["token"], token);
        assert!(
            cred["status"]["expirationTimestamp"]
                .as_str()
                .unwrap()
                .contains('T')
        );
    }

    #[test]
    fn test_exec_credential_has_no_extra_fields() {
        let cred = build_exec_credential("k8s-aws-v1.test").expect("should build");
        let obj = cred.as_object().unwrap();
        assert_eq!(obj.len(), 3); // kind, apiVersion, status
        let status = cred["status"].as_object().unwrap();
        assert_eq!(status.len(), 2); // token, expirationTimestamp
    }

    #[test]
    fn test_token_prefix() {
        let url = "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity";
        let encoded = URL_SAFE_NO_PAD.encode(url.as_bytes());
        let token = format!("k8s-aws-v1.{encoded}");
        assert!(token.starts_with("k8s-aws-v1."));
        // Verify no padding characters
        assert!(!token.contains('='));
    }

    #[test]
    fn test_expiration_rfc3339_valid() {
        let ts = expiration_rfc3339().expect("should compute");
        assert!(ts.parse::<jiff::Timestamp>().is_ok());
    }

    const ROLE: &str = "arn:aws:iam::123456789012:role/MyRole";

    #[test]
    fn test_eks_cache_key_format() {
        assert_eq!(
            cache_key("my-cluster", "us-east-1", ROLE, None),
            format!("eks:my-cluster:us-east-1:{ROLE}")
        );
    }

    /// Same-named clusters in two regions must not share a token.
    #[test]
    fn test_eks_cache_key_differs_by_region() {
        assert_ne!(
            cache_key("my-cluster", "us-east-1", ROLE, None),
            cache_key("my-cluster", "us-west-2", ROLE, None)
        );
    }

    /// Agent and non-agent invocations must never share a cached entry —
    /// issue #426.
    #[test]
    fn test_eks_cache_key_differs_when_agent_detected() {
        assert_ne!(
            cache_key("my-cluster", "us-east-1", ROLE, None),
            cache_key("my-cluster", "us-east-1", ROLE, Some("claude-code"))
        );
    }

    #[test]
    fn test_eks_cache_key_differs_between_agents() {
        assert_ne!(
            cache_key("my-cluster", "us-east-1", ROLE, Some("claude-code")),
            cache_key("my-cluster", "us-east-1", ROLE, Some("cursor"))
        );
    }
}
