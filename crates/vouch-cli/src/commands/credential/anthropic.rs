// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `vouch credential anthropic` — exchange a Vouch session for a short-lived
//! Anthropic (Claude) API token via Workload Identity Federation
//! ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) `jwt-bearer` grant).
//!
//! Prints the bare `sk-ant-oat01-...` token to stdout. The minted token acts
//! as a non-human service account, so this is a credential source for
//! CI/headless automation — not for interactive Claude Code sessions.

use anyhow::{Context, Result};
use secrecy::{ExposeSecret, SecretString};
use vouch_cli::tr;

use crate::config::Config;
use crate::server_url::ServerUrl;

/// Default Anthropic token endpoint.
const DEFAULT_ENDPOINT: &str = "https://api.anthropic.com/v1/oauth/token";

/// Run `vouch credential anthropic`.
pub(crate) async fn run(server: &ServerUrl) -> Result<()> {
    let token = get_token(server).await?;
    // Bare token, no trailing newline — matches `vouch credential token`
    // and is what credential-helper consumers expect.
    print!("{}", token.expose_secret());
    Ok(())
}

/// Fetch (or return from cache) a short-lived Anthropic access token.
pub(crate) async fn get_token(server: &ServerUrl) -> Result<SecretString> {
    let config = Config::load().context(tr!("err-failed-load-vouch-config"))?;
    let fed = config
        .ai()
        .and_then(|ai| ai.anthropic.clone())
        .context(tr!(
            "err-anthropic-federation-not-configured-run-vouch-setup"
        ))?;
    // The Vouch-minted assertion goes to this endpoint and the provider
    // token comes back from it, so it takes TLS whatever the invocation's
    // opt-in (RFC 7521 §4, RFC 8693 §6).
    let endpoint = ServerUrl::parse(
        fed.token_endpoint.as_deref().unwrap_or(DEFAULT_ENDPOINT),
        false,
    )?;
    let audience = fed.audience.clone();

    let agent = super::aws::detect_agent_source();
    let cache_key = super::wif::build_cache_key(
        "anthropic",
        &fed.federation_rule_id,
        agent.as_ref().map(|a| a.name.as_str()),
    );
    let server = server.clone();

    let data = super::cache::get_or_fetch(&cache_key, "Anthropic token", || async move {
        // The Vouch assertion's expires_in is discarded: we cache the provider
        // token (returned below as `expiry`), not the assertion itself, since
        // the assertion is consumed immediately by the next request.
        let (assertion, _expires_in) =
            super::wif::fetch_assertion(&server, audience.as_deref()).await?;
        let body = serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion.expose_secret(),
            "federation_rule_id": fed.federation_rule_id,
            "organization_id": fed.organization_id,
            "service_account_id": fed.service_account_id,
            "workspace_id": fed.workspace_id,
        });
        let (token, expiry) = super::wif::exchange(&endpoint, &body, "Anthropic").await?;
        Ok((
            serde_json::json!({ "access_token": token.expose_secret() }),
            expiry,
        ))
    })
    .await?;

    let token = data
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .context(tr!(
            "err-cached-anthropic-token-is-missing-access-token-field"
        ))?;
    Ok(SecretString::from(token.to_string()))
}
