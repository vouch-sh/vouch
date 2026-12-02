// SPDX-License-Identifier: Apache-2.0 OR MIT
//! AWS credential command.
//!
//! Obtains temporary AWS credentials using Vouch session and STS.

use anyhow::{Context, Result};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use vouch_cli::{tr, tr_args};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::ancestry;
use crate::client::VouchClient;
use crate::config::{AwsIdentityCenter, AwsOrganization, AwsOrgsConfig, Config};
use crate::exit_code::{self, CliError};
use crate::integrations::aws::RoleTarget;
use crate::integrations::aws::account_access_runtime::RuntimeClient;
use crate::integrations::aws::sts::{
    AssumeRoleRequest, StsCredentials, WebIdentityRequest, assume_role,
    assume_role_with_web_identity, parse_role_arn,
};
use crate::integrations::aws::{self, agent_scope, identity_center, sso_portal, sts};
use crate::server_url::ServerUrl;
use vouch_common::agent::{AgentAttribution, AgentEvidence, AgentSessionId};
use vouch_common::http::{self, credential_client};

/// AWS credential process output format.
/// See: https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html
pub(crate) struct CredentialProcessOutput {
    pub(crate) version: u32,
    pub(crate) access_key_id: String,
    pub(crate) secret_access_key: SecretString,
    pub(crate) session_token: SecretString,
    pub(crate) expiration: String,
}

impl CredentialProcessOutput {
    /// Serialize to the JSON format expected by AWS credential_process consumers.
    ///
    /// See: <https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html>
    ///
    /// Field names MUST be PascalCase to match the AWS SDK expectation:
    /// `Version`, `AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`.
    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "Version": self.version,
            "AccessKeyId": self.access_key_id,
            "SecretAccessKey": self.secret_access_key.expose_secret(),
            "SessionToken": self.session_token.expose_secret(),
            "Expiration": self.expiration,
        })
    }
}

impl std::fmt::Debug for CredentialProcessOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialProcessOutput")
            .field("version", &self.version)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("expiration", &self.expiration)
            .finish()
    }
}

/// Response from Vouch OIDC token endpoint.
///
/// Shared by all credential commands that exchange a Vouch session for an
/// AWS OIDC ID token (`aws`, `codeartifact`, `docker`).
#[derive(Deserialize)]
pub(crate) struct OidcTokenResponse {
    pub(crate) id_token: SecretString,
}

impl std::fmt::Debug for OidcTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcTokenResponse")
            .field("id_token", &"[REDACTED]")
            .finish()
    }
}

/// Minimal OIDC ID token claims.
///
/// Only the fields needed by the credential flow are deserialized here.
#[derive(Deserialize)]
struct JwtIdTokenClaims {
    /// OIDC Core Section 2: Subject Identifier (required).
    sub: String,
    /// OIDC standard email claim; set by the Vouch server on AWS tokens.
    #[serde(default)]
    email: Option<String>,
}

/// Extract the `sub` claim from a JWT payload without signature verification.
///
/// The token was just received over TLS from our server, so cryptographic
/// verification is unnecessary. Returns an error if the token is malformed
/// or missing the required `sub` claim — this indicates a server bug.
fn extract_sub_from_jwt(token: &str) -> Result<String> {
    let payload = token
        .split('.')
        .nth(1)
        .context(tr!("err-invalid-jwt-expected-3-dot-separated-parts"))?;
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .context(tr!("err-invalid-jwt-payload-is-not-valid-base64url"))?;
    let claims: JwtIdTokenClaims = serde_json::from_slice(&decoded)
        .context(tr!("err-invalid-jwt-payload-missing-required-sub-claim"))?;
    anyhow::ensure!(!claims.sub.is_empty(), "invalid JWT: 'sub' claim is empty");
    // AWS RoleSessionName: max 64 chars, pattern [\w+=,.@-] (\w is ASCII-only).
    let session: String = claims.sub.chars().take(64).collect();
    anyhow::ensure!(
        session.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ',' | '+' | '=' | '@' | '-')
        }),
        tr!("err-invalid-jwt-rolesessionname-disallowed-chars")
    );
    Ok(session)
}

/// Extract the `email` claim from a JWT payload without signature
/// verification.
///
/// Unlike `sub` (truncated to the 64-char `RoleSessionName` cap), the email
/// is returned untruncated — it is the Identity Store lookup key.
fn extract_email_from_jwt(token: &str) -> Result<String> {
    let payload = token
        .split('.')
        .nth(1)
        .context(tr!("err-invalid-jwt-expected-3-dot-separated-parts"))?;
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .context(tr!("err-invalid-jwt-payload-is-not-valid-base64url"))?;
    let claims: JwtIdTokenClaims = serde_json::from_slice(&decoded)
        .context(tr!("err-invalid-jwt-payload-missing-required-sub-claim"))?;
    let email = claims.email.unwrap_or_default();
    anyhow::ensure!(
        !email.is_empty(),
        "invalid JWT: 'email' claim is missing or empty"
    );
    Ok(email)
}

/// Result of the OIDC → STS credential exchange.
///
/// Provides everything downstream AWS API calls need: an HTTP client,
/// the temporary STS credentials, and the domain suffix for endpoint
/// construction.
pub(crate) struct StsExchangeResult {
    pub(crate) http_client: reqwest::Client,
    pub(crate) credentials: StsCredentials,
    pub(crate) domain_suffix: &'static str,
}

/// Inputs to a single AWS STS credential exchange.
///
/// All fields are borrowed for the duration of the call. `management_role`,
/// when `Some`, triggers role chaining; `agent_source`, when `Some`, applies
/// AI-agent restrictions (`ReadOnlyAccess` session policy and the DPoP
/// source claim the server turns into `vouch:AccessType=ai` /
/// `vouch:Agent=<name>` principal tags). Contains no secrets.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StsRequest<'a> {
    pub(crate) server: &'a ServerUrl,
    pub(crate) role: RoleTarget<'a>,
    pub(crate) region: &'a str,
    pub(crate) management_role: Option<&'a str>,
    pub(crate) agent_source: Option<&'a AgentAttribution>,
}

/// Detect if running inside an AI coding agent by checking environment variables.
///
/// Returns the agent identifier (e.g., "claude-code/2.1.120/agent", "cursor")
/// if detected. These env vars are set by the agent's shell environment and
/// inherited by child processes including `credential_process` invocations.
///
/// `AI_AGENT` (the emerging cross-vendor convention) is forwarded verbatim —
/// agents like Claude Code v2.1.120+ self-identify with a slash-separated
/// `<name>/<version>/<context>` value, which we surface unchanged so the full
/// attribution reaches the AWS `vouch:Agent` session tag.
///
/// Reference implementation:
/// <https://github.com/vercel/vercel/blob/main/packages/detect-agent/src/index.ts>
///
/// Sources:
/// - `AGENT`: <https://github.com/agentsmd/agents.md/issues/136>
/// - `AI_AGENT`: <https://github.com/vercel/vercel/blob/main/packages/detect-agent/src/index.ts>
/// - `CLAUDECODE` / `CLAUDE_CODE`: <https://code.claude.com/docs/en/env-vars>
/// - `CURSOR_TRACE_ID` / `CURSOR_AGENT`: <https://cursor.com/docs/agent/tools/terminal>
/// - `GEMINI_CLI`: <https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/services/shellExecutionService.ts#L56>
/// - `CODEX_SANDBOX` / `CODEX_THREAD_ID`: <https://github.com/openai/codex/blob/main/codex-rs/core/src/spawn.rs#L25>
/// - `AMP_THREAD_ID`: <https://awsteele.com/blog/2026/12/01/agent-attribution-via-trusted-identity-propagation.html>
/// - `COPILOT_MODEL`: <https://github.com/microsoft/vscode/issues/265446>
/// - `AUGMENT_AGENT`: <https://docs.augmentcode.com/cli/reference>
/// - `ANTIGRAVITY_AGENT`: <https://github.com/vercel/vercel/blob/main/packages/detect-agent/src/index.ts>
/// - `OPENCODE_CLIENT`: <https://github.com/vercel/vercel/blob/main/packages/detect-agent/src/index.ts>
/// - `CLINE_ACTIVE`: <https://github.com/cline/cline/discussions/5366>
///
/// Detection also walks this process's ancestors for an agent CLI binary, so
/// an agent that starts a tool with a scrubbed environment is still caught.
/// The result says which signal fired ([`AgentEvidence`]) and carries the
/// agent's own session ID when it exports one. Both are best-effort: an agent
/// can still forge or hide them, so they serve attribution, not authorization.
pub(crate) fn detect_agent_source() -> Option<AgentAttribution> {
    detect_agent_from(|k| std::env::var(k).ok(), &ancestry::process_ancestry())
}

/// Agent CLI binaries recognized among this process's ancestors, by file
/// name, and the agent name each maps to. IDEs (Cursor, VS Code) are left
/// out: a person types into their integrated terminals too.
const ANCESTOR_AGENTS: &[(&str, &str)] = &[
    ("claude", "claude-code"),
    ("codex", "codex"),
    ("amp", "amp"),
    ("gemini", "gemini"),
    ("opencode", "opencode"),
    ("goose", "goose"),
];

/// Combine the environment and process-ancestry signals into one attribution.
fn detect_agent_from<F>(get: F, ancestors: &[String]) -> Option<AgentAttribution>
where
    F: Fn(&str) -> Option<String>,
{
    let from_process = ancestors.iter().find_map(|command| {
        // Windows reports `claude.exe`; macOS may report a full path.
        let file_name = command
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(command)
            .to_ascii_lowercase();
        let stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
        ANCESTOR_AGENTS
            .iter()
            .find(|(binary, _)| *binary == stem)
            .map(|(_, agent)| *agent)
    });
    let (name, evidence) = match (detect_agent_source_from(&get), from_process) {
        (Some(name), Some(process))
            if agent_family(&name).is_some() && agent_family(&name) == agent_family(process) =>
        {
            (name, AgentEvidence::EnvAndProcess)
        }
        (Some(name), Some(_) | None) => (name, AgentEvidence::Env),
        (None, Some(process)) => (process.to_string(), AgentEvidence::Process),
        (None, None) => return None,
    };
    let session = agent_session_id(&name, &get);
    Some(AgentAttribution {
        name,
        session,
        evidence,
    })
}

/// The agent family a detected name belongs to. `AI_AGENT` is forwarded
/// verbatim (`claude-code/2.1.120/agent`, `claude-code_2-1-332_agent`), so
/// families match on the leading name.
fn agent_family(name: &str) -> Option<&'static str> {
    ["claude-code", "codex", "amp", "gemini", "opencode", "goose"]
        .into_iter()
        .find(|family| name.starts_with(family))
}

/// The detected agent's own session ID, read only from that agent's
/// variable, so a nested agent's ID is never borrowed. An ID that STS or
/// trusted identity propagation would refuse is dropped rather than sent.
///
/// - `CLAUDE_CODE_SESSION_ID`: "Set automatically to the current session ID
///   in Bash and PowerShell tool subprocesses" (<https://code.claude.com/docs/en/env-vars>)
/// - `CODEX_THREAD_ID`: <https://github.com/openai/codex/blob/main/codex-rs/core/src/spawn.rs#L25>
/// - `AMP_THREAD_ID`: <https://awsteele.com/blog/2026/12/01/agent-attribution-via-trusted-identity-propagation.html>
fn agent_session_id<F>(name: &str, get: F) -> Option<AgentSessionId>
where
    F: Fn(&str) -> Option<String>,
{
    let var = match agent_family(name)? {
        "claude-code" => "CLAUDE_CODE_SESSION_ID",
        "codex" => "CODEX_THREAD_ID",
        "amp" => "AMP_THREAD_ID",
        _ => return None,
    };
    AgentSessionId::parse(&get(var)?).ok()
}

/// Build the cache key for AWS STS credentials.
///
/// The agent attribution ([`AgentAttribution::cache_discriminator`]) is
/// folded into the key so that agent and non-agent invocations, different
/// agents, and different sessions of one agent never share a cached entry —
/// they receive credentials with different session policies and principal
/// tags. See issue #398.
fn build_cache_key(role_arn: &str, mgmt: Option<&str>, agent: Option<&str>) -> String {
    let suffix = match agent {
        Some(src) => format!(":agent:{src}"),
        None => String::new(),
    };
    match mgmt {
        Some(mgmt_role) => format!("aws:chain:{mgmt_role}:{role_arn}{suffix}"),
        None => format!("aws:{role_arn}{suffix}"),
    }
}

/// Inner implementation of [`detect_agent_source`] parameterised over the env
/// lookup, so unit tests can exercise the matrix without mutating the real
/// process environment (which is `unsafe` under edition 2024).
fn detect_agent_source_from<F>(get: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    // Emerging standard: https://github.com/agentsmd/agents.md/issues/136
    // An empty value falls through to the vendor-specific checks below,
    // matching `AI_AGENT`'s behavior so a stray empty `AGENT` doesn't
    // suppress a real signal (e.g. `CLAUDECODE=1`).
    if let Some(val) = get("AGENT")
        && !val.is_empty()
    {
        return Some(match val.as_str() {
            "amp" => "amp".to_string(),
            "goose" => "goose".to_string(),
            _ => "agent".to_string(),
        });
    }
    // Generic agent identifier (Vercel/Claude Code convention). Forwarded
    // verbatim so callers see the agent's self-reported identity (e.g.
    // "claude-code/2.1.120/agent"). An empty value falls through to the
    // vendor-specific checks below.
    if let Some(val) = get("AI_AGENT")
        && !val.is_empty()
    {
        return Some(val);
    }
    // Claude Code: https://code.claude.com/docs/en/env-vars
    if get("CLAUDECODE").is_some() || get("CLAUDE_CODE").is_some() {
        return Some("claude-code".to_string());
    }
    // Cursor: https://cursor.com/docs/agent/tools/terminal
    if get("CURSOR_TRACE_ID").is_some() || get("CURSOR_AGENT").is_some() {
        return Some("cursor".to_string());
    }
    // Gemini CLI: https://github.com/google-gemini/gemini-cli
    if get("GEMINI_CLI").is_some() {
        return Some("gemini".to_string());
    }
    // OpenAI Codex: https://github.com/openai/codex
    if get("CODEX_SANDBOX").is_some() || get("CODEX_THREAD_ID").is_some() {
        return Some("codex".to_string());
    }
    // Amp exports its thread ID to the commands it runs:
    // https://awsteele.com/blog/2026/12/01/agent-attribution-via-trusted-identity-propagation.html
    if get("AMP_THREAD_ID").is_some() {
        return Some("amp".to_string());
    }
    // GitHub Copilot: https://github.com/microsoft/vscode/issues/265446
    if get("COPILOT_MODEL").is_some() {
        return Some("copilot".to_string());
    }
    // Augment: https://docs.augmentcode.com/cli/reference
    if get("AUGMENT_AGENT").is_some() {
        return Some("augment".to_string());
    }
    // Antigravity
    if get("ANTIGRAVITY_AGENT").is_some() {
        return Some("antigravity".to_string());
    }
    // OpenCode
    if get("OPENCODE_CLIENT").is_some() {
        return Some("opencode".to_string());
    }
    // Cline: https://github.com/cline/cline/discussions/5366
    if get("CLINE_ACTIVE").is_some() {
        return Some("cline".to_string());
    }
    None
}

/// role ARN validation → `AssumeRoleWithWebIdentity`.
///
/// When `management_role` is `Some` and differs from `role_arn`, chains
/// through the management role: `AssumeRoleWithWebIdentity` into the
/// management role, then `AssumeRole` into the target.
///
/// External callers (EKS, RDS, etc.) pass `None` — the management role
/// is resolved internally from vouch config and `role.via`, so they get
/// chaining for free. `get_aws_credentials` pre-resolves it to avoid a
/// double config load.
///
/// When running inside an AI coding agent (detected via environment
/// variables like `CLAUDECODE`, `CURSOR_AGENT`, etc.), automatically
/// attaches `ReadOnlyAccess` session policy and sets a DPoP source
/// claim for CloudTrail attribution.
pub(crate) async fn exchange_for_sts_credentials(req: StsRequest<'_>) -> Result<StsExchangeResult> {
    let StsRequest {
        server,
        role: RoleTarget { arn: role_arn, via },
        region,
        management_role,
        agent_source,
    } = req;

    // If caller didn't pre-resolve, resolve now from config. External callers
    // (eks, rds, etc.) pass None; `resolve_management_role_for` applies the
    // chain-if-different-role test so they get chaining for free.
    let resolved;
    let mgmt = match management_role {
        Some(m) => Some(m),
        None => {
            resolved = Config::load()
                .ok()
                .map(|c| resolve_management_role_for(&c, role_arn, via))
                .transpose()?
                .flatten();
            resolved.as_deref()
        }
    };

    let arn = parse_role_arn(role_arn)?;
    let domain_suffix = arn.partition.dns_suffix();

    // Apply AI-agent restrictions when the caller detected an agent context.
    // Detection must happen at the caller — and, for cached callers, before
    // the cache lookup — otherwise a cache hit would silently return
    // credentials minted in the wrong context (issue #398).
    let policies = agent_session_policies(agent_source.map(|a| a.name.as_str()));

    let (chain_role, pin_role) = select_chain_and_pin(role_arn, mgmt);

    let (http_client, id_token_secret, session) =
        fetch_aws_oidc_token(server, agent_source, Some(pin_role)).await?;
    let id_token = id_token_secret.expose_secret();

    // Session tags travel inside the JWT (server-side `https://aws.amazon.com/tags`
    // claim); AWS extracts them during AssumeRoleWithWebIdentity and logs them as
    // principalTags, so they must NOT also be passed as STS API parameters.

    if let Some(mgmt_role_arn) = chain_role {
        // Chain through the management role, then assume the target role.
        let credentials = assume_role_via_management_chain(ChainInputs {
            http_client: &http_client,
            id_token,
            session: &session,
            role_arn,
            mgmt_role_arn,
            region,
            policies: &policies,
        })
        .await?;

        return Ok(StsExchangeResult {
            http_client,
            credentials,
            domain_suffix,
        });
    }

    // Direct AssumeRoleWithWebIdentity (no chaining needed)
    let credentials = assume_role_with_web_identity(WebIdentityRequest {
        http_client: &http_client,
        role_arn,
        role_session_name: &session,
        web_identity_token: id_token,
        region,
        domain_suffix,
        session_policy_names: policies.session_policy_names,
        session_policy: None,
    })
    .await
    .context(tr!("err-failed-assume-aws-role"))?;

    Ok(StsExchangeResult {
        http_client,
        credentials,
        domain_suffix,
    })
}

/// Fetch a fresh OIDC ID token from the Vouch server and derive the STS
/// role-session name from its `sub` claim.
///
/// When `agent_source` is set, the DPoP source claim is attached so the server
/// embeds the AI-agent session tags. When `pin_role` is set, the server pins
/// the token to that role via the `https://aws.amazon.com/roles` claim and
/// STS rejects it for any other role — pass the exact ARN the subsequent
/// `AssumeRoleWithWebIdentity` call will use. Returns the HTTP client used
/// for the subsequent STS calls, the ID token, and the session name.
async fn fetch_aws_oidc_token(
    server: &ServerUrl,
    agent_source: Option<&AgentAttribution>,
    pin_role: Option<&str>,
) -> Result<(reqwest::Client, SecretString, String)> {
    let mut client = VouchClient::new(server).await?;

    // Set the DPoP source claim for agent attribution. The proof's signature
    // covers the claim in transit; the value itself is this client's assertion.
    // Server extracts this to add AI-specific session tags to the JWT.
    if let Some(source) = agent_source {
        tracing::info!(
            agent = %source.name,
            evidence = source.evidence.as_str(),
            "AI agent detected, applying ReadOnlyAccess session policy"
        );
        client.set_dpop_source(source);
    }

    let path = aws_token_path(pin_role)?;
    let token_response: OidcTokenResponse = client
        .get_authenticated(&path)
        .await
        .context(tr!("err-failed-get-oidc-token-from-vouch-server"))?;

    let http_client = http::credential_client(&format!("vouch-cli/{}", env!("CARGO_PKG_VERSION")))
        .context(tr!("err-failed-create-http-client"))?;

    let session = extract_sub_from_jwt(token_response.id_token.expose_secret())
        .context(tr!("err-server-returned-invalid-oidc-token"))?;

    Ok((http_client, token_response.id_token, session))
}

/// Decide role chaining and token pinning in one place, before the token is
/// fetched.
///
/// Returns `(chain_role, pin_role)`: `chain_role` is the management role to
/// hop through when it is configured and differs from the target, and
/// `pin_role` is the exact role the `AssumeRoleWithWebIdentity` call will
/// use — the management role when chaining, the target role otherwise. The
/// OIDC token must be pinned to `pin_role`; the second SigV4 `AssumeRole`
/// hop of a chain is not constrained by the roles claim.
fn select_chain_and_pin<'a>(
    role_arn: &'a str,
    mgmt: Option<&'a str>,
) -> (Option<&'a str>, &'a str) {
    let chain_role = mgmt.filter(|m| *m != role_arn);
    (chain_role, chain_role.unwrap_or(role_arn))
}

/// Build the AWS token endpoint path, appending `?role_arn=` when pinning.
///
/// The ARN is percent-encoded (it contains `:` and `/`); the HTTP message
/// signature covers `@query`, so the pin is tamperproof in transit.
fn aws_token_path(pin_role: Option<&str>) -> Result<String> {
    const TOKEN_PATH: &str = "/v1/credentials/aws/token";
    match pin_role {
        Some(role) => {
            let query = serde_urlencoded::to_string([("role_arn", role)])
                .context(tr!("err-failed-encode-role-arn-query-parameter"))?;
            Ok(format!("{TOKEN_PATH}?{query}"))
        }
        None => Ok(TOKEN_PATH.to_string()),
    }
}

/// Borrowed inputs to the two-hop management-role chain.
struct ChainInputs<'a> {
    http_client: &'a reqwest::Client,
    id_token: &'a str,
    session: &'a str,
    role_arn: &'a str,
    mgmt_role_arn: &'a str,
    region: &'a str,
    policies: &'a AgentSessionPolicies,
}

/// Assume the target role by chaining through a management role:
/// `AssumeRoleWithWebIdentity` into the management role (with an inline
/// STS-only policy when agent-restricted), then `AssumeRole` into the target.
async fn assume_role_via_management_chain(input: ChainInputs<'_>) -> Result<StsCredentials> {
    let mgmt_arn = parse_role_arn(input.mgmt_role_arn)?;
    let mgmt_domain_suffix = mgmt_arn.partition.dns_suffix();

    let mgmt_credentials = assume_role_with_web_identity(WebIdentityRequest {
        http_client: input.http_client,
        role_arn: input.mgmt_role_arn,
        role_session_name: input.session,
        web_identity_token: input.id_token,
        region: input.region,
        domain_suffix: mgmt_domain_suffix,
        session_policy_names: &[],
        session_policy: input.policies.mgmt_hop_policy.as_ref(),
    })
    .await
    .context(tr!("err-failed-assume-management-role"))?;

    let target = assume_role(AssumeRoleRequest {
        http_client: input.http_client,
        role_arn: input.role_arn,
        role_session_name: input.session,
        region: input.region,
        source_creds: &mgmt_credentials,
        session_policy_names: input.policies.session_policy_names,
        session_policy: None,
        // Plumbed but not yet fed: populating it requires a CreateTokenWithIAM
        // call on this path, which is deferred (#623).
        identity_context: None,
        duration_seconds: 3600,
    })
    .await;

    // Only this hop routes through the SigV4 sender, so an AWS-side access
    // denial here can only mean the target role rejected the management
    // role — print the exact trust statement to add.
    match target {
        Ok(credentials) => Ok(credentials),
        Err(err) if exit_code::aws_access_denied(&err) => {
            let statement = chained_role_trust_statement(
                input.mgmt_role_arn,
                &source_identity_pattern(input.session),
            );
            let policy = management_role_policy_statement(input.role_arn);
            Err(err.context(tr_args!(
                "aws-err-target-role-trust-missing",
                role_arn = input.role_arn,
                management_role = input.mgmt_role_arn,
                statement = statement.as_str(),
                policy = policy.as_str()
            )))
        }
        Err(err) => Err(err.context(tr!("err-failed-assume-target-role-via-chaining"))),
    }
}

/// The `aws:SourceIdentity` pattern for a chained target role's trust
/// condition, derived from the session name (the user's email `sub`).
///
/// Falls back to a fail-closed placeholder the admin must edit when the
/// session is not email-shaped (the `sub` is capped at 64 chars, so a very
/// long email could also land here with a truncated domain — the printed
/// statement is remediation text, not applied policy).
pub(crate) fn source_identity_pattern(session: &str) -> String {
    // At the 64-char RoleSessionName cap the domain may be cut mid-way; a
    // derived pattern like `*@exampl` would look plausible but be wrong.
    // Fail closed with the obviously-editable placeholder instead.
    if session.chars().count() >= 64 {
        return "*@YOUR-EMAIL-DOMAIN".to_string();
    }
    match session.split_once('@') {
        Some((_, domain)) if !domain.is_empty() => format!("*@{domain}"),
        Some(_) | None => "*@YOUR-EMAIL-DOMAIN".to_string(),
    }
}

/// The trust-policy statement a chained target role needs so the management
/// role can assume it.
///
/// Gates on `aws:SourceIdentity` so the statement never grants broader
/// access than Vouch's own member-role baseline — without it, anyone able
/// to assume the shared management role could pivot into the target role.
/// Deliberately excludes `sts:RoleAuthorizedByIdp` — that condition key is
/// defined only for `AssumeRoleWithWebIdentity` and can never match on a
/// plain `AssumeRole` hop.
pub(crate) fn chained_role_trust_statement(
    management_role_arn: &str,
    source_identity: &str,
) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "Effect": "Allow",
        "Principal": { "AWS": management_role_arn },
        "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
        "Condition": {
            "StringLike": { "aws:SourceIdentity": source_identity }
        }
    }))
    .unwrap_or_default()
}

/// The identity-policy statement the management role needs so it can
/// perform the chained hop into the target role.
///
/// The action triple matches the trust statement (and the agent-restricted
/// session policy): the chained `AssumeRole` propagates the session's
/// source identity, so `sts:SetSourceIdentity` and `sts:TagSession` are
/// exercised alongside `sts:AssumeRole`.
pub(crate) fn management_role_policy_statement(target_role_arn: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "Effect": "Allow",
        "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
        "Resource": target_role_arn
    }))
    .unwrap_or_default()
}

/// Session policies applied to STS calls, restricted when an AI coding
/// agent context is detected.
struct AgentSessionPolicies {
    /// Managed policy names attached to the issued credentials.
    session_policy_names: &'static [&'static str],
    /// Inline policy for the management-role hop, restricting it to only
    /// the STS actions needed for role chaining.
    mgmt_hop_policy: Option<serde_json::Value>,
}

/// Build the session policies for an exchange: unrestricted normally,
/// ReadOnlyAccess plus an STS-only management-hop policy when an AI agent
/// is detected.
///
/// The management-hop policy allows `sts:SetContext` because, when the
/// customer's IAM OIDC provider has trusted identity propagation enabled,
/// the chained `AssumeRole` carries the session's identity context and STS
/// refuses it unless the session policy allows that action.
fn agent_session_policies(agent_source: Option<&str>) -> AgentSessionPolicies {
    if agent_source.is_none() {
        return AgentSessionPolicies {
            session_policy_names: &[],
            mgmt_hop_policy: None,
        };
    }
    AgentSessionPolicies {
        session_policy_names: &["ReadOnlyAccess"],
        mgmt_hop_policy: Some(serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": [
                    "sts:AssumeRole",
                    "sts:TagSession",
                    "sts:SetSourceIdentity",
                    "sts:SetContext"
                ],
                "Resource": "*"
            }]
        })),
    }
}

/// Decide whether to chain through a management role for a target.
///
/// Returns `Some(management_role)` when the management role differs from the
/// target (same full-ARN comparison as the existing `mgmt.filter(|m| m != role_arn)`
/// at `exchange_for_sts_credentials`), or `None` for a direct assumption.
fn chain_if_different_role(org: &AwsOrganization, target_role_arn: &str) -> Option<String> {
    (org.management_role != target_role_arn).then(|| org.management_role.clone())
}

/// Extract the AWS account ID segment from a role ARN.
///
/// Role ARNs have the form `arn:partition:iam::ACCOUNT:role/NAME`.
/// Returns `None` for any ARN that doesn't have a non-empty account field.
fn extract_account_from_arn(arn: &str) -> Option<&str> {
    arn.split(':').nth(4).filter(|s| !s.is_empty())
}

/// Resolve the management role ARN to chain through for a given target role.
///
/// - No organizations configured → `None` (direct `AssumeRoleWithWebIdentity`).
/// - One organization → use `chain_if_different_role` to decide.
/// - `via` supplied → match the org whose `management_role` equals the given full ARN
///   exactly; error if no match.
/// - Multiple orgs, no `via` → disambiguate by account ID: if the target role's
///   account matches exactly one org's management-role account, use that org.
///   Zero matches → `aws-err-no-org-covers-account`; multiple matches →
///   `aws-err-via-ambiguous`.
///
/// Returns `Err` if `via` matches no org, if no configured org covers the target
/// account, or if multiple orgs match the target account (true ambiguity).
pub(crate) fn resolve_management_role_for(
    vouch_config: &Config,
    target_role_arn: &str,
    via: Option<&str>,
) -> Result<Option<String>> {
    let aws_cfg = match vouch_config.aws() {
        Some(cfg) if !cfg.organizations.is_empty() => cfg,
        _ => return Ok(None),
    };

    if let Some(via_role) = via {
        // Explicit --via: must match an org by its full management-role ARN.
        let org = aws_cfg
            .organizations
            .iter()
            .find(|o| o.management_role == via_role)
            .ok_or_else(|| {
                CliError::ConfigError(tr_args!(
                    "aws-err-via-not-found",
                    management_role = via_role.to_string()
                ))
            })?;
        return Ok(chain_if_different_role(org, target_role_arn));
    }

    // Single org: chain only when the management role differs from the target.
    if aws_cfg.organizations.len() == 1 {
        return Ok(aws_cfg
            .organizations
            .first()
            .and_then(|o| chain_if_different_role(o, target_role_arn)));
    }

    // Multiple orgs, no --via: disambiguate by matching the target account ID to
    // an org's management-role account. If exactly one org matches, use it.
    // Never silently pick an arbitrary org — wrong account is a silent security bug.
    let target_account = extract_account_from_arn(target_role_arn);
    if let Some(acct) = target_account {
        let matches: Vec<_> = aws_cfg
            .organizations
            .iter()
            .filter(|o| extract_account_from_arn(&o.management_role) == Some(acct))
            .collect();
        match matches.len() {
            1 => {
                return Ok(matches
                    .first()
                    .and_then(|o| chain_if_different_role(o, target_role_arn)));
            }
            0 => {
                // No org's management account matches the target account. The
                // target may be a member account reachable by chaining through a
                // configured org (--via), or an account no org covers (setup aws) —
                // config doesn't record member accounts, so the message offers both.
                return Err(CliError::ConfigError(tr_args!(
                    "aws-err-no-org-covers-account",
                    account = acct.to_string()
                ))
                .into());
            }
            _ => {
                return Err(CliError::ConfigError(tr!("aws-err-via-ambiguous")).into());
            }
        }
    }
    Err(CliError::ConfigError(tr!("aws-err-via-ambiguous")).into())
}

/// Resolve the Identity Center instance config for credential issuance.
///
/// Returns the owning `AwsOrganization` alongside the `AwsIdentityCenter` so
/// callers always derive the management role from the same org as the IdC
/// instance, preventing cross-org mismatches.
///
/// - `idc_application_arn` provided → match by ARN (`None` if not found).
/// - Single org → use its IdC if present, `None` if absent.
/// - Multiple orgs, exactly one has IdC → use it (unambiguous).
/// - Multiple orgs, more than one has IdC, no hint → `Err(aws-err-idc-ambiguous)`.
/// - No org has IdC → `Ok(None)`.
pub(crate) fn resolve_identity_center<'a>(
    aws_cfg: &'a AwsOrgsConfig,
    idc_application_arn: Option<&str>,
) -> Result<Option<(&'a AwsOrganization, &'a AwsIdentityCenter)>> {
    if let Some(arn) = idc_application_arn {
        return Ok(aws_cfg.organizations.iter().find_map(|o| {
            o.identity_center
                .as_ref()
                .filter(|idc| idc.application_arn == arn)
                .map(|idc| (o, idc))
        }));
    }
    // Single org: use its IdC if present.
    if aws_cfg.organizations.len() == 1 {
        return Ok(aws_cfg
            .organizations
            .first()
            .and_then(|o| o.identity_center.as_ref().map(|idc| (o, idc))));
    }
    // Multiple orgs, no hint: error if more than one has IdC (ambiguous).
    // If exactly one has IdC it is unambiguous; if none have it, return None.
    let idc_count = aws_cfg
        .organizations
        .iter()
        .filter(|o| o.identity_center.is_some())
        .count();
    if idc_count > 1 {
        return Err(CliError::ConfigError(tr!("aws-err-idc-ambiguous")).into());
    }
    Ok(aws_cfg
        .organizations
        .iter()
        .find_map(|o| o.identity_center.as_ref().map(|idc| (o, idc))))
}

/// A management-role session produced by the web-identity hop.
///
/// Carries everything downstream admin-plane calls need: the STS
/// credentials, the RS256 token that authorized them, and the user's
/// verified email from that token.
pub(crate) struct ManagementRoleSession {
    /// STS credentials for the management role (full, unrestricted).
    pub(crate) credentials: StsCredentials,
    /// RS256 token pinned to the management role; doubles as the
    /// `CreateTokenWithIAM` jwt-bearer assertion.
    pub(crate) id_token: SecretString,
    /// The token's `sub` claim — the `RoleSessionName` used on both chain
    /// hops, so downstream probes appear in CloudTrail under the same
    /// session identity as real vends.
    pub(crate) role_session_name: String,
    /// The token's `email` claim — the Identity Store lookup key.
    /// `None` when the server did not include an email claim.
    pub(crate) user_email: Option<String>,
}

/// Assume the org's management role with full (unrestricted) credentials
/// via `AssumeRoleWithWebIdentity`.
///
/// `agent_source` is sent as the DPoP source claim, so an agent's session
/// carries the `vouch:AccessType=ai` / `vouch:Agent` tags. Only
/// [`vend_permission_set_credentials`], which narrows what it vends, passes
/// one. With `None` the session is handed back unrestricted, for admin-plane
/// discovery and account access manager, so an AI agent is refused.
pub(crate) async fn assume_management_role(
    http_client: &reqwest::Client,
    server: &ServerUrl,
    management_role: &str,
    agent_source: Option<&AgentAttribution>,
) -> Result<ManagementRoleSession> {
    if agent_source.is_none() && detect_agent_source().is_some() {
        return Err(CliError::ConfigError(tr!("aws-err-agent-admin-unsupported")).into());
    }

    let region = aws::resolve_region_with_fallback(management_role)?;
    let mgmt_arn = sts::parse_role_arn(management_role)?;
    let domain_suffix = mgmt_arn.partition.dns_suffix();

    // Pinned to the management role — the role this token's
    // AssumeRoleWithWebIdentity hop assumes, so IdC management roles can
    // require `sts:RoleAuthorizedByIdp` like any other web-identity role.
    // The same token is also the jwt-bearer assertion for CreateTokenWithIAM;
    // AWS does not document how that operation treats the roles claim, but it
    // already accepts this token carrying the other AWS-namespaced claims it
    // does not consume (tags, source_identity) — observed behavior is that
    // unrecognized claims are ignored.
    let mut client = VouchClient::new(server).await?;
    if let Some(source) = agent_source {
        client.set_dpop_source(source);
    }
    let token_response: OidcTokenResponse = client
        .get_authenticated(&aws_token_path(Some(management_role))?)
        .await
        .context(tr!("err-failed-get-oidc-token-management-role"))?;
    let id_token = token_response.id_token;
    let session = extract_sub_from_jwt(id_token.expose_secret())
        .context(tr!("err-server-returned-invalid-oidc-token"))?;
    // Email is only needed by entitlement discovery; its absence must not
    // break the credential paths, so it degrades to None here and the
    // discovery pass reports it.
    let user_email = extract_email_from_jwt(id_token.expose_secret()).ok();

    let credentials = assume_role_with_web_identity(WebIdentityRequest {
        http_client,
        role_arn: management_role,
        role_session_name: &session,
        web_identity_token: id_token.expose_secret(),
        region: &region,
        domain_suffix,
        session_policy_names: &[],
        session_policy: None,
    })
    .await
    .context(tr!("err-failed-assume-management-role-idc-exchange"))?;

    Ok(ManagementRoleSession {
        credentials,
        id_token,
        role_session_name: session,
        user_email,
    })
}

/// Exchange a management-role session's RS256 token (the TTI assertion) for
/// an IdC access token via `CreateTokenWithIAM`.
///
/// The identity context in the exchange is not needed on this path —
/// `GetRoleCredentials` mints permission-set credentials with the identity
/// context already embedded.
pub(crate) async fn exchange_idc_access_token(
    http_client: &reqwest::Client,
    idc: &AwsIdentityCenter,
    session: &ManagementRoleSession,
) -> Result<SecretString> {
    let exchange = identity_center::create_token_with_iam(
        http_client,
        &idc.region,
        &idc.application_arn,
        session.id_token.expose_secret(),
        &session.credentials,
    )
    .await?;
    Ok(exchange.access_token)
}

/// Obtain an IAM Identity Center access token via the trusted-token-issuer
/// (TTI) exchange.
///
/// Private to [`vend_permission_set_credentials`], so an agent's token never
/// leaves without its credentials being narrowed.
async fn obtain_identity_center_token(
    http_client: &reqwest::Client,
    server: &ServerUrl,
    management_role: &str,
    idc: &AwsIdentityCenter,
    agent_source: Option<&AgentAttribution>,
) -> Result<secrecy::SecretString> {
    let session =
        assume_management_role(http_client, server, management_role, agent_source).await?;
    exchange_idc_access_token(http_client, idc, &session).await
}

/// Vend Identity Center permission-set credentials, narrowed to the agent
/// read-only policy when `agent_source` is set.
///
/// Called by `credential aws --account/--permission-set` and `aws console`
/// (IdC path). `GetRoleCredentials` takes no session policy, so an agent's
/// credentials are restricted afterwards with `GetScopedCredentials`. If
/// that fails the agent gets an error, never the full permission-set
/// credentials.
pub(crate) async fn vend_permission_set_credentials(
    http_client: &reqwest::Client,
    server: &ServerUrl,
    management_role: &str,
    idc: &AwsIdentityCenter,
    account_id: &str,
    permission_set: &str,
    agent_source: Option<&AgentAttribution>,
) -> Result<StsCredentials> {
    let idc_token =
        obtain_identity_center_token(http_client, server, management_role, idc, agent_source)
            .await?;
    let creds = sso_portal::get_role_credentials(
        http_client,
        &idc.region,
        &idc_token,
        account_id,
        permission_set,
    )
    .await?;
    match agent_source {
        Some(source) => {
            agent_scope::scope_credentials_for_agent(http_client, &idc.region, &creds, &source.name)
                .await
        }
        None => Ok(creds),
    }
}

/// Build the cache key for Identity Center permission-set credentials.
///
/// The agent attribution ([`AgentAttribution::cache_discriminator`]) is
/// folded in for the same reason as in [`build_cache_key`]: an agent's entry
/// holds narrowed credentials and a person's holds full ones, so the two must
/// never share an entry (#398), nor may two agent sessions.
fn build_idc_cache_key(
    application_arn: &str,
    account_id: &str,
    permission_set: &str,
    agent: Option<&str>,
) -> String {
    let suffix = match agent {
        Some(src) => format!(":agent:{src}"),
        None => String::new(),
    };
    format!("aws:idc:{application_arn}:{account_id}:{permission_set}{suffix}")
}

/// Get cached Identity Center credentials, fetching fresh ones if needed.
pub(crate) async fn get_idc_credentials(
    server: &ServerUrl,
    account_id: &str,
    permission_set: &str,
    idc_application_arn: Option<&str>,
    via: Option<&str>,
) -> Result<serde_json::Value> {
    // Detected before the cache lookup; see `build_idc_cache_key`.
    let agent_source = detect_agent_source();

    let vouch_config = Config::load()?;
    let aws_cfg = vouch_config
        .aws()
        .ok_or_else(|| CliError::ConfigError(tr!("aws-err-idc-not-configured")))?;

    // `resolve_identity_center` returns the owning org+idc pair so the
    // management role always comes from the same org as the IdC instance.
    let (org, idc) = resolve_identity_center(aws_cfg, idc_application_arn)?
        .ok_or_else(|| CliError::ConfigError(tr!("aws-err-idc-not-configured")))?;

    // If --via is supplied it must match the owning org's management role;
    // cross-org pairings are rejected.
    if let Some(via_role) = via
        && via_role != org.management_role
    {
        return Err(CliError::ConfigError(tr_args!(
            "aws-err-via-not-found",
            management_role = via_role.to_string()
        ))
        .into());
    }
    let management_role = org.management_role.clone();

    let idc = idc.clone();
    let agent_key = agent_source
        .as_ref()
        .map(AgentAttribution::cache_discriminator);
    let cache_key = build_idc_cache_key(
        &idc.application_arn,
        account_id,
        permission_set,
        agent_key.as_deref(),
    );
    let account_id = account_id.to_string();
    let permission_set = permission_set.to_string();

    super::cache::get_or_fetch(&cache_key, "IdC credentials", || async move {
        let http_client = credential_client(&format!("vouch-cli/{}", env!("CARGO_PKG_VERSION")))
            .context(tr!("err-failed-create-http-client"))?;

        let creds = vend_permission_set_credentials(
            &http_client,
            server,
            &management_role,
            &idc,
            &account_id,
            &permission_set,
            agent_source.as_ref(),
        )
        .await?;

        let expiration = creds.expiration.to_string();
        let output = CredentialProcessOutput {
            version: 1,
            access_key_id: creds.access_key_id,
            secret_access_key: creds.secret_access_key,
            session_token: creds.session_token,
            expiration,
        };
        let expires_at = output.expiration.clone();
        Ok((output.to_json(), expires_at))
    })
    .await
}

/// The Identity Center instance whose account access manager tenant should
/// be tried first for roles chained through `management_role`: the one
/// configured on that management role's org, when discovery saved a tenant
/// for it.
///
/// Always `None` for a detected AI agent (`agent_source`): the account
/// access runtime API takes no session policy, so its credentials cannot be
/// downscoped, and agents stay on the role chain where `ReadOnlyAccess`
/// applies.
pub(crate) fn account_access_identity_center<'a>(
    vouch_config: &'a Config,
    management_role: &str,
    agent_source: Option<&str>,
) -> Option<&'a AwsIdentityCenter> {
    if agent_source.is_some() {
        return None;
    }
    vouch_config
        .aws()?
        .organizations
        .iter()
        .find(|org| org.management_role == management_role)?
        .identity_center
        .as_ref()
        .filter(|idc| idc.account_access_tenant_id.is_some())
}

/// Try to vend `role_arn` through account access manager before the role
/// chain, for an `idc` chosen by [`account_access_identity_center`] (which
/// excludes AI agents).
///
/// Uses the account access runtime API with the Identity Center token from
/// the TTI exchange; the role session is named after the token's `sub`, as
/// on the chain path, so CloudTrail shows one session identity per person.
///
/// Returns `None`, meaning "use the role chain", on any failure: a role the
/// user is not entitled to, a trust policy without the account access
/// manager statement, or an application without the `account_access`
/// scopes. The failure is debug-logged; the chain's own error is the one
/// the user sees if it fails too.
pub(crate) async fn try_account_access_credentials(
    http_client: &reqwest::Client,
    server: &ServerUrl,
    management_role: &str,
    idc: &AwsIdentityCenter,
    role_arn: &str,
) -> Option<StsCredentials> {
    let tenant_id = idc.account_access_tenant_id.as_deref()?;
    let attempt = async {
        let session = assume_management_role(http_client, server, management_role, None).await?;
        let idc_token = exchange_idc_access_token(http_client, idc, &session).await?;
        RuntimeClient::new(
            http_client.clone(),
            &idc.region,
            tenant_id.to_string(),
            idc_token,
        )?
        .get_role_credentials(role_arn, &session.role_session_name)
        .await
    };
    match attempt.await {
        Ok(creds) => {
            tracing::debug!("account access manager vended {role_arn}");
            Some(creds)
        }
        Err(err) => {
            tracing::debug!(
                "account access manager did not vend {role_arn}; using the role chain: {err:#}"
            );
            None
        }
    }
}

/// Get cached AWS credentials, fetching fresh ones if needed.
///
/// Shared entry point for `vouch credential aws --role`, `vouch credential
/// codecommit`, and `vouch exec`. Resolves the management role once
/// and uses it for both the cache key and credential exchange.
pub(crate) async fn get_aws_credentials(
    server: &ServerUrl,
    role: RoleTarget<'_>,
) -> Result<serde_json::Value> {
    let vouch_config = Config::load()?;
    let management_role = resolve_management_role_for(&vouch_config, role.arn, role.via)?;

    // Detect agent context BEFORE the cache lookup. Folding the source into
    // the cache key ensures agent and non-agent invocations never share a
    // cached entry, which would otherwise hand the agent credentials minted
    // without ReadOnlyAccess / `vouch:AccessType=ai` tags (issue #398).
    let agent_source = detect_agent_source();
    let agent_key = agent_source
        .as_ref()
        .map(AgentAttribution::cache_discriminator);
    let cache_key = build_cache_key(role.arn, management_role.as_deref(), agent_key.as_deref());

    let account_access = management_role
        .as_deref()
        .and_then(|m| {
            account_access_identity_center(
                &vouch_config,
                m,
                agent_source.as_ref().map(|a| a.name.as_str()),
            )
        })
        .cloned();
    let mgmt = management_role;
    let agent = agent_source;
    super::cache::get_or_fetch(&cache_key, "AWS credentials", || async move {
        if let (Some(m), Some(idc)) = (mgmt.as_deref(), account_access.as_ref()) {
            let http_client =
                http::credential_client(&format!("vouch-cli/{}", env!("CARGO_PKG_VERSION")))
                    .context(tr!("err-failed-create-http-client"))?;
            if let Some(creds) =
                try_account_access_credentials(&http_client, server, m, idc, role.arn).await
            {
                let output = CredentialProcessOutput {
                    version: 1,
                    access_key_id: creds.access_key_id,
                    secret_access_key: creds.secret_access_key,
                    session_token: creds.session_token,
                    expiration: creds.expiration.to_string(),
                };
                let expires_at = output.expiration.clone();
                return Ok((output.to_json(), expires_at));
            }
        }
        let output = fetch_and_assume(server, role, mgmt.as_deref(), agent.as_ref()).await?;
        let expires_at = output.expiration.clone();
        Ok((output.to_json(), expires_at))
    })
    .await
}

/// Run the AWS credential command.
///
/// Dispatches to the STS path (`--role`) or the Identity Center path
/// (`--account` + `--permission-set`) and outputs credential_process JSON.
pub(crate) async fn run(
    server: &ServerUrl,
    role: Option<&str>,
    account: Option<&str>,
    permission_set: Option<&str>,
    via: Option<&str>,
    idc_application: Option<&str>,
) -> Result<()> {
    let data = if let Some(role_arn) = role {
        get_aws_credentials(server, RoleTarget { arn: role_arn, via }).await?
    } else {
        // Identity Center path
        let acct = account.context(tr!("err-account-is-required-identity-center-path"))?;
        let ps =
            permission_set.context(tr!("err-permission-set-is-required-identity-center-path"))?;
        get_idc_credentials(server, acct, ps, idc_application, via).await?
    };

    let json = serde_json::to_string(&data).context(tr!("err-failed-serialize-credentials"))?;
    // Machine-readable JSON output: stays English (consumed by AWS CLI).
    println!("{json}");
    Ok(())
}

/// Fetch an OIDC token and exchange it for STS credentials.
///
/// Resolves the AWS region, then calls `exchange_for_sts_credentials`
/// with the pre-resolved management role.
async fn fetch_and_assume(
    server: &ServerUrl,
    role: RoleTarget<'_>,
    mgmt_role: Option<&str>,
    agent_source: Option<&AgentAttribution>,
) -> Result<CredentialProcessOutput> {
    let region = aws::resolve_region_with_fallback(role.arn)?;

    let result = exchange_for_sts_credentials(StsRequest {
        server,
        role,
        region: &region,
        management_role: mgmt_role,
        agent_source,
    })
    .await?;
    let creds = &result.credentials;
    Ok(CredentialProcessOutput {
        version: 1,
        access_key_id: creds.access_key_id.clone(),
        secret_access_key: creds.secret_access_key.clone(),
        session_token: creds.session_token.clone(),
        expiration: creds.expiration.to_string(),
    })
}

/// Process-wide lock used by tests that mutate `CLAUDECODE` (or other agent-
/// detection env vars). Acquired before `set_var` and held until `remove_var`
/// so parallel test threads cannot observe each other's env mutations.
///
/// `tokio::sync::Mutex` is used so the guard can be held across `.await`
/// points without triggering `await_holding_lock`; `std::sync::Mutex` would
/// also block a tokio thread and trip the workspace lint.
#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use crate::commands::credential::aws::test_support::ENV_LOCK;

    /// Verify the credential_process JSON output matches the format expected by
    /// AWS CLI and SDKs. Field names must be PascalCase.
    /// See: https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sourcing-external.html
    #[test]
    fn test_credential_process_output_json_format() {
        let output = CredentialProcessOutput {
            version: 1,
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: SecretString::from(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            ),
            session_token: SecretString::from("FwoGZXIvYXdzEBYaDH...EXAMPLETOKEN".to_string()),
            expiration: "2024-01-14T18:00:00Z".to_string(),
        };

        let json = output.to_json();

        // AWS credential_process requires exactly these PascalCase field names
        assert_eq!(json["Version"], 1);
        assert_eq!(json["AccessKeyId"], "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(
            json["SecretAccessKey"],
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        );
        assert_eq!(json["SessionToken"], "FwoGZXIvYXdzEBYaDH...EXAMPLETOKEN");
        assert_eq!(json["Expiration"], "2024-01-14T18:00:00Z");

        // Must have exactly 5 fields — no extra fields allowed
        assert_eq!(json.as_object().unwrap().len(), 5);
    }

    /// Direct flow: no management role means no chaining and the pin is the
    /// target role itself.
    #[test]
    fn test_select_chain_and_pin_direct() {
        let target = "arn:aws:iam::111122223333:role/Target";
        assert_eq!(select_chain_and_pin(target, None), (None, target));
    }

    /// Chained flow: the pin must be the management role — the role actually
    /// passed to AssumeRoleWithWebIdentity.
    #[test]
    fn test_select_chain_and_pin_chained() {
        let target = "arn:aws:iam::111122223333:role/Target";
        let mgmt = "arn:aws:iam::444455556666:role/Management";
        assert_eq!(select_chain_and_pin(target, Some(mgmt)), (Some(mgmt), mgmt));
    }

    /// Management role equal to the target collapses to the direct flow,
    /// pinned to the target.
    #[test]
    fn test_select_chain_and_pin_mgmt_equals_target() {
        let target = "arn:aws:iam::111122223333:role/Target";
        assert_eq!(select_chain_and_pin(target, Some(target)), (None, target));
    }

    /// The role ARN is percent-encoded in the query string (`:` and `/`
    /// are reserved characters).
    #[test]
    fn test_aws_token_path_encodes_role_arn() {
        let path = aws_token_path(Some("arn:aws:iam::111122223333:role/Example")).unwrap();
        assert_eq!(
            path,
            "/v1/credentials/aws/token?role_arn=arn%3Aaws%3Aiam%3A%3A111122223333%3Arole%2FExample"
        );
    }

    /// No pin requested → bare path, identical to the pre-pinning request
    /// shape (backwards compatible with older servers).
    #[test]
    fn test_aws_token_path_without_pin() {
        assert_eq!(aws_token_path(None).unwrap(), "/v1/credentials/aws/token");
    }

    #[test]
    fn test_extract_sub_from_jwt() {
        let payload = serde_json::json!({
            "sub": "user@example.com",
            "email": "user@example.com",
            "iss": "https://vouch.example.com"
        });
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake-sig");

        assert_eq!(extract_sub_from_jwt(&token).unwrap(), "user@example.com");
    }

    #[test]
    fn test_extract_sub_from_jwt_without_email() {
        // sub is present but email is absent — should still succeed
        let payload = serde_json::json!({"sub": "user@example.com"});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");

        assert_eq!(extract_sub_from_jwt(&token).unwrap(), "user@example.com");
    }

    #[test]
    fn test_extract_sub_from_jwt_missing_sub() {
        let payload = serde_json::json!({"email": "user@example.com"});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");

        let err = extract_sub_from_jwt(&token).unwrap_err();
        assert!(
            err.to_string().contains("sub"),
            "error should mention 'sub': {err}"
        );
    }

    #[test]
    fn test_extract_sub_from_jwt_invalid_token() {
        assert!(extract_sub_from_jwt("not-a-jwt").is_err());
        assert!(extract_sub_from_jwt("").is_err());
        assert!(extract_sub_from_jwt("a.!!!.c").is_err());
    }

    #[test]
    fn test_chained_role_trust_statement_exact_json() {
        let statement =
            chained_role_trust_statement("arn:aws:iam::999999999999:role/vouch/Hub", "*@vouch.sh");
        let parsed: serde_json::Value = serde_json::from_str(&statement).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "Effect": "Allow",
                "Principal": { "AWS": "arn:aws:iam::999999999999:role/vouch/Hub" },
                "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
                "Condition": {
                    "StringLike": { "aws:SourceIdentity": "*@vouch.sh" }
                }
            })
        );
        // This Bool condition key only exists for AssumeRoleWithWebIdentity
        // and would never match on the chained AssumeRole hop.
        assert!(!statement.contains("RoleAuthorizedByIdp"));
    }

    #[test]
    fn test_management_role_policy_statement_exact_json() {
        let statement = management_role_policy_statement("arn:aws:iam::999999999999:role/target");
        let parsed: serde_json::Value = serde_json::from_str(&statement).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "Effect": "Allow",
                "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
                "Resource": "arn:aws:iam::999999999999:role/target"
            })
        );
    }

    /// A person's management hop carries no session policy, so the role's
    /// own policy decides.
    #[test]
    fn test_agent_session_policies_unrestricted_for_a_person() {
        let policies = agent_session_policies(None);
        assert!(policies.session_policy_names.is_empty());
        assert!(policies.mgmt_hop_policy.is_none());
    }

    /// An agent's management hop is limited to the STS actions the chain
    /// needs. That includes sts:SetContext: with trusted identity
    /// propagation enabled on the IAM OIDC provider, STS refused the chained
    /// AssumeRole with "not authorized to perform: sts:SetContext" when the
    /// session policy left it out.
    #[test]
    fn test_agent_session_policies_restrict_the_management_hop() {
        let policies = agent_session_policies(Some("claude-code"));
        assert_eq!(policies.session_policy_names, &["ReadOnlyAccess"]);
        assert_eq!(
            policies.mgmt_hop_policy,
            Some(serde_json::json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": [
                        "sts:AssumeRole",
                        "sts:TagSession",
                        "sts:SetSourceIdentity",
                        "sts:SetContext"
                    ],
                    "Resource": "*"
                }]
            }))
        );
    }

    #[test]
    fn test_source_identity_pattern() {
        assert_eq!(source_identity_pattern("user@vouch.sh"), "*@vouch.sh");
        // Non-email or truncated-empty-domain sessions fall back to a
        // fail-closed placeholder the admin must edit.
        assert_eq!(source_identity_pattern("nonemail"), "*@YOUR-EMAIL-DOMAIN");
        assert_eq!(source_identity_pattern("user@"), "*@YOUR-EMAIL-DOMAIN");
        assert_eq!(source_identity_pattern(""), "*@YOUR-EMAIL-DOMAIN");
    }

    #[test]
    fn test_source_identity_pattern_at_session_cap_uses_placeholder() {
        // 64 chars = the RoleSessionName cap; the domain may be truncated,
        // so the derived pattern must not be trusted.
        let session = format!("{}@example.com", "a".repeat(52));
        assert_eq!(session.chars().count(), 64);
        assert_eq!(source_identity_pattern(&session), "*@YOUR-EMAIL-DOMAIN");

        // One under the cap is safe to derive from.
        let session = format!("{}@example.com", "a".repeat(51));
        assert_eq!(source_identity_pattern(&session), "*@example.com");
    }

    #[test]
    fn test_extract_email_from_jwt() {
        let payload = serde_json::json!({
            "sub": "user@example.com",
            "email": "user@example.com",
        });
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");

        assert_eq!(extract_email_from_jwt(&token).unwrap(), "user@example.com");
    }

    #[test]
    fn test_extract_email_from_jwt_missing_or_empty() {
        let payload = serde_json::json!({"sub": "user@example.com"});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");
        assert!(extract_email_from_jwt(&token).is_err());

        let payload = serde_json::json!({"sub": "user@example.com", "email": ""});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");
        assert!(extract_email_from_jwt(&token).is_err());
    }

    #[test]
    fn test_extract_email_from_jwt_not_truncated() {
        // sub is capped at 64 chars for RoleSessionName; email must not be.
        let long_email = format!("{}@example.com", "a".repeat(70));
        let payload = serde_json::json!({"sub": "user", "email": long_email});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");
        assert_eq!(extract_email_from_jwt(&token).unwrap(), long_email);
    }

    #[test]
    fn test_extract_sub_from_jwt_empty_sub() {
        let payload = serde_json::json!({"sub": ""});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");

        let err = extract_sub_from_jwt(&token).unwrap_err();
        assert!(
            err.to_string().contains("empty"),
            "error should mention 'empty': {err}"
        );
    }

    #[test]
    fn test_extract_sub_from_jwt_truncates_to_64_chars() {
        // 72-char sub — must be truncated to 64 for AWS RoleSessionName limit
        let long_sub = "a".repeat(60) + "@example.com"; // 72 chars
        let payload = serde_json::json!({"sub": long_sub});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");

        let result = extract_sub_from_jwt(&token).unwrap();
        assert_eq!(result.len(), 64);
        assert_eq!(result, long_sub.chars().take(64).collect::<String>());
    }

    /// An apostrophe in the email local part is legal under RFC 5322 but is
    /// outside the AWS `RoleSessionName` pattern `[\w+=,.@-]`, so the function
    /// must reject it with a message naming `RoleSessionName`.
    #[test]
    fn test_extract_sub_from_jwt_rejects_forbidden_chars() {
        // JWT with sub = "o'malley@example.com" — apostrophe is not in [\w+=,.@-]
        let payload = serde_json::json!({"sub": "o'malley@example.com"});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");

        let err = extract_sub_from_jwt(&token).unwrap_err();
        assert!(
            err.to_string().contains("RoleSessionName"),
            "error should mention RoleSessionName: {err}"
        );
    }

    /// Every character AWS allows in `RoleSessionName` (`\w` = ASCII
    /// alphanumeric, plus `_ . , + = @ -`) round-trips unchanged.
    #[test]
    fn test_extract_sub_from_jwt_accepts_aws_compatible_chars() {
        // sub with all AWS-allowed special chars: =,.@_+-
        let payload = serde_json::json!({"sub": "user+tag=1,2.3@example.com"});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");

        let session = extract_sub_from_jwt(&token).unwrap();
        assert_eq!(session, "user+tag=1,2.3@example.com");
    }

    /// `\w` in the AWS pattern is ASCII-only, so a non-ASCII local part
    /// (e.g. an umlaut) must be rejected with a message naming `RoleSessionName`.
    #[test]
    fn test_extract_sub_from_jwt_rejects_non_ascii() {
        // sub with non-ASCII local part — \w in [\w+=,.@-] is ASCII-only
        let payload = serde_json::json!({"sub": "müller@example.com"});
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!("eyJhbGciOiJFUzI1NiJ9.{encoded}.fake");

        let err = extract_sub_from_jwt(&token).unwrap_err();
        assert!(
            err.to_string().contains("RoleSessionName"),
            "error should mention RoleSessionName: {err}"
        );
    }

    /// Verify the cached credential JSON can be round-tripped through the
    /// extraction code used by exec.rs and codecommit.rs.
    #[test]
    fn test_credential_process_output_cache_round_trip() {
        let output = CredentialProcessOutput {
            version: 1,
            access_key_id: "AKIAEXAMPLE".to_string(),
            secret_access_key: SecretString::from("secret-key".to_string()),
            session_token: SecretString::from("session-token".to_string()),
            expiration: "2024-01-14T18:00:00Z".to_string(),
        };

        let data = output.to_json();

        // These are the exact field names used by exec.rs and codecommit.rs
        // to extract credentials from cache
        assert_eq!(
            data.get("AccessKeyId").unwrap().as_str().unwrap(),
            "AKIAEXAMPLE"
        );
        assert_eq!(
            data.get("SecretAccessKey").unwrap().as_str().unwrap(),
            "secret-key"
        );
        assert_eq!(
            data.get("SessionToken").unwrap().as_str().unwrap(),
            "session-token"
        );
        assert_eq!(
            data.get("Expiration").unwrap().as_str().unwrap(),
            "2024-01-14T18:00:00Z"
        );
    }

    /// Build an env-lookup closure backed by an in-memory map. Used to drive
    /// `detect_agent_source_from` without mutating the real process env (which
    /// is `unsafe` under edition 2024 and racy across parallel tests).
    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    fn ancestors(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_string()).collect()
    }

    const CLAUDE_BIN: &str = "/opt/homebrew/Caskroom/claude-code@latest/2.1.332/claude";

    /// Claude Code exports `CLAUDE_CODE_SESSION_ID` "to the current session
    /// ID in Bash and PowerShell tool subprocesses" (code.claude.com env-vars).
    /// `AI_AGENT` is forwarded verbatim, so the session lookup keys off the
    /// agent family, not the exact name.
    #[test]
    fn test_detect_agent_claude_code_session_and_both_signals() {
        let got = detect_agent_from(
            env(&[
                ("AI_AGENT", "claude-code_2-1-332_agent"),
                ("CLAUDECODE", "1"),
                (
                    "CLAUDE_CODE_SESSION_ID",
                    "9dd291bf-5d22-4112-9442-6bdb70abd10e",
                ),
            ]),
            &ancestors(&["/bin/zsh", CLAUDE_BIN, "/usr/bin/login"]),
        )
        .unwrap();
        assert_eq!(got.name, "claude-code_2-1-332_agent");
        assert_eq!(
            got.session.map(|s| s.as_str().to_string()).as_deref(),
            Some("9dd291bf-5d22-4112-9442-6bdb70abd10e")
        );
        assert_eq!(got.evidence, AgentEvidence::EnvAndProcess);
    }

    #[test]
    fn test_detect_agent_env_only_when_no_agent_ancestor() {
        let got = detect_agent_from(
            env(&[("CODEX_THREAD_ID", "thread-7")]),
            &ancestors(&["/bin/bash"]),
        )
        .unwrap();
        assert_eq!(got.name, "codex");
        assert_eq!(got.session.unwrap().as_str(), "thread-7");
        assert_eq!(got.evidence, AgentEvidence::Env);
    }

    /// An agent that launches the CLI with a scrubbed environment is still
    /// caught by its binary among the ancestors.
    #[test]
    fn test_detect_agent_process_only_when_env_scrubbed() {
        let got = detect_agent_from(env(&[]), &ancestors(&["sh", CLAUDE_BIN])).unwrap();
        assert_eq!(got.name, "claude-code");
        assert_eq!(got.session, None);
        assert_eq!(got.evidence, AgentEvidence::Process);
    }

    /// `AGENT=amp` and `AMP_THREAD_ID` both name Amp; the thread ID is its
    /// session.
    #[test]
    fn test_detect_agent_amp_thread_id() {
        let got = detect_agent_from(
            env(&[("AGENT", "amp"), ("AMP_THREAD_ID", "T-01a23088-452b")]),
            &[],
        )
        .unwrap();
        assert_eq!(got.name, "amp");
        assert_eq!(got.session.unwrap().as_str(), "T-01a23088-452b");
        let by_thread_only = detect_agent_from(env(&[("AMP_THREAD_ID", "T-1")]), &[]).unwrap();
        assert_eq!(by_thread_only.name, "amp");
    }

    /// A Claude Code session running inside Codex must not borrow Codex's
    /// thread ID, and a mismatched ancestor is not corroboration.
    #[test]
    fn test_detect_agent_never_borrows_another_agents_session() {
        let got = detect_agent_from(
            env(&[("CLAUDECODE", "1"), ("CODEX_THREAD_ID", "thread-7")]),
            &ancestors(&["codex"]),
        )
        .unwrap();
        assert_eq!(got.name, "claude-code");
        assert_eq!(got.session, None);
        assert_eq!(got.evidence, AgentEvidence::Env);
    }

    /// A session ID STS or TIP would refuse is dropped, not sent: sending it
    /// would fail the whole credential request.
    #[test]
    fn test_detect_agent_drops_unrepresentable_session_id() {
        let got = detect_agent_from(
            env(&[("CLAUDECODE", "1"), ("CLAUDE_CODE_SESSION_ID", "has space")]),
            &[],
        )
        .unwrap();
        assert_eq!(got.session, None);
    }

    /// Windows reports the executable as `claude.exe`, in any case.
    #[test]
    fn test_detect_agent_windows_exe_ancestor() {
        let got = detect_agent_from(
            env(&[]),
            &ancestors(&["cmd.exe", "C:\\Users\\me\\.local\\bin\\Claude.EXE"]),
        )
        .unwrap();
        assert_eq!(got.name, "claude-code");
        assert_eq!(got.evidence, AgentEvidence::Process);
    }

    /// IDEs host human terminals, so they are not agent ancestors.
    #[test]
    fn test_detect_agent_ignores_ide_ancestors() {
        let ides = ancestors(&[
            "/Applications/Cursor.app/Contents/MacOS/Cursor",
            "/Applications/Visual Studio Code.app/Contents/MacOS/Code",
            "claude-helper",
        ]);
        assert_eq!(detect_agent_from(env(&[]), &ides), None);
    }

    /// Each agent session's credentials carry its own tags, so two sessions
    /// of one agent must not share a cached entry.
    #[test]
    fn test_build_cache_key_differs_between_agent_sessions() {
        let session = |id: &str| AgentAttribution {
            name: "claude-code".to_string(),
            session: Some(AgentSessionId::parse(id).unwrap()),
            evidence: AgentEvidence::Env,
        };
        let a = session("s1").cache_discriminator();
        let b = session("s2").cache_discriminator();
        assert_ne!(
            build_cache_key(ROLE, None, Some(&a)),
            build_cache_key(ROLE, None, Some(&b))
        );
    }

    /// Claude Code v2.1.120+ sets `AI_AGENT=<name>/<version>/<context>`. The
    /// full string flows verbatim into the AWS `vouch:Agent` session tag so
    /// CloudTrail records the agent name, version, and invocation context.
    #[test]
    fn test_detect_agent_ai_agent_slash_format_verbatim() {
        let got = detect_agent_source_from(env(&[("AI_AGENT", "claude-code/2.1.120/agent")]));
        assert_eq!(got.as_deref(), Some("claude-code/2.1.120/agent"));
    }

    /// Bare `AI_AGENT` values (e.g. Vercel's `v0`) are also forwarded verbatim.
    #[test]
    fn test_detect_agent_ai_agent_bare_value_verbatim() {
        let got = detect_agent_source_from(env(&[("AI_AGENT", "v0")]));
        assert_eq!(got.as_deref(), Some("v0"));
    }

    /// Empty `AI_AGENT` must not suppress vendor-specific signals: it falls
    /// through so a real `CLAUDECODE=1` is still detected.
    #[test]
    fn test_detect_agent_empty_ai_agent_falls_through_to_claudecode() {
        let got = detect_agent_source_from(env(&[("AI_AGENT", ""), ("CLAUDECODE", "1")]));
        assert_eq!(got.as_deref(), Some("claude-code"));
    }

    /// Empty `AI_AGENT` with no other agent vars returns `None`.
    #[test]
    fn test_detect_agent_empty_ai_agent_alone_returns_none() {
        let got = detect_agent_source_from(env(&[("AI_AGENT", "")]));
        assert_eq!(got, None);
    }

    /// Empty `AGENT` must not suppress vendor-specific signals: it falls
    /// through so a real `CLAUDECODE=1` is still detected. Mirrors the
    /// `AI_AGENT` empty-value behavior and the documented intent that
    /// "an empty value falls through to the vendor-specific checks below."
    #[test]
    fn test_detect_agent_empty_agent_falls_through_to_claudecode() {
        let got = detect_agent_source_from(env(&[("AGENT", ""), ("CLAUDECODE", "1")]));
        assert_eq!(got.as_deref(), Some("claude-code"));
    }

    /// Empty `AGENT` with no other agent vars returns `None` (does not
    /// produce a generic `"agent"` tag).
    #[test]
    fn test_detect_agent_empty_agent_alone_returns_none() {
        let got = detect_agent_source_from(env(&[("AGENT", "")]));
        assert_eq!(got, None);
    }

    /// No agent env vars set → `None`.
    #[test]
    fn test_detect_agent_no_env_returns_none() {
        let got = detect_agent_source_from(env(&[]));
        assert_eq!(got, None);
    }

    /// Existing vendor-specific detection still works for agents that don't
    /// set `AI_AGENT` (older Claude Code, etc.).
    #[test]
    fn test_detect_agent_claudecode_only() {
        let got = detect_agent_source_from(env(&[("CLAUDECODE", "1")]));
        assert_eq!(got.as_deref(), Some("claude-code"));
    }

    const ROLE: &str = "arn:aws:iam::123456789012:role/target";
    const MGMT: &str = "arn:aws:iam::123456789012:role/mgmt";

    /// Direct (no chaining), no agent: backward-compatible key format.
    #[test]
    fn test_build_cache_key_direct_no_agent() {
        assert_eq!(build_cache_key(ROLE, None, None), format!("aws:{ROLE}"));
    }

    /// Chained (management role), no agent: backward-compatible key format.
    #[test]
    fn test_build_cache_key_chain_no_agent() {
        assert_eq!(
            build_cache_key(ROLE, Some(MGMT), None),
            format!("aws:chain:{MGMT}:{ROLE}")
        );
    }

    /// Agent context produces a different key than no-agent — this is the
    /// invariant that prevents issue #398's cache-confusion bypass.
    #[test]
    fn test_build_cache_key_differs_when_agent_detected() {
        let without = build_cache_key(ROLE, None, None);
        let with = build_cache_key(ROLE, None, Some("claude-code"));
        assert_ne!(without, with);
    }

    /// Different agents must not share a cached entry: each agent's identity
    /// flows into the `vouch:Agent` principal tag, so the credentials are
    /// distinguishable in IAM and CloudTrail.
    #[test]
    fn test_build_cache_key_differs_between_agents() {
        let claude = build_cache_key(ROLE, None, Some("claude-code"));
        let cursor = build_cache_key(ROLE, None, Some("cursor"));
        assert_ne!(claude, cursor);
    }

    /// Same inputs → same key. Lock the format so accidental refactors that
    /// drop fields from the key are caught.
    #[test]
    fn test_build_cache_key_stable_for_same_agent() {
        let a = build_cache_key(ROLE, Some(MGMT), Some("claude-code"));
        let b = build_cache_key(ROLE, Some(MGMT), Some("claude-code"));
        assert_eq!(a, b);
        assert_eq!(a, format!("aws:chain:{MGMT}:{ROLE}:agent:claude-code"));
    }

    // --- extract_account_from_arn -------------------------------------------------

    #[test]
    fn extract_account_parses_standard_role_arn() {
        assert_eq!(
            extract_account_from_arn("arn:aws:iam::123456789012:role/Admin"),
            Some("123456789012")
        );
    }

    #[test]
    fn extract_account_parses_govcloud_role_arn() {
        assert_eq!(
            extract_account_from_arn("arn:aws-us-gov:iam::999000111222:role/Ops"),
            Some("999000111222")
        );
    }

    #[test]
    fn extract_account_returns_none_for_malformed_arn() {
        assert_eq!(extract_account_from_arn("not-an-arn"), None);
    }

    // --- resolve_management_role_for ---------------------------------------------

    fn make_config(management_roles: &[&str]) -> Config {
        let mut cfg = Config::default();
        for mgmt in management_roles {
            cfg.append_aws_org(AwsOrganization {
                management_role: (*mgmt).to_string(),
                identity_center: None,
            });
        }
        cfg
    }

    #[test]
    fn resolve_no_orgs_returns_none() {
        let cfg = Config::default();
        let result = resolve_management_role_for(&cfg, "arn:aws:iam::111:role/Target", None);
        assert_eq!(result.unwrap(), None);
    }

    #[test]
    fn resolve_single_org_same_arn_returns_none() {
        // Management role == target → direct assume, no chain.
        let mgmt = "arn:aws:iam::111:role/Mgmt";
        let cfg = make_config(&[mgmt]);
        let result = resolve_management_role_for(&cfg, mgmt, None);
        assert_eq!(result.unwrap(), None);
    }

    #[test]
    fn resolve_single_org_different_arn_returns_management_role() {
        let mgmt = "arn:aws:iam::111:role/Mgmt";
        let target = "arn:aws:iam::222:role/Target";
        let cfg = make_config(&[mgmt]);
        let result = resolve_management_role_for(&cfg, target, None);
        assert_eq!(result.unwrap().as_deref(), Some(mgmt));
    }

    #[test]
    fn resolve_via_matches_exact_arn() {
        let mgmt1 = "arn:aws:iam::111:role/Mgmt1";
        let mgmt2 = "arn:aws:iam::222:role/Mgmt2";
        let target = "arn:aws:iam::333:role/Target";
        let cfg = make_config(&[mgmt1, mgmt2]);
        let result = resolve_management_role_for(&cfg, target, Some(mgmt2));
        assert_eq!(result.unwrap().as_deref(), Some(mgmt2));
    }

    #[test]
    fn resolve_via_not_found_returns_error() {
        let mgmt = "arn:aws:iam::111:role/Mgmt";
        let cfg = make_config(&[mgmt]);
        let result = resolve_management_role_for(
            &cfg,
            "arn:aws:iam::333:role/T",
            Some("arn:aws:iam::999:role/Unknown"),
        );
        assert!(result.is_err());
    }

    #[test]
    fn resolve_multi_org_account_disambiguates() {
        // Two orgs in different accounts; target is in org1's account.
        let mgmt1 = "arn:aws:iam::111:role/Mgmt1";
        let mgmt2 = "arn:aws:iam::222:role/Mgmt2";
        // Target is in account 111 — matches mgmt1.
        let target = "arn:aws:iam::111:role/Target";
        let cfg = make_config(&[mgmt1, mgmt2]);
        let result = resolve_management_role_for(&cfg, target, None);
        // mgmt1 != target → chain through mgmt1.
        assert_eq!(result.unwrap().as_deref(), Some(mgmt1));
    }

    #[test]
    fn resolve_multi_org_no_match_returns_no_coverage_error() {
        // Two orgs; target account matches neither management account. The target
        // may be a member account reachable via --via, so the message names the
        // account and recommends --via (with setup aws as the fallback).
        let mgmt1 = "arn:aws:iam::111:role/Mgmt1";
        let mgmt2 = "arn:aws:iam::222:role/Mgmt2";
        let target = "arn:aws:iam::333:role/Target";
        let cfg = make_config(&[mgmt1, mgmt2]);
        let err = resolve_management_role_for(&cfg, target, None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("333"),
            "no-coverage error should name the target account 333: {msg}"
        );
        assert!(
            msg.contains("--via"),
            "no-coverage error should recommend --via for member-account targets: {msg}"
        );
    }

    #[test]
    fn resolve_multi_org_both_match_returns_ambiguous_error() {
        // Two orgs in the SAME account; target in that account → true ambiguity,
        // so the error tells the user to disambiguate with --via.
        let mgmt1 = "arn:aws:iam::111:role/Mgmt1";
        let mgmt2 = "arn:aws:iam::111:role/Mgmt2";
        let target = "arn:aws:iam::111:role/Target";
        let cfg = make_config(&[mgmt1, mgmt2]);
        let err = resolve_management_role_for(&cfg, target, None).unwrap_err();
        assert!(
            err.to_string().contains("--via"),
            "true ambiguity should tell the user to specify --via: {err}"
        );
    }

    // --- resolve_identity_center -----------------------------------------------

    /// Fixture: build a Config with IdC-aware orgs.
    /// Each entry is `(management_role_arn, Option<(app_arn, region)>)`.
    fn make_idc_config(orgs: &[(&str, Option<(&str, &str)>)]) -> Config {
        let mut cfg = Config::default();
        for (mgmt, idc_opt) in orgs {
            cfg.append_aws_org(AwsOrganization {
                management_role: (*mgmt).to_string(),
                identity_center: idc_opt.map(|(arn, region)| AwsIdentityCenter {
                    application_arn: arn.to_string(),
                    region: region.to_string(),
                    account_access_tenant_id: None,
                }),
            });
        }
        cfg
    }

    const MGMT1: &str = "arn:aws:iam::111:role/Mgmt1";
    const MGMT2: &str = "arn:aws:iam::222:role/Mgmt2";
    const APP1: &str = "arn:aws:sso::111:application/ssoins-x/apl-a";
    const APP2: &str = "arn:aws:sso::222:application/ssoins-y/apl-b";

    #[test]
    fn idc_explicit_arn_returns_owning_org_and_idc() {
        // Two orgs both have IdC; explicit ARN picks the matching one.
        let cfg = make_idc_config(&[
            (MGMT1, Some((APP1, "us-east-1"))),
            (MGMT2, Some((APP2, "eu-west-1"))),
        ]);
        let aws_cfg = cfg.aws().unwrap();
        let (org, idc) = resolve_identity_center(aws_cfg, Some(APP2))
            .unwrap()
            .unwrap();
        assert_eq!(org.management_role, MGMT2);
        assert_eq!(idc.application_arn, APP2);
    }

    #[test]
    fn idc_explicit_arn_no_match_returns_none() {
        let cfg = make_idc_config(&[(MGMT1, Some((APP1, "us-east-1")))]);
        let aws_cfg = cfg.aws().unwrap();
        let result =
            resolve_identity_center(aws_cfg, Some("arn:aws:sso::999:application/unknown")).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn idc_single_org_with_idc_returns_pair() {
        let cfg = make_idc_config(&[(MGMT1, Some((APP1, "us-east-1")))]);
        let aws_cfg = cfg.aws().unwrap();
        let (org, idc) = resolve_identity_center(aws_cfg, None).unwrap().unwrap();
        assert_eq!(org.management_role, MGMT1);
        assert_eq!(idc.application_arn, APP1);
    }

    #[test]
    fn idc_single_org_without_idc_returns_none() {
        let cfg = make_idc_config(&[(MGMT1, None)]);
        let aws_cfg = cfg.aws().unwrap();
        let result = resolve_identity_center(aws_cfg, None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn idc_multi_org_exactly_one_idc_is_unambiguous() {
        // Only the first org has IdC; second has none. Must return the first org's pair.
        let cfg = make_idc_config(&[(MGMT1, Some((APP1, "us-east-1"))), (MGMT2, None)]);
        let aws_cfg = cfg.aws().unwrap();
        let (org, idc) = resolve_identity_center(aws_cfg, None).unwrap().unwrap();
        assert_eq!(org.management_role, MGMT1);
        assert_eq!(idc.application_arn, APP1);
    }

    #[test]
    fn idc_multi_org_two_idc_no_hint_errors_with_ambiguous() {
        // Both orgs have IdC and no --idc-application given → must error.
        let cfg = make_idc_config(&[
            (MGMT1, Some((APP1, "us-east-1"))),
            (MGMT2, Some((APP2, "eu-west-1"))),
        ]);
        let aws_cfg = cfg.aws().unwrap();
        let err = resolve_identity_center(aws_cfg, None).unwrap_err();
        assert!(
            err.downcast_ref::<CliError>().is_some(),
            "expected CliError, got: {err}"
        );
    }

    #[test]
    fn idc_multi_org_zero_idc_returns_none() {
        // Neither org has IdC configured.
        let cfg = make_idc_config(&[(MGMT1, None), (MGMT2, None)]);
        let aws_cfg = cfg.aws().unwrap();
        let result = resolve_identity_center(aws_cfg, None).unwrap();
        assert!(result.is_none());
    }

    // Pairing: the returned org always owns the resolved IdC instance.

    #[test]
    fn idc_pairing_management_role_comes_from_owning_org() {
        // orgA (MGMT1) has IdC; orgB (MGMT2) does not. The pair must be
        // (MGMT1, APP1) — never (MGMT2, APP1).
        let cfg = make_idc_config(&[(MGMT1, Some((APP1, "us-east-1"))), (MGMT2, None)]);
        let aws_cfg = cfg.aws().unwrap();
        let (org, idc) = resolve_identity_center(aws_cfg, None).unwrap().unwrap();
        assert_eq!(
            org.management_role, MGMT1,
            "management role must come from the org that owns the IdC instance, not a different org"
        );
        assert_eq!(idc.application_arn, APP1);
    }

    #[test]
    fn idc_explicit_arn_picks_owning_org_when_first_org_lacks_idc() {
        // orgA (MGMT1) has no IdC; orgB (MGMT2) has APP2.
        // Selecting APP2 must return MGMT2, not MGMT1.
        let cfg = make_idc_config(&[(MGMT1, None), (MGMT2, Some((APP2, "eu-west-1")))]);
        let aws_cfg = cfg.aws().unwrap();
        let (org, idc) = resolve_identity_center(aws_cfg, Some(APP2))
            .unwrap()
            .unwrap();
        assert_eq!(org.management_role, MGMT2);
        assert_eq!(idc.application_arn, APP2);
    }

    // Agent-block test --------------------------------------------------------
    //
    // Sets an env var to simulate an agent environment. The agent check is the
    // first statement, before any network I/O, so no server state is needed.

    /// Admin-plane discovery and account access manager get the
    /// management-role session back unrestricted, so they stay closed to
    /// agents.
    #[tokio::test]
    #[expect(
        unsafe_code,
        reason = "env mutation to trigger agent detection in an isolated test; var is restored after assertion"
    )]
    async fn agent_block_in_assume_management_role_fires_before_network() {
        let _guard = ENV_LOCK.lock().await;
        // SAFETY: agent check is the first statement; no disk or network I/O occurs.
        unsafe {
            std::env::set_var("CLAUDECODE", "1");
        }
        let http_client = reqwest::Client::new();
        let result = assume_management_role(
            &http_client,
            &ServerUrl::parse("https://example.com", false).unwrap(),
            MGMT1,
            None,
        )
        .await;
        // SAFETY: env var restored regardless of assertion outcome.
        unsafe {
            std::env::remove_var("CLAUDECODE");
        }
        // `.err().unwrap()` avoids the `T: Debug` bound that `.unwrap_err()` requires.
        let err = result.err().unwrap();
        assert!(
            matches!(
                err.downcast_ref::<CliError>(),
                Some(CliError::ConfigError(_))
            ),
            "expected ConfigError(aws-err-agent-admin-unsupported), got: {err}"
        );
    }

    /// An agent's permission-set entry holds narrowed credentials and a
    /// person's holds full ones; they must not share a cache entry (#398).
    #[test]
    fn idc_cache_key_separates_agents_from_people() {
        let person = build_idc_cache_key(APP1, "111111111111", "Admin", None);
        let agent = build_idc_cache_key(APP1, "111111111111", "Admin", Some("claude-code"));
        let other = build_idc_cache_key(APP1, "111111111111", "Admin", Some("cursor"));
        assert_eq!(person, format!("aws:idc:{APP1}:111111111111:Admin"));
        assert_ne!(person, agent);
        assert_ne!(agent, other);
    }

    // --- account_access_identity_center -----------------------------------------

    fn config_with_tenant(tenant: Option<&str>) -> Config {
        let mut cfg = make_idc_config(&[(MGMT1, Some((APP1, "us-east-1"))), (MGMT2, None)]);
        if let Some(tenant) = tenant {
            assert!(cfg.set_account_access_tenant(APP1, tenant));
        }
        cfg
    }

    #[test]
    fn account_access_is_tried_when_the_org_has_a_saved_tenant() {
        let cfg = config_with_tenant(Some("aa-1"));
        let idc = account_access_identity_center(&cfg, MGMT1, None).unwrap();
        assert_eq!(idc.application_arn, APP1);
    }

    #[test]
    fn account_access_is_skipped_without_a_saved_tenant() {
        let cfg = config_with_tenant(None);
        assert!(account_access_identity_center(&cfg, MGMT1, None).is_none());
    }

    #[test]
    fn account_access_is_skipped_for_an_org_without_identity_center() {
        let cfg = config_with_tenant(Some("aa-1"));
        assert!(account_access_identity_center(&cfg, MGMT2, None).is_none());
    }

    #[test]
    fn account_access_is_skipped_for_an_unknown_management_role() {
        let cfg = config_with_tenant(Some("aa-1"));
        assert!(
            account_access_identity_center(&cfg, "arn:aws:iam::999:role/Other", None).is_none()
        );
    }

    /// Account access manager credentials cannot be downscoped, so an AI
    /// agent stays on the role chain, where `ReadOnlyAccess` applies.
    #[test]
    fn account_access_is_never_tried_for_an_ai_agent() {
        let cfg = config_with_tenant(Some("aa-1"));
        assert!(account_access_identity_center(&cfg, MGMT1, Some("claude-code")).is_none());
    }
}
