// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Vouch CLI - Hardware-backed identity for developers.

// File replacement goes through `vouch_common::fs::atomic_write`, which keeps
// symlinks. `disallowed_methods` is configured in `.clippy.toml` and left at
// `allow` workspace-wide; this is where it is switched on. Clock reads carry an
// `#[expect]`: a client has no request instant to anchor to.
#![warn(clippy::disallowed_methods)]
// Tests build fixtures and stamp clocks freely; the non-test build still lints
// every production site.
#![cfg_attr(
    test,
    expect(
        clippy::disallowed_methods,
        reason = "tests build fixtures and stamp clocks; the lint targets production code"
    )
)]
#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "stdout and stderr are this binary's user interface"
)]
// Avoid musl's default allocator due to lackluster performance
// https://nickb.dev/blog/default-musl-allocator-considered-harmful-to-performance
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;
use vouch_cli::fapi::key_store;
use vouch_cli::i18n;
use vouch_common::paths;

use crate::exit_code::CliError;
// Bring the i18n macros into the binary crate root so submodules under the
// `vouch` binary (e.g. `fido2/unix.rs`, which is compiled into both the lib
// and the bin) can reference them as `crate::tr!` regardless of compilation
// context.
pub(crate) use vouch_cli::{tr, tr_args, tr_eprintln, tr_println};
// Validated server URLs live in the library so its FAPI helpers can require
// them too; re-exported so `crate::server_url` paths resolve unchanged.
pub(crate) use vouch_cli::server_url;

mod ancestry;
mod client;
mod commands;
mod config;
mod dns;
mod exit_code;
#[expect(
    unreachable_pub,
    reason = "items pub for lib.rs re-exports used by vouch-tests"
)]
mod fido2;
mod git_config;
mod install_path;
mod integrations;
mod session;
mod style;
mod utils;

/// Test if argv0 indicates invocation as `docker-credential-vouch`.
fn is_docker_credential_argv0(argv0: &str) -> bool {
    argv0.ends_with("docker-credential-vouch") || argv0.ends_with("docker-credential-vouch.exe")
}

/// Test if argv1 is the marker Cargo passes to a credential provider.
///
/// Cargo runs `<provider> --cargo-plugin` and delivers the remaining
/// `credential-provider` entries in the request JSON, not on the command line.
/// <https://doc.rust-lang.org/cargo/reference/credential-provider-protocol.html>
fn is_cargo_plugin_argv1(argv1: Option<&std::ffi::OsStr>) -> bool {
    argv1 == Some(std::ffi::OsStr::new("--cargo-plugin"))
}

/// Test if argv0 indicates invocation as `git-remote-codecommit`.
fn is_git_remote_codecommit_argv0(argv0: &str) -> bool {
    argv0.ends_with("git-remote-codecommit") || argv0.ends_with("git-remote-codecommit.exe")
}

/// Test if argv0 indicates invocation as `keyring`.
fn is_keyring_argv0(argv0: &str) -> bool {
    argv0.ends_with("/keyring")
        || argv0.ends_with("\\keyring")
        || argv0 == "keyring"
        || argv0.ends_with("/keyring.exe")
        || argv0.ends_with("\\keyring.exe")
}

/// Test if argv0 indicates invocation as `vouch-pnpm-tokenhelper`.
fn is_pnpm_tokenhelper_argv0(argv0: &str) -> bool {
    argv0.ends_with("vouch-pnpm-tokenhelper") || argv0.ends_with("vouch-pnpm-tokenhelper.exe")
}

/// Check if invoked as docker-credential-vouch and handle accordingly.
/// Returns `Ok(true)` if this was a Docker credential helper invocation (handled),
/// `Ok(false)` if not, or an error if the Docker credential helper failed.
async fn check_docker_credential_invocation(argv0: &str) -> Result<bool> {
    if is_docker_credential_argv0(argv0) {
        let operation = std::env::args().nth(1).unwrap_or_default();

        // The symlink carries no arguments; the profile comes from the anchor
        // `vouch setup docker` recorded for the registry.
        commands::credential::docker::run(&operation, None, InsecureOptIn::Env)
            .await
            .map_err(|e| {
                anyhow::anyhow!(tr_args!("err-docker-credential-vouch", e = e.to_string()))
            })?;

        return Ok(true);
    }

    Ok(false)
}

/// Check if invoked by Cargo as a credential provider and handle accordingly.
/// Returns `Ok(true)` if this was a Cargo credential provider invocation (handled),
/// `Ok(false)` if not, or an error if the provider failed.
///
/// Runs before the process-wide initialization so the provider can send its
/// hello first and report an initialization failure to Cargo as a protocol
/// error, not as "failed to deserialize hello".
async fn check_cargo_plugin_invocation(config: Option<&config::Config>) -> Result<bool> {
    let argv1 = std::env::args_os().nth(1);
    if !is_cargo_plugin_argv1(argv1.as_deref()) {
        return Ok(false);
    }

    // The provider speaks JSON on stdout, so it returns before clap parses and
    // takes no flags; `VOUCH_ALLOW_INSECURE` is the only opt-in.
    commands::credential::cargo::run(InsecureOptIn::Env, || {
        i18n::init(i18n::preresolve_lang_from_argv_and_env())?;
        init_process_services(config)
    })
    .await?;
    Ok(true)
}

/// Whether this invocation should be treated as a `git-remote-codecommit`
/// remote helper.
///
/// Git invokes remote helpers as: `git-remote-codecommit <remote-name> <url>`.
///
/// Detection works via:
/// - **Unix**: argv\[0\] ends with `git-remote-codecommit` (symlink)
/// - **Windows**: `VOUCH_GIT_REMOTE_CODECOMMIT=1` env var (set by batch wrapper)
///
/// The env-var arm is gated to Windows: it only exists because the batch
/// wrapper cannot be identified via `argv[0]`. Honoring it on non-Windows
/// hijacks every normal `vouch` subcommand into the remote-helper dispatch
/// path.
fn is_git_remote_codecommit_invocation(argv0: &str) -> bool {
    is_git_remote_codecommit_argv0(argv0)
        || (cfg!(target_os = "windows")
            && std::env::var("VOUCH_GIT_REMOTE_CODECOMMIT").is_ok_and(|v| v == "1"))
}

/// Check if invoked as git-remote-codecommit and handle accordingly.
/// Returns `Ok(true)` if this was a git remote helper invocation (handled),
/// `Ok(false)` if not, or an error if the remote helper failed.
async fn check_git_remote_codecommit_invocation(argv0: &str) -> Result<bool> {
    if is_git_remote_codecommit_invocation(argv0) {
        let remote_name = std::env::args().nth(1).unwrap_or_default();
        let url = std::env::args().nth(2).unwrap_or_default();

        if remote_name.is_empty() || url.is_empty() {
            return Err(CliError::ConfigError(
                "usage: git-remote-codecommit <remote-name> <url>\n\
                 This is a git remote helper. Use it via:\n  \
                 git clone codecommit://[profile@]repo-name\n  \
                 git clone codecommit::region://[profile@]repo-name"
                    .to_string(),
            )
            .into());
        }

        commands::credential::codecommit::run_remote_helper(&remote_name, &url, InsecureOptIn::Env)
            .await
            .map_err(|e| {
                anyhow::anyhow!(tr_args!("err-git-remote-codecommit", e = e.to_string()))
            })?;

        return Ok(true);
    }

    Ok(false)
}

/// Check if invoked as `keyring` (pip/uv keyring subprocess protocol).
///
/// pip/uv run the `keyring` CLI when `keyring-provider = subprocess` is
/// configured. When invoked via symlink, argv[0] ends with "keyring", and the
/// rest of argv follows keyring's own grammar.
async fn check_keyring_invocation(argv0: &str) -> Result<bool> {
    if is_keyring_argv0(argv0) {
        let keyring_error =
            |e: &dyn std::fmt::Display| anyhow::anyhow!(tr_args!("err-keyring", e = e.to_string()));
        let args = commands::credential::pip::KeyringArgs::try_parse_from(std::env::args_os())
            .map_err(|e| keyring_error(&e))?;

        commands::credential::pip::run(&args, InsecureOptIn::Env)
            .await
            .map_err(|e| keyring_error(&e))?;

        return Ok(true);
    }

    Ok(false)
}

/// Check if invoked as `vouch-pnpm-tokenhelper` (pnpm tokenHelper protocol).
///
/// pnpm calls the tokenHelper executable with no arguments. It should print
/// a CodeArtifact bearer token to stdout.
async fn check_pnpm_tokenhelper_invocation(argv0: &str) -> Result<bool> {
    if is_pnpm_tokenhelper_argv0(argv0) {
        // Parse optional flags for `vouch credential codeartifact`
        let args: Vec<String> = std::env::args().skip(1).collect();
        let flag = |name: &str| {
            args.iter()
                .position(|a| a == name)
                .and_then(|i| args.get(i.saturating_add(1)))
        };
        let domain = flag("--domain");
        let domain_owner = flag("--domain-owner");
        let region = flag("--region");
        let domain_profile = flag("--domain-profile");
        let profile = flag("--profile");

        // Resolve session to get server URL
        let session = session::resolve_session(InsecureOptIn::Env)
            .await
            .map_err(|e| {
                anyhow::anyhow!(tr_args!("err-vouch-pnpm-tokenhelper", e = e.to_string()))
            })?;

        commands::credential::codeartifact::run(
            &session.server_url,
            domain.map(String::as_str),
            domain_owner.map(String::as_str),
            region.map(String::as_str),
            domain_profile.map(String::as_str),
            profile.map(String::as_str),
        )
        .await
        .map_err(|e| anyhow::anyhow!(tr_args!("err-vouch-pnpm-tokenhelper", e = e.to_string())))?;

        return Ok(true);
    }

    Ok(false)
}

/// Hardware-backed identity for developers.
#[derive(Parser)]
#[command(
    name = "vouch",
    about = tr!("cli-about"),
    long_about = tr!("cli-long-about"),
    version,
    after_help = tr!("cli-after-help"),
)]
struct Cli {
    /// Vouch server URL.
    #[arg(long, env = "VOUCH_SERVER", global = true, help = tr!("cli-server-help"))]
    server: Option<String>,

    /// Allow insecure HTTP connections to non-localhost servers.
    ///
    /// Parsed by the same function the agent reads `VOUCH_ALLOW_INSECURE`
    /// with, so `1` and `true` both enable it and `0` and `false` both refuse.
    #[arg(
        long,
        env = "VOUCH_ALLOW_INSECURE",
        global = true,
        hide = true,
        value_parser = vouch_common::parse_allow_insecure
    )]
    allow_insecure: bool,

    /// Enable verbose output.
    #[arg(short, long, global = true, help = tr!("cli-verbose-help"))]
    verbose: bool,

    /// Override the user-facing language (BCP-47, e.g. en-US, fr-FR).
    #[arg(long, env = "VOUCH_LANG", global = true, help = tr!("cli-lang-help"))]
    lang: Option<String>,

    /// Control color output.
    #[arg(long, global = true, default_value = "auto", help = tr!("cli-color-help"))]
    color: style::ColorChoice,

    #[command(subcommand)]
    command: Commands,
}

/// Shared CodeArtifact CLI arguments for exec/env commands.
#[derive(clap::Args)]
struct CodeArtifactArgs {
    /// CodeArtifact domain name (required for --type codeartifact unless --codeartifact-profile is set).
    #[arg(long)]
    codeartifact_domain: Option<String>,
    /// AWS account ID that owns the CodeArtifact domain (required for --type codeartifact unless --codeartifact-profile is set).
    #[arg(long)]
    codeartifact_domain_owner: Option<String>,
    /// AWS region for CodeArtifact (required for --type codeartifact unless --codeartifact-profile is set).
    #[arg(long)]
    codeartifact_region: Option<String>,
    /// Named CodeArtifact domain profile from config (for --type codeartifact).
    #[arg(long)]
    codeartifact_profile: Option<String>,
}

impl CodeArtifactArgs {
    fn to_options(&self) -> commands::exec::CodeArtifactOptions<'_> {
        commands::exec::CodeArtifactOptions {
            domain: self.codeartifact_domain.as_deref(),
            domain_owner: self.codeartifact_domain_owner.as_deref(),
            region: self.codeartifact_region.as_deref(),
            domain_profile: self.codeartifact_profile.as_deref(),
        }
    }
}

/// Shared RDS CLI arguments for exec/env commands.
#[derive(clap::Args)]
struct RdsArgs {
    /// RDS instance hostname (required for --type rds).
    #[arg(long)]
    rds_hostname: Option<String>,
    /// Database port (default: 5432, for --type rds).
    #[arg(long, default_value = "5432")]
    rds_port: u16,
    /// Database username (required for --type rds).
    #[arg(long)]
    rds_username: Option<String>,
    /// AWS region (auto-detected from AWS profile or env if not specified, for --type rds).
    #[arg(long)]
    rds_region: Option<String>,
}

impl RdsArgs {
    fn to_options(&self) -> commands::exec::RdsOptions<'_> {
        commands::exec::RdsOptions {
            hostname: self.rds_hostname.as_deref(),
            port: self.rds_port,
            username: self.rds_username.as_deref(),
            region: self.rds_region.as_deref(),
        }
    }
}

/// Shared Redshift CLI arguments for exec/env commands.
#[derive(clap::Args)]
struct RedshiftArgs {
    /// Redshift provisioned cluster ID (for --type redshift).
    #[arg(long, conflicts_with = "redshift_workgroup")]
    redshift_cluster_id: Option<String>,
    /// Redshift Serverless workgroup name (for --type redshift).
    #[arg(long, conflicts_with = "redshift_cluster_id")]
    redshift_workgroup: Option<String>,
    /// Redshift database name (for --type redshift).
    #[arg(long)]
    redshift_db_name: Option<String>,
    /// Credential duration in seconds, 900-3600 (for --type redshift provisioned).
    #[arg(long, value_parser = clap::value_parser!(u32).range(900..=3600))]
    redshift_duration: Option<u32>,
    /// AWS region (auto-detected from AWS profile or env if not specified, for --type redshift).
    #[arg(long)]
    redshift_region: Option<String>,
}

impl RedshiftArgs {
    fn to_options(&self) -> commands::exec::RedshiftOptions<'_> {
        commands::exec::RedshiftOptions {
            cluster_id: self.redshift_cluster_id.as_deref(),
            workgroup: self.redshift_workgroup.as_deref(),
            db_name: self.redshift_db_name.as_deref(),
            duration: self.redshift_duration,
            region: self.redshift_region.as_deref(),
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Enroll with browser-based OIDC + `WebAuthn` (recommended for new users).
    #[command(about = tr!("cmd-enroll-about"))]
    Enroll,
    /// Register an additional `YubiKey` (requires login first).
    #[command(about = tr!("cmd-register-about"))]
    Register {
        /// Human-readable name for this `YubiKey` (e.g., "My `YubiKey` 5").
        /// Defaults to "`YubiKey`" if not specified.
        #[arg(long, help = tr!("arg-register-name-help"))]
        name: Option<String>,
        /// Timeout in seconds for YubiKey detection (0 for no timeout).
        #[arg(long, default_value = "60", help = tr!("arg-register-timeout-help"))]
        timeout: u64,
    },
    /// Authenticate with your `YubiKey`.
    #[command(about = tr!("cmd-login-about"))]
    Login {
        /// Timeout in seconds for YubiKey detection (0 for no timeout).
        #[arg(long, default_value = "60", help = tr!("arg-login-timeout-help"))]
        timeout: u64,
    },
    /// Show current session status.
    #[command(about = tr!("cmd-status-about"))]
    Status {
        /// Output format.
        #[arg(long, value_enum, help = tr!("arg-status-format-help"))]
        format: Option<commands::status::OutputFormat>,
    },
    /// End your current session.
    #[command(about = tr!("cmd-logout-about"))]
    Logout,
    /// Output credential environment variables for `eval`.
    ///
    /// Usage: `eval "$(vouch env --type aws --shell bash --role <ARN>)"`
    #[command(about = tr!("cmd-env-about"), long_about = tr!("cmd-env-long-about"))]
    Env {
        /// Credential type to export.
        #[arg(long = "type", help = tr!("arg-env-type-help"))]
        credential_type: commands::CredentialType,
        /// Shell syntax to emit.
        #[arg(long, default_value = "bash", help = tr!("arg-env-shell-help"))]
        shell: commands::env::Shell,
        /// AWS IAM role ARN (required for --type aws).
        #[arg(long, help = tr!("arg-env-role-help"))]
        role: Option<String>,
        #[command(flatten)]
        codeartifact: CodeArtifactArgs,
        #[command(flatten)]
        rds: RdsArgs,
        #[command(flatten)]
        redshift: RedshiftArgs,
    },
    /// Output a shell hook for ambient auth status.
    ///
    /// Add `eval "$(vouch init bash)"` to your shell profile.
    #[command(about = tr!("cmd-init-about"), long_about = tr!("cmd-init-long-about"))]
    Init {
        /// Shell to generate hook for.
        #[arg(help = tr!("arg-init-shell-help"))]
        shell: commands::init::Shell,
    },
    /// Manage registered security keys.
    ///
    /// Without a subcommand, opens an interactive menu.
    #[command(about = tr!("cmd-keys-about"), long_about = tr!("cmd-keys-long-about"))]
    Keys {
        #[command(subcommand)]
        command: Option<KeysCommands>,
    },
    /// Run a command with Vouch-provided credentials in the environment.
    #[command(about = tr!("cmd-exec-about"))]
    Exec {
        /// Credential type to inject.
        #[arg(long = "type", value_enum, help = tr!("arg-exec-type-help"))]
        credential_type: commands::CredentialType,
        /// AWS IAM role ARN (required for --type aws).
        #[arg(long, help = tr!("arg-exec-role-help"))]
        role: Option<String>,
        #[command(flatten)]
        codeartifact: CodeArtifactArgs,
        #[command(flatten)]
        rds: RdsArgs,
        #[command(flatten)]
        redshift: RedshiftArgs,
        /// Command and arguments to execute.
        #[arg(trailing_var_arg = true, required = true, help = tr!("arg-exec-command-help"))]
        command: Vec<String>,
    },
    /// Obtain credentials for various services.
    #[command(about = tr!("cmd-credential-about"))]
    Credential {
        #[command(subcommand)]
        command: CredentialCommands,
    },
    /// Configure integrations.
    #[command(about = tr!("cmd-setup-about"))]
    Setup {
        #[command(subcommand)]
        command: SetupCommands,
    },
    /// AWS Management Console access.
    #[command(about = tr!("cmd-aws-about"))]
    Aws {
        #[command(subcommand)]
        command: AwsCommands,
    },
    /// Generate shell completions.
    #[command(about = tr!("cmd-completions-about"))]
    Completions(commands::completions::CompletionsArgs),
    /// Check your Vouch environment for common issues.
    #[command(about = tr!("cmd-doctor-about"))]
    Doctor {
        /// Suppress output (exit code only).
        #[arg(short, long, help = tr!("arg-doctor-quiet-help"))]
        quiet: bool,
        /// Output as JSON.
        #[arg(long, help = tr!("arg-doctor-json-help"))]
        json: bool,
    },
    /// Show device posture signals (what the CLI detects about this machine).
    #[command(about = tr!("cmd-posture-about"))]
    Posture {
        /// Output format.
        #[arg(long, value_enum, default_value = "text", help = tr!("arg-posture-format-help"))]
        format: commands::posture::OutputFormat,
    },
    /// Run diagnostic test of YubiKey registration + authentication (bypasses server).
    ///
    /// Not available on Windows: depends on the CTAP2 protocol which Windows
    /// blocks for non-elevated processes.
    #[cfg(not(target_os = "windows"))]
    #[command(
        about = tr!("cmd-diag-about"),
        long_about = tr!("cmd-diag-long-about"),
        hide = true,
    )]
    Diag(commands::diag::DiagArgs),
}

impl Commands {
    /// Whether this command contacts the server (and thus needs URL security checks).
    fn uses_server(&self) -> bool {
        match self {
            Commands::Aws { command } => {
                matches!(command, AwsCommands::Console(_))
            }
            #[cfg(not(target_os = "windows"))]
            Commands::Diag(_) => false,
            // Logout POSTs token + client_assertion to /oauth/revoke — it
            // contacts the server and must receive HTTPS enforcement.
            Commands::Completions(_) | Commands::Init { .. } | Commands::Posture { .. } => false,
            _ => true,
        }
    }
}

use commands::aws::AwsCommands;
use commands::credential::CredentialCommands;
use commands::keys::KeysCommands;
use commands::setup::SetupCommands;
use server_url::InsecureOptIn;

/// Stack reserve for the thread that runs the CLI. Building the clap command
/// tree in an unoptimized build needs more than the 1 MiB Windows reserves
/// for the process main thread (Unix reserves 8 MiB), so all work runs on a
/// spawned thread with an explicit 8 MiB stack.
const MAIN_THREAD_STACK_SIZE: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    match std::thread::Builder::new()
        .name("vouch-main".to_string())
        .stack_size(MAIN_THREAD_STACK_SIZE)
        .spawn(tokio_main)
    {
        Ok(handle) => handle.join().unwrap_or(ExitCode::FAILURE),
        // Could not spawn a thread: fall back to the main thread, which has
        // enough stack everywhere except Windows debug builds.
        Err(_) => tokio_main(),
    }
}

#[tokio::main]
async fn tokio_main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            vouch_cli::tr_eprintln!("cli-error-prefix", error = format!("{err:#}"));
            exit_code::classify(&err)
        }
    }
}

/// Initialize the process-wide DNS-over-HTTPS resolver and the keyring store.
fn init_process_services(config: Option<&config::Config>) -> Result<()> {
    // Initialize the process-wide DNS-over-HTTPS resolver from config + env
    // before any HTTP client is constructed (including from helper-binary
    // dispatch). Hard-fails if DoH is configured but unavailable.
    dns::init(config)?;

    // Register the platform-native keyring store. Non-fatal: keychain access
    // already falls back to file storage in fapi::key_store when unavailable.
    if let Err(e) = key_store::init_default_store() {
        tracing::debug!("Could not initialize keyring store: {e}");
    }
    Ok(())
}

/// Process-wide initialization plus helper-binary dispatch.
///
/// Initializes DNS-over-HTTPS and the keyring store, then checks whether
/// the process was invoked via symlink as one of the helper binaries
/// (docker credential helper, git-remote-codecommit, keyring, pnpm token
/// helper) or by Cargo as its credential provider (`--cargo-plugin`).
/// Returns `true` if a helper handled the invocation and the process should
/// exit.
async fn init_and_dispatch_helper_binaries(config: Option<&config::Config>) -> Result<bool> {
    if check_cargo_plugin_invocation(config).await? {
        return Ok(true);
    }

    let argv0 = std::env::args().next().unwrap_or_default();

    init_process_services(config)?;

    if check_docker_credential_invocation(&argv0).await? {
        return Ok(true);
    }
    if check_git_remote_codecommit_invocation(&argv0).await? {
        return Ok(true);
    }
    if check_keyring_invocation(&argv0).await? {
        return Ok(true);
    }
    if check_pnpm_tokenhelper_invocation(&argv0).await? {
        return Ok(true);
    }
    Ok(false)
}

/// Resolve the server URL from `--server`, config, or the default, and
/// validate/normalize it.
///
/// Server-using commands receive the validated URL they will contact. Offline
/// commands — the variants for which [`Commands::uses_server`] is `false`
/// (`completions`, `init`, `posture`, `diag`) — never contact the server, so
/// they skip validation entirely: a malformed `--server`, `VOUCH_SERVER`, or
/// config `server_url` cannot abort them. Their handlers take no server
/// argument and never read the value, so [`server_url::ServerUrl::default_url`]
/// stands in for it. (`logout` posts to `/oauth/revoke`, so it is server-using;
/// a prior revision of this comment listed it as offline, which was stale.)
fn resolve_server_url(cli: &Cli, config: &config::Config) -> Result<server_url::ServerUrl> {
    if !cli.command.uses_server() {
        return Ok(server_url::ServerUrl::default_url());
    }

    let server_raw = cli
        .server
        .clone()
        .or_else(|| config.server_url().map(String::from))
        .unwrap_or_else(|| server_url::DEFAULT_SERVER_URL.to_string());

    Ok(server_url::ServerUrl::parse(
        &server_raw,
        cli.allow_insecure,
    )?)
}

/// Inner entry point that returns `anyhow::Result`.
#[expect(
    clippy::too_many_lines,
    reason = "single dispatch match over all CLI subcommands"
)]
async fn run() -> Result<()> {
    // Relocate any legacy ~/.vouch/ files into the XDG base directories before
    // the config is read. Idempotent and a no-op once migrated / for new installs.
    paths::migrate_legacy_layout();

    let config = config::Config::load();

    if init_and_dispatch_helper_binaries(config.as_ref().ok()).await? {
        return Ok(());
    }

    // Install the negotiated locale into the OnceLock before `Cli::parse()`
    // expands the `tr!()` calls embedded in the clap derive attributes. The
    // pre-scan honors `--lang` from argv since clap hasn't parsed it yet.
    let preferred = i18n::preresolve_lang_from_argv_and_env();
    i18n::init(preferred)?;

    // On Windows, a bare `vouch` prints help and exits 0: the winget
    // validation pipeline runs the portable exe with no arguments and flags
    // any nonzero exit code in its report. Unix keeps clap's conventional
    // usage-error exit code 2 for a missing subcommand.
    if cfg!(windows) && std::env::args_os().len() == 1 {
        Cli::command().print_long_help()?;
        return Ok(());
    }

    let cli = Cli::parse();

    style::init(cli.color);

    // Initialize logging: RUST_LOG env wins if set (so trace/per-target filters
    // work for debugging); otherwise --verbose → debug, default warn.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        if cli.verbose {
            EnvFilter::new("debug")
        } else {
            EnvFilter::new("warn")
        }
    });
    // Route tracing to stderr so stdout stays pure for subcommands whose
    // output is parsed by callers. The credential helpers (`credential pip`,
    // `credential codeartifact`, `credential docker`) print credentials to
    // stdout; on Windows they are reached through batch wrappers that run the
    // normal clap subcommand path (after this subscriber is installed),
    // unlike the Unix argv0-symlink dispatch which returns before init. A
    // warn-level event emitted mid-fetch (e.g. a corrupt FAPI key on disk,
    // keychain access failure, or server clock skew) would otherwise land on
    // stdout ahead of the credential and corrupt pip's `json.loads(stdout)`
    // / uv's line-split parsing. Mirrors `vouch-server`'s stderr writer.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();

    let config = config?;
    let server = resolve_server_url(&cli, &config)?;
    let server = &server;
    let opt_in = InsecureOptIn::Cli(cli.allow_insecure);

    match cli.command {
        Commands::Enroll => commands::enroll::run(server).await,
        Commands::Register { name, timeout } => {
            commands::register::run(server, name.as_deref(), timeout).await
        }
        Commands::Login { timeout } => commands::login::run(server, timeout).await,
        Commands::Status { format } => {
            commands::status::run(server, opt_in, format.unwrap_or_default()).await
        }
        Commands::Logout => commands::logout::run(server).await,
        Commands::Env {
            credential_type,
            shell,
            role,
            codeartifact,
            rds,
            redshift,
        } => {
            commands::env::run(
                server,
                &credential_type,
                &shell,
                role.as_deref(),
                codeartifact.to_options(),
                rds.to_options(),
                redshift.to_options(),
            )
            .await
        }
        Commands::Init { shell } => commands::init::run(&shell),
        Commands::Keys { command } => match command {
            None => commands::keys::interactive(server).await,
            Some(KeysCommands::List { json }) => commands::keys::list(server, json).await,
            Some(KeysCommands::Remove { id, force }) => {
                commands::keys::remove(server, &id, force).await
            }
            Some(KeysCommands::Rename { id, name }) => {
                commands::keys::rename(server, &id, &name).await
            }
        },
        Commands::Exec {
            credential_type,
            role,
            codeartifact,
            rds,
            redshift,
            command,
        } => {
            commands::exec::run(
                server,
                &credential_type,
                role.as_deref(),
                &command,
                codeartifact.to_options(),
                rds.to_options(),
                redshift.to_options(),
            )
            .await
        }
        Commands::Credential { command } => match command {
            CredentialCommands::Aws {
                role,
                account,
                permission_set,
                via,
                idc_application,
            } => {
                commands::credential::aws::run(
                    server,
                    role.as_deref(),
                    account.as_deref(),
                    permission_set.as_deref(),
                    via.as_deref(),
                    idc_application.as_deref(),
                )
                .await
            }
            CredentialCommands::Ssh { key, force } => {
                commands::credential::ssh::run(server, key.as_deref(), force).await
            }
            CredentialCommands::Github { operation } => {
                commands::credential::github::run(&operation, opt_in).await
            }
            CredentialCommands::Docker { operation, profile } => {
                commands::credential::docker::run(&operation, profile.as_deref(), opt_in).await
            }
            CredentialCommands::Codecommit { operation, profile } => {
                commands::credential::codecommit::run(&operation, profile.as_deref(), opt_in).await
            }
            CredentialCommands::Pip(args) => commands::credential::pip::run(&args, opt_in).await,
            CredentialCommands::Eks {
                cluster_name,
                region,
                role,
            } => {
                commands::credential::eks::run(
                    server,
                    &cluster_name,
                    region.as_deref(),
                    role.as_deref(),
                )
                .await
            }
            CredentialCommands::K8s { cluster, audience } => {
                commands::credential::kubernetes::run(server, &cluster, audience.as_deref()).await
            }
            CredentialCommands::Rds {
                hostname,
                port,
                username,
                region,
                role,
            } => {
                commands::credential::rds::run(
                    server,
                    &hostname,
                    port,
                    &username,
                    region.as_deref(),
                    role.as_deref(),
                )
                .await
            }
            CredentialCommands::Redshift {
                cluster_id,
                workgroup,
                db_name,
                region,
                role,
                duration,
            } => {
                let target = commands::credential::redshift::resolve_target(
                    cluster_id.as_deref(),
                    workgroup.as_deref(),
                    duration,
                )?;
                commands::credential::redshift::run(
                    server,
                    target,
                    db_name.as_deref(),
                    region.as_deref(),
                    role.as_deref(),
                )
                .await
            }
            CredentialCommands::Anthropic {} => commands::credential::anthropic::run(server).await,
            CredentialCommands::Openai {} => commands::credential::openai::run(server).await,
            CredentialCommands::Token {} => commands::credential::token::run().await,
            CredentialCommands::Codeartifact {
                domain,
                domain_owner,
                region,
                domain_profile,
                profile,
            } => {
                commands::credential::codeartifact::run(
                    server,
                    domain.as_deref(),
                    domain_owner.as_deref(),
                    region.as_deref(),
                    domain_profile.as_deref(),
                    profile.as_deref(),
                )
                .await
            }
        },
        Commands::Setup { command } => match command {
            SetupCommands::Aws {
                profile,
                role,
                management_role,
                identity_center_application,
                region,
                discover,
            } => {
                commands::setup::aws::run(commands::setup::aws::SetupAwsArgs {
                    profile: profile.as_deref(),
                    role_arn: role.as_deref(),
                    management_role: management_role.as_deref(),
                    identity_center_application: identity_center_application.as_deref(),
                    region: region.as_deref(),
                    discover,
                    server,
                })
                .await
            }
            SetupCommands::Ssh { hosts } => {
                commands::setup::ssh::run(server, hosts.as_deref()).await
            }
            SetupCommands::Github { host, configure } => {
                commands::setup::github::run(server, &host, configure).await
            }
            SetupCommands::Eks {
                cluster,
                region,
                profile,
                kubeconfig,
            } => {
                commands::setup::eks::run(
                    server,
                    &cluster,
                    region.as_deref(),
                    profile.as_deref(),
                    kubeconfig.as_deref(),
                )
                .await
            }
            SetupCommands::K8s {
                cluster,
                server: k8s_server,
                certificate_authority,
                audience,
                kubeconfig,
            } => {
                commands::setup::kubernetes::run(
                    server.as_str(),
                    &cluster,
                    &k8s_server,
                    certificate_authority.as_deref(),
                    audience.as_deref(),
                    kubeconfig.as_deref(),
                )
                .await
            }
            SetupCommands::Ssm {
                profile,
                region,
                hosts,
                force,
            } => {
                commands::setup::ssm::run(profile.as_deref(), region.as_deref(), &hosts, force)
                    .await
            }
            SetupCommands::Docker {
                registries,
                configure,
                profile,
            } => commands::setup::docker::run(&registries, configure, profile.as_deref()).await,
            SetupCommands::Codecommit {
                region,
                profile,
                configure,
            } => {
                commands::setup::codecommit::run(region.as_deref(), profile.as_deref(), configure)
                    .await
            }
            SetupCommands::Anthropic {
                federation_rule_id,
                organization_id,
                service_account_id,
                workspace_id,
                audience,
                token_endpoint,
            } => {
                commands::setup::anthropic::run(commands::setup::anthropic::SetupArgs {
                    federation_rule_id: &federation_rule_id,
                    organization_id: &organization_id,
                    service_account_id: &service_account_id,
                    workspace_id: &workspace_id,
                    audience: audience.as_deref(),
                    token_endpoint: token_endpoint.as_deref(),
                })
                .await
            }
            SetupCommands::Openai {
                identity_provider_id,
                service_account_id,
                audience,
                token_endpoint,
                force,
            } => {
                commands::setup::openai::run(commands::setup::openai::SetupArgs {
                    identity_provider_id: &identity_provider_id,
                    service_account_id: &service_account_id,
                    audience: audience.as_deref(),
                    token_endpoint: token_endpoint.as_deref(),
                    force,
                })
                .await
            }
            SetupCommands::Codeartifact {
                tool,
                domain,
                domain_owner,
                region,
                repository,
                domain_profile,
                profile,
            } => {
                let target = commands::credential::codeartifact::resolve_codeartifact_params(
                    domain.as_deref(),
                    domain_owner.as_deref(),
                    region.as_deref(),
                    domain_profile.as_deref(),
                    profile.as_deref(),
                )?;
                commands::setup::codeartifact::run(
                    server,
                    tool,
                    &target,
                    &repository,
                    domain_profile.as_deref(),
                )
                .await
            }
        },
        Commands::Aws { command } => match command {
            AwsCommands::Console(args) => commands::aws::console::run(server, args).await,
        },
        Commands::Completions(args) => {
            let mut cmd = Cli::command();
            commands::completions::run(&args, &mut cmd);
            Ok(())
        }
        Commands::Doctor { quiet, json } => commands::doctor::run(server, quiet, json).await,
        Commands::Posture { format } => commands::posture::run(format),
        #[cfg(not(target_os = "windows"))]
        Commands::Diag(args) => commands::diag::run(args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::credential::aws::test_support::ENV_LOCK;

    // -- VOUCH_ALLOW_INSECURE --

    /// `VOUCH_ALLOW_INSECURE` is parsed by `vouch_common::parse_allow_insecure`,
    /// the function the agent reads it with. `1`, the value the CLI's own
    /// messages give, parses on every subcommand, `0` and `false` refuse, and
    /// an unrecognized value is a parse error rather than either answer.
    #[tokio::test]
    #[expect(
        unsafe_code,
        reason = "env mutation under ENV_LOCK; the prior value is restored before asserting"
    )]
    async fn test_allow_insecure_env_values() {
        let _guard = ENV_LOCK.lock().await;
        let prior = std::env::var_os("VOUCH_ALLOW_INSECURE");
        let mut outcomes = Vec::new();
        for value in ["1", "true", "0", "false", "maybe"] {
            // SAFETY: ENV_LOCK serialises env mutation in this test binary.
            unsafe { std::env::set_var("VOUCH_ALLOW_INSECURE", value) };
            let parsed = Cli::try_parse_from(["vouch", "doctor"]).map(|cli| cli.allow_insecure);
            outcomes.push((value, parsed.ok()));
        }
        // SAFETY: as above; restores the prior value before any assertion.
        unsafe {
            match prior {
                Some(value) => std::env::set_var("VOUCH_ALLOW_INSECURE", value),
                None => std::env::remove_var("VOUCH_ALLOW_INSECURE"),
            }
        }

        assert_eq!(
            outcomes,
            vec![
                ("1", Some(true)),
                ("true", Some(true)),
                ("0", Some(false)),
                ("false", Some(false)),
                ("maybe", None),
            ]
        );
    }

    /// The `--allow-insecure` flag still takes no value. Holds `ENV_LOCK`
    /// because clap also reads `VOUCH_ALLOW_INSECURE`.
    #[tokio::test]
    async fn test_allow_insecure_flag() {
        let _guard = ENV_LOCK.lock().await;
        let parsed = Cli::try_parse_from(["vouch", "--allow-insecure", "doctor"])
            .map(|cli| cli.allow_insecure)
            .ok();
        assert_eq!(parsed, Some(true));
    }

    // `credential aws --idc-application` is read only on the Identity Center
    // path, so a parse that would route to STS must fail instead of dropping it.
    /// Holds `ENV_LOCK`: `Cli` reads `VOUCH_ALLOW_INSECURE`, which another
    /// test sets to an invalid value, so an unlocked parse can fail on it.
    #[tokio::test]
    async fn test_credential_aws_idc_application_requires_identity_center_path() {
        let _guard = ENV_LOCK.lock().await;
        let idc = "arn:aws:sso::123456789012:application/ssoins-abc/apl-xyz";
        let kind = |args: &[&str]| Cli::try_parse_from(args).err().map(|e| e.kind());

        assert_eq!(
            kind(&[
                "vouch",
                "credential",
                "aws",
                "--role",
                "arn:aws:iam::1:role/r",
                "--idc-application",
                idc
            ]),
            Some(clap::error::ErrorKind::ArgumentConflict)
        );
        assert_eq!(
            kind(&["vouch", "credential", "aws", "--idc-application", idc]),
            Some(clap::error::ErrorKind::MissingRequiredArgument)
        );
        assert_eq!(
            kind(&[
                "vouch",
                "credential",
                "aws",
                "--account",
                "123456789012",
                "--permission-set",
                "Admin",
                "--idc-application",
                idc,
            ]),
            None
        );
    }

    // -- uses_server --

    /// Regression for #548: logout contacts /oauth/revoke and must be subject
    /// to HTTPS enforcement (`uses_server` must return `true`).
    #[test]
    fn test_logout_uses_server() {
        assert!(
            Commands::Logout.uses_server(),
            "Logout posts to /oauth/revoke; uses_server() must be true"
        );
    }

    /// Completions is a purely local operation and must not require a server URL.
    #[test]
    fn test_completions_does_not_use_server() {
        let args = commands::completions::CompletionsArgs {
            shell: clap_complete::Shell::Bash,
        };
        assert!(
            !Commands::Completions(args).uses_server(),
            "Completions is local; uses_server() must be false"
        );
    }

    // -- posture does not use server --

    #[test]
    fn test_posture_does_not_use_server() {
        assert!(
            !Commands::Posture {
                format: commands::posture::OutputFormat::Text
            }
            .uses_server(),
            "Posture is local; uses_server() must be false"
        );
    }

    // -- docker-credential-vouch --

    #[test]
    fn test_docker_credential_argv0_unix_path() {
        assert!(is_docker_credential_argv0(
            "/home/user/.local/bin/docker-credential-vouch"
        ));
    }

    #[test]
    fn test_docker_credential_argv0_bare_name() {
        assert!(is_docker_credential_argv0("docker-credential-vouch"));
    }

    #[test]
    fn test_docker_credential_argv0_windows_exe() {
        assert!(is_docker_credential_argv0("docker-credential-vouch.exe"));
    }

    #[test]
    fn test_docker_credential_argv0_no_match() {
        assert!(!is_docker_credential_argv0("vouch"));
        assert!(!is_docker_credential_argv0("docker-credential-ecr"));
        assert!(!is_docker_credential_argv0(""));
    }

    // -- cargo credential provider --

    #[test]
    fn test_cargo_plugin_argv1() {
        use std::ffi::OsStr;
        assert!(is_cargo_plugin_argv1(Some(OsStr::new("--cargo-plugin"))));
        assert!(!is_cargo_plugin_argv1(Some(OsStr::new("--cargo-plugin=1"))));
        assert!(!is_cargo_plugin_argv1(Some(OsStr::new("credential"))));
        assert!(!is_cargo_plugin_argv1(None));
    }

    #[cfg(unix)]
    #[test]
    fn test_cargo_plugin_argv1_non_utf8() {
        use std::os::unix::ffi::OsStrExt;
        assert!(!is_cargo_plugin_argv1(Some(std::ffi::OsStr::from_bytes(
            b"\xff"
        ))));
    }

    // -- git-remote-codecommit --

    #[test]
    fn test_git_remote_codecommit_argv0_unix_path() {
        assert!(is_git_remote_codecommit_argv0(
            "/home/user/.local/bin/git-remote-codecommit"
        ));
    }

    #[test]
    fn test_git_remote_codecommit_argv0_bare_name() {
        assert!(is_git_remote_codecommit_argv0("git-remote-codecommit"));
    }

    #[test]
    fn test_git_remote_codecommit_argv0_no_match() {
        assert!(!is_git_remote_codecommit_argv0("vouch"));
        assert!(!is_git_remote_codecommit_argv0("codecommit"));
        assert!(!is_git_remote_codecommit_argv0(""));
    }

    #[test]
    fn test_git_remote_codecommit_argv0_exe_suffix() {
        assert!(is_git_remote_codecommit_argv0(
            "/home/user/.local/bin/git-remote-codecommit.exe"
        ));
        assert!(is_git_remote_codecommit_argv0(
            r"C:\Users\user\.local\bin\git-remote-codecommit.exe"
        ));
    }

    /// The helper-argv0 arm of `is_git_remote_codecommit_invocation` fires
    /// regardless of platform or the env var: a symlinked argv0 is the
    /// primary, always-on detection signal.
    #[test]
    fn test_is_git_remote_codecommit_invocation_helper_argv0() {
        assert!(is_git_remote_codecommit_invocation(
            "/home/user/.local/bin/git-remote-codecommit"
        ));
        assert!(is_git_remote_codecommit_invocation("git-remote-codecommit"));
        assert!(is_git_remote_codecommit_invocation(
            r"C:\tools\git-remote-codecommit.exe"
        ));
    }

    /// On non-Windows a normal `vouch` argv0 is never a remote-helper
    /// invocation, no matter what `VOUCH_GIT_REMOTE_CODECOMMIT` holds: the
    /// env-var arm is dead code off-Windows. Regression for the cross-platform
    /// dispatch bug from b2838ba8, which honored the env var everywhere.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_is_git_remote_codecommit_invocation_normal_argv0_unix() {
        assert!(
            !is_git_remote_codecommit_invocation("vouch"),
            "a normal vouch argv0 must not be detected as a remote helper on non-Windows"
        );
        assert!(
            !is_git_remote_codecommit_invocation("/usr/local/bin/vouch"),
            "a normal vouch argv0 must not be detected as a remote helper on non-Windows"
        );
    }

    /// Regression for b2838ba8: with the env-var fallback gated to Windows, no
    /// value of `VOUCH_GIT_REMOTE_CODECOMMIT` may hijack a normal `vouch`
    /// invocation into the CodeCommit remote-helper dispatch path on
    /// non-Windows. Before the fix, `=1` drove `vouch status`, `vouch --help`,
    /// etc. into a remote-helper usage/URL error.
    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[expect(
        unsafe_code,
        reason = "env mutation under ENV_LOCK; the prior value is restored before asserting"
    )]
    async fn test_env_var_does_not_hijack_normal_invocation_on_unix() {
        let _guard = ENV_LOCK.lock().await;
        let prior = std::env::var_os("VOUCH_GIT_REMOTE_CODECOMMIT");

        let mut hijacked = false;
        for value in ["1", "0", "true", "false", "yes", ""] {
            // SAFETY: ENV_LOCK serialises env mutation in this test binary.
            unsafe {
                std::env::set_var("VOUCH_GIT_REMOTE_CODECOMMIT", value);
            }
            // `unwrap_or(true)` turns the pre-fix usage/network error into a
            // failing assertion, so only `Ok(false)` clears the check.
            let handled = check_git_remote_codecommit_invocation("vouch")
                .await
                .unwrap_or(true);
            hijacked = hijacked || handled;
        }
        // SAFETY: as above; restore the prior value before asserting.
        unsafe {
            match prior {
                Some(value) => std::env::set_var("VOUCH_GIT_REMOTE_CODECOMMIT", value),
                None => std::env::remove_var("VOUCH_GIT_REMOTE_CODECOMMIT"),
            }
        }

        assert!(
            !hijacked,
            "VOUCH_GIT_REMOTE_CODECOMMIT must not dispatch the CodeCommit remote helper on non-Windows"
        );
    }

    /// On Windows the env-var arm is intentionally kept so the batch wrapper
    /// (which cannot be detected via argv0) can signal a helper invocation.
    /// Only the exact value `1` triggers dispatch; other values are ignored.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[expect(
        unsafe_code,
        reason = "env mutation under ENV_LOCK; the prior value is restored before asserting"
    )]
    async fn test_env_var_value_one_honored_on_windows() {
        let _guard = ENV_LOCK.lock().await;
        let prior = std::env::var_os("VOUCH_GIT_REMOTE_CODECOMMIT");
        // SAFETY: ENV_LOCK serialises env mutation in this test binary.
        unsafe {
            std::env::set_var("VOUCH_GIT_REMOTE_CODECOMMIT", "1");
        }
        let detected = is_git_remote_codecommit_invocation("vouch");
        // SAFETY: as above; restore the prior value before asserting.
        unsafe {
            match prior {
                Some(value) => std::env::set_var("VOUCH_GIT_REMOTE_CODECOMMIT", value),
                None => std::env::remove_var("VOUCH_GIT_REMOTE_CODECOMMIT"),
            }
        }
        assert!(
            detected,
            "on Windows the batch wrapper's VOUCH_GIT_REMOTE_CODECOMMIT=1 must be honored"
        );
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[expect(
        unsafe_code,
        reason = "env mutation under ENV_LOCK; the prior value is restored before asserting"
    )]
    async fn test_env_var_non_one_values_ignored_on_windows() {
        let _guard = ENV_LOCK.lock().await;
        let prior = std::env::var_os("VOUCH_GIT_REMOTE_CODECOMMIT");

        let mut detected = false;
        for value in ["0", "true", "false", "yes", ""] {
            // SAFETY: ENV_LOCK serialises env mutation in this test binary.
            unsafe {
                std::env::set_var("VOUCH_GIT_REMOTE_CODECOMMIT", value);
            }
            detected = detected || is_git_remote_codecommit_invocation("vouch");
        }
        // SAFETY: as above; restore the prior value before asserting.
        unsafe {
            match prior {
                Some(value) => std::env::set_var("VOUCH_GIT_REMOTE_CODECOMMIT", value),
                None => std::env::remove_var("VOUCH_GIT_REMOTE_CODECOMMIT"),
            }
        }
        assert!(
            !detected,
            "only '1' may trigger remote-helper dispatch on Windows; other values must be ignored"
        );
    }

    // -- keyring --

    #[test]
    fn test_keyring_argv0_bare_name() {
        assert!(is_keyring_argv0("keyring"));
    }

    #[test]
    fn test_keyring_argv0_unix_full_path() {
        assert!(is_keyring_argv0("/home/user/.local/bin/keyring"));
    }

    #[test]
    fn test_keyring_argv0_windows_backslash() {
        assert!(is_keyring_argv0(r"C:\Users\user\.local\bin\keyring"));
    }

    #[test]
    fn test_keyring_argv0_exe_suffix() {
        assert!(is_keyring_argv0("/usr/local/bin/keyring.exe"));
        assert!(is_keyring_argv0(r"C:\bin\keyring.exe"));
    }

    #[test]
    fn test_keyring_argv0_no_match_vouch() {
        assert!(!is_keyring_argv0("vouch"));
    }

    #[test]
    fn test_keyring_argv0_no_match_substring() {
        assert!(!is_keyring_argv0("keyring-extra"));
        assert!(!is_keyring_argv0("/bin/keyring-extra"));
        assert!(!is_keyring_argv0("python-keyring"));
    }

    #[test]
    fn test_keyring_argv0_no_match_empty() {
        assert!(!is_keyring_argv0(""));
    }

    // -- vouch-pnpm-tokenhelper --

    #[test]
    fn test_pnpm_tokenhelper_argv0_unix_full_path() {
        assert!(is_pnpm_tokenhelper_argv0(
            "/home/user/.local/bin/vouch-pnpm-tokenhelper"
        ));
    }

    #[test]
    fn test_pnpm_tokenhelper_argv0_bare_name() {
        assert!(is_pnpm_tokenhelper_argv0("vouch-pnpm-tokenhelper"));
    }

    #[test]
    fn test_pnpm_tokenhelper_argv0_exe_suffix() {
        assert!(is_pnpm_tokenhelper_argv0("vouch-pnpm-tokenhelper.exe"));
    }

    #[test]
    fn test_pnpm_tokenhelper_argv0_no_match_partial() {
        assert!(!is_pnpm_tokenhelper_argv0("pnpm-tokenhelper"));
        assert!(!is_pnpm_tokenhelper_argv0("tokenhelper"));
        assert!(!is_pnpm_tokenhelper_argv0("vouch"));
        assert!(!is_pnpm_tokenhelper_argv0(""));
    }

    // -- resolve_server_url + offline dispatch --

    /// `--server auth.internal` drops the `https://` scheme — the natural typo
    /// for `VOUCH_SERVER`/`--server`. `url::Url::parse` rejects it as "relative
    /// URL without a base", which must abort server-using commands but must not
    /// even be attempted for offline commands. Existing tests pin
    /// `uses_server()` for `logout`, `completions`, and `posture`; this pins
    /// `init` too. (`assert!` is avoided here because `panic_in_result_fn` is
    /// denied: `anyhow::ensure!` fails the test by returning `Err`.)
    #[tokio::test]
    async fn init_does_not_use_server() -> Result<()> {
        let _guard = ENV_LOCK.lock().await;
        let cli = Cli::try_parse_from(["vouch", "init", "bash"])?;
        anyhow::ensure!(
            !cli.command.uses_server(),
            "Init prints a shell hook; uses_server() must be false"
        );
        Ok(())
    }

    /// Offline commands skip server URL validation: a malformed `--server`
    /// cannot abort them, and the resolved (never-read) value is the default.
    #[tokio::test]
    async fn resolve_server_url_offline_commands_skip_malformed_url() -> Result<()> {
        let _guard = ENV_LOCK.lock().await;
        let config = config::Config::default();
        let cases: &[&[&str]] = &[
            &["vouch", "--server", "auth.internal", "completions", "bash"],
            &["vouch", "--server", "auth.internal", "init", "bash"],
            &["vouch", "--server", "auth.internal", "posture"],
        ];
        for args in cases {
            let cli = Cli::try_parse_from(*args)?;
            anyhow::ensure!(
                !cli.command.uses_server(),
                "{args:?}: offline command must report uses_server() == false"
            );
            let server = resolve_server_url(&cli, &config)?;
            anyhow::ensure!(
                server.as_str() == server_url::DEFAULT_SERVER_URL,
                "{args:?}: offline command must skip the malformed --server and resolve the default URL",
            );
        }
        Ok(())
    }

    /// `diag` bypasses the server entirely and must be treated as offline.
    /// Unix-only: the command is not built on Windows.
    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn resolve_server_url_diag_skips_malformed_url() -> Result<()> {
        let _guard = ENV_LOCK.lock().await;
        let cli = Cli::try_parse_from(["vouch", "--server", "auth.internal", "diag"])?;
        anyhow::ensure!(
            !cli.command.uses_server(),
            "diag bypasses the server; uses_server() must be false"
        );
        let config = config::Config::default();
        let server = resolve_server_url(&cli, &config)?;
        anyhow::ensure!(
            server.as_str() == server_url::DEFAULT_SERVER_URL,
            "diag must skip the malformed --server and resolve the default URL"
        );
        Ok(())
    }

    /// A server-using command must still reject a malformed `--server`: the
    /// offline-skip fix must not relax validation for commands that contact
    /// the server. `doctor` is server-using (not on the offline exemption
    /// list), so it fails inside `resolve_server_url` before any check runs.
    #[tokio::test]
    async fn resolve_server_url_server_command_rejects_malformed_url() -> Result<()> {
        let _guard = ENV_LOCK.lock().await;
        let cli = Cli::try_parse_from(["vouch", "--server", "auth.internal", "doctor"])?;
        anyhow::ensure!(
            cli.command.uses_server(),
            "doctor contacts the server; uses_server() must be true"
        );
        let config = config::Config::default();
        anyhow::ensure!(
            resolve_server_url(&cli, &config).is_err(),
            "server-using commands must still fail on a malformed server URL"
        );
        Ok(())
    }
}
