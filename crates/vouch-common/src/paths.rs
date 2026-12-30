// SPDX-License-Identifier: Apache-2.0 OR MIT
//! XDG Base Directory resolution for vouch-owned files.
//!
//! This module is the single source of truth for every path vouch reads or
//! writes under the user's home directory. It follows the
//! [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/)
//! and resolves XDG-style paths on **all** platforms — including macOS, where
//! `~/.config` is used rather than `~/Library/Application Support`. This
//! matches the convention of modern developer CLIs (`gh`, `git`, `starship`).
//!
//! | Data | Base (env → default) | Path |
//! |------|----------------------|------|
//! | config | `XDG_CONFIG_HOME` → `~/.config` | `<base>/vouch/` |
//! | state (cookies, audit log, agent log) | `XDG_STATE_HOME` → `~/.local/state` | `<base>/vouch/` |
//! | data (keyring fallback key) | `XDG_DATA_HOME` → `~/.local/share` | `<base>/vouch/` |
//! | cache (pid) | `XDG_CACHE_HOME` → `~/.cache` | `<base>/vouch/` |
//! | runtime (sockets) | `XDG_RUNTIME_DIR` → cache fallback | `<base>/vouch/` |
//! | helper binaries | `XDG_BIN_HOME` → `~/.local/bin` | `<base>/` |
//!
//! Per the spec, `XDG_*` values that are not absolute paths are ignored and the
//! default is used instead.
//!
//! [`home_dir`] and the [`xdg_config_home`] / [`xdg_data_home`] bases are also
//! exported. Those serve the inverse problem: locating the config of a tool
//! vouch configures on the user's behalf (pip, uv, docker, aws), where the
//! answer is whatever *that* tool documents, not vouch's layout.
//!
//! Earlier versions of vouch stored everything flat in `~/.vouch/`.
//! [`migrate_legacy_layout`] relocates those files into the directories above
//! on first run.

use crate::fs::restrict_dir;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Application sub-directory created under each XDG base directory.
const APP_DIR: &str = "vouch";

/// The user's home directory.
///
/// The one home-directory resolver for the workspace. `dirs::home_dir` reads
/// `$HOME` and falls back to `getpwuid_r` on Unix; on Windows it asks for
/// `FOLDERID_Profile` rather than trusting `%USERPROFILE%`. `std::env::home_dir`
/// does neither, so callers must not reach for it.
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    dirs::home_dir()
}

/// Resolve an XDG base directory from an env value and home directory.
///
/// If `env_val` is an absolute path it is used verbatim; otherwise the base is
/// `home` joined with `default_components`. Returns `None` only when a home
/// directory is required (env unset/relative) but cannot be determined.
fn resolve_base(
    env_val: Option<OsString>,
    home: Option<&Path>,
    default_components: &[&str],
) -> Option<PathBuf> {
    if let Some(val) = env_val {
        let candidate = PathBuf::from(val);
        if candidate.is_absolute() {
            return Some(candidate);
        }
    }
    let mut base = home?.to_path_buf();
    for component in default_components {
        base.push(component);
    }
    Some(base)
}

/// Resolve `<base>/vouch` for the given XDG variable and default location.
fn vouch_subdir(var: &str, default_components: &[&str]) -> Option<PathBuf> {
    let base = resolve_base(
        std::env::var_os(var),
        home_dir().as_deref(),
        default_components,
    )?;
    Some(base.join(APP_DIR))
}

/// Configuration directory: `<XDG_CONFIG_HOME|~/.config>/vouch`.
#[must_use]
pub fn config_dir() -> Option<PathBuf> {
    vouch_subdir("XDG_CONFIG_HOME", &[".config"])
}

/// State directory: `<XDG_STATE_HOME|~/.local/state>/vouch`.
///
/// Holds files that should persist between runs but are not user-edited
/// configuration: session cookies, the audit log, and the agent's log.
#[must_use]
pub fn state_dir() -> Option<PathBuf> {
    vouch_subdir("XDG_STATE_HOME", &[".local", "state"])
}

/// Data directory: `<XDG_DATA_HOME|~/.local/share>/vouch`.
#[must_use]
pub fn data_dir() -> Option<PathBuf> {
    vouch_subdir("XDG_DATA_HOME", &[".local", "share"])
}

/// Cache directory: `<XDG_CACHE_HOME|~/.cache>/vouch`.
#[must_use]
pub fn cache_dir() -> Option<PathBuf> {
    vouch_subdir("XDG_CACHE_HOME", &[".cache"])
}

/// Runtime directory: `<XDG_RUNTIME_DIR>/vouch`, used for Unix sockets.
///
/// `XDG_RUNTIME_DIR` is the correct home for sockets — it is a private,
/// `0700`, user-owned tmpfs cleared on logout. It is, however, only set on
/// Linux sessions managed by a login manager; on macOS and headless logins it
/// is absent, so we fall back to the cache directory (a short path that avoids
/// the ~104-byte `sun_path` limit on macOS).
#[must_use]
pub fn runtime_dir() -> Option<PathBuf> {
    if let Some(val) = std::env::var_os("XDG_RUNTIME_DIR") {
        let candidate = PathBuf::from(val);
        if candidate.is_absolute() {
            return Some(candidate.join(APP_DIR));
        }
    }
    cache_dir()
}

/// Directory for user-installed executables: `<XDG_BIN_HOME|~/.local/bin>`.
///
/// Holds the helper binaries vouch symlinks into place (`docker-credential-vouch`,
/// `git-remote-codecommit`, `keyring`, `vouch-pnpm-tokenhelper`). Unlike the
/// directories above there is no `vouch` sub-directory: the callers of these
/// helpers find them by name on `PATH`.
///
/// `XDG_BIN_HOME` is a widely-implemented convention rather than part of the
/// XDG Base Directory Specification, which defines only the four `*_HOME`
/// variables above and `XDG_RUNTIME_DIR`. As with those, it is honored on every
/// platform — `dirs::executable_dir()` yields `None` on macOS and Windows.
#[must_use]
pub fn executable_dir() -> Option<PathBuf> {
    resolve_base(
        std::env::var_os("XDG_BIN_HOME"),
        home_dir().as_deref(),
        &[".local", "bin"],
    )
}

/// XDG config base directory: `<XDG_CONFIG_HOME|~/.config>`.
///
/// The base itself, with no `vouch` sub-directory — for locating the config of
/// a *different* tool that resolves its own paths the XDG way (uv, and pip
/// everywhere but macOS). Use [`config_dir`] for vouch's own config.
#[must_use]
pub fn xdg_config_home() -> Option<PathBuf> {
    resolve_base(
        std::env::var_os("XDG_CONFIG_HOME"),
        home_dir().as_deref(),
        &[".config"],
    )
}

/// XDG data base directory: `<XDG_DATA_HOME|~/.local/share>`.
///
/// The counterpart to [`xdg_config_home`]; see that function for when to reach
/// for a base rather than [`data_dir`]. pip — alone among the tools vouch
/// configures — looks under the *data* base on macOS.
#[must_use]
pub fn xdg_data_home() -> Option<PathBuf> {
    resolve_base(
        std::env::var_os("XDG_DATA_HOME"),
        home_dir().as_deref(),
        &[".local", "share"],
    )
}

/// Path to the CLI configuration file (`<config>/vouch/config.json`).
#[must_use]
pub fn config_file() -> Option<PathBuf> {
    config_dir().map(|d| d.join("config.json"))
}

/// Path to the audit log (`<state>/vouch/audit.log`).
#[must_use]
pub fn audit_log_file() -> Option<PathBuf> {
    state_dir().map(|d| d.join("audit.log"))
}

/// Path to the FAPI client key fallback file (`<data>/vouch/client_key.json`).
///
/// The OS keychain remains the primary store; this file is only used when the
/// keychain is unavailable (CI, headless).
#[must_use]
pub fn client_key_file() -> Option<PathBuf> {
    data_dir().map(|d| d.join("client_key.json"))
}

/// Create or validate `dir` as a private, owner-only (`0700`) directory.
///
/// Validates with `lstat` before any write so a symlink planted at `dir` is
/// rejected without modifying its target. A missing final component is
/// created with `mkdir(2)` mode `0700` directly — never create-then-chmod —
/// which fails with `AlreadyExists` on a planted symlink instead of
/// following it. On the pre-existing branch a small lstat-to-chmod window
/// remains; closing it would need dirfd-relative operations (unsafe code or
/// a new dependency), and every supported layout puts `dir` under a
/// user-owned parent, so the residual race is defense-in-depth only.
///
/// # Errors
///
/// Returns an error if `dir` is a symlink, is not a directory, is owned by
/// another user, or cannot be created with owner-only permissions.
pub fn prepare_private_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(metadata) => return validate_private_dir(dir, &metadata),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match create_dir_owner_only(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Lost a create race — either a concurrent vouch process
            // (legitimate) or a just-planted symlink (validated next).
            validate_private_dir(dir, &std::fs::symlink_metadata(dir)?)
        }
        Err(e) => Err(e),
    }
}

/// Reject `dir` unless it is a non-symlink directory owned by the current
/// user, then tighten its mode to `0700` on Unix.
fn validate_private_dir(dir: &Path, metadata: &std::fs::Metadata) -> std::io::Result<()> {
    if metadata.file_type().is_symlink() {
        return Err(std::io::Error::other(format!(
            "{} is a symlink — refusing to use it (possible symlink attack)",
            dir.display()
        )));
    }
    if !metadata.is_dir() {
        return Err(std::io::Error::other(format!(
            "{} exists but is not a directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dir_uid = metadata.uid();
        let my_uid = current_uid();
        if dir_uid != my_uid {
            return Err(std::io::Error::other(format!(
                "{} is owned by UID {dir_uid}, but this process runs as UID {my_uid}",
                dir.display()
            )));
        }
    }
    restrict_dir(dir)
}

/// Create `dir` atomically with owner-only permissions (`mkdir(2)` with mode
/// `0700` on Unix — no separate chmod step for an attacker to race).
#[cfg(unix)]
fn create_dir_owner_only(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

/// Create `dir`; Windows has no mode bits, so this is a plain `mkdir`.
#[cfg(not(unix))]
fn create_dir_owner_only(dir: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new().create(dir)
}

/// Real UID of the current process.
#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "libc::getuid is always safe with no side effects"
)]
pub(crate) fn current_uid() -> u32 {
    // SAFETY: getuid() reads the process's real UID with no side effects.
    unsafe { libc::getuid() }
}

/// Move `from` to `to`, preserving permission bits.
///
/// Prefers an atomic `rename`. Falls back to copy + remove *only* when the
/// source and destination live on different filesystems (`EXDEV`). Any other
/// `rename` failure (permissions, transient I/O) is propagated so the source is
/// never deleted after a failed or partial move.
fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    if let Some(parent) = to.parent() {
        prepare_private_dir(parent)?;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "a move between XDG directories, not a replace of a user file"
    )]
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            // Cross-device rename: copy (preserves mode bits) then remove.
            std::fs::copy(from, to)?;
            std::fs::remove_file(from)
        }
        Err(e) => Err(e),
    }
}

/// Core migration routine: move each `(filename, destination)` out of
/// `legacy_dir`, skipping files that are absent or whose destination already
/// exists. Returns `true` if anything was moved.
fn migrate_layout(legacy_dir: &Path, dests: &[(&str, PathBuf)]) -> bool {
    let mut moved_any = false;
    for (name, dest) in dests {
        let src = legacy_dir.join(name);
        if !src.exists() || dest.exists() {
            continue;
        }
        match move_file(&src, dest) {
            Ok(()) => moved_any = true,
            Err(e) => {
                tracing::warn!(
                    "failed to migrate {} → {}: {e}",
                    src.display(),
                    dest.display()
                );
            }
        }
    }
    moved_any
}

/// Migrate legacy file layouts into the XDG directories.
///
/// Idempotent and best-effort. Covers two cases:
/// 1. The flat `~/.vouch/` directory used by older versions (config, cookie,
///    audit log, client key).
/// 2. The cache directory: older versions resolved `agent.pid`/`agent.log`
///    via `dirs::cache_dir()` (e.g. `~/Library/Caches` on macOS), which differs
///    from the XDG cache dir now used. Migrating the PID file lets an upgraded
///    agent detect a still-running old agent instead of starting a second one.
///    Later versions kept `agent.log` in the XDG cache dir; it now lives in the
///    state dir.
///
/// Sockets are intentionally *not* moved — they are runtime artifacts that are
/// recreated, and a running agent may still hold them. Safe to call
/// concurrently from the CLI and agent: each move is an atomic `rename` guarded
/// by a destination-exists check.
pub fn migrate_legacy_layout() {
    migrate_legacy_vouch_dir();
    migrate_legacy_cache_dir();
}

/// Migrate the legacy flat `~/.vouch/` directory (case 1 above).
#[expect(
    clippy::print_stderr,
    reason = "runs from the CLI and agent entrypoints before tracing is initialized"
)]
fn migrate_legacy_vouch_dir() {
    let Some(home) = home_dir() else {
        return;
    };
    let legacy_dir = home.join(".vouch");
    if !legacy_dir.exists() {
        return;
    }

    let Some(state) = state_dir() else { return };
    let mut dests: Vec<(&str, PathBuf)> = Vec::new();
    if let Some(p) = config_file() {
        dests.push(("config.json", p));
    }
    dests.push(("audit.log", state.join("audit.log")));
    dests.push(("audit.log.1", state.join("audit.log.1")));
    if let Some(p) = client_key_file() {
        dests.push(("client_key.json", p));
    }

    let moved = migrate_layout(&legacy_dir, &dests);

    // Best-effort cleanup: remove the legacy directory if it is now empty.
    // `remove_dir` fails (and is ignored) when sockets or other files remain.
    let _empty_removed = std::fs::remove_dir(&legacy_dir);

    if moved {
        eprintln!(
            "vouch: migrated files from {} to XDG base directories (~/.config/vouch, \
             ~/.local/state/vouch, ~/.local/share/vouch).",
            legacy_dir.display()
        );
    }
}

/// The cache directory used by older versions, via `dirs::cache_dir()`.
///
/// Equals [`cache_dir`] on Linux, but differs on macOS (`~/Library/Caches`) and
/// Windows (`%LOCALAPPDATA%`).
fn legacy_cache_dir() -> Option<PathBuf> {
    dirs::cache_dir().map(|c| c.join(APP_DIR))
}

/// Migrate `agent.pid`/`agent.log` out of the cache dirs (case 2 above).
fn migrate_legacy_cache_dir() {
    let (Some(legacy), Some(cache), Some(state)) = (legacy_cache_dir(), cache_dir(), state_dir())
    else {
        return;
    };
    migrate_cache_files(&legacy, &cache, &state);
}

/// Core cache migration: move `agent.log` to `state` from `cache`, or else from
/// `legacy_cache`, and `agent.pid` from `legacy_cache` to `cache`. Returns
/// `true` if anything was moved.
///
/// `legacy_cache` and `cache` are the same directory on Linux, where the PID
/// file is already in place.
fn migrate_cache_files(legacy_cache: &Path, cache: &Path, state: &Path) -> bool {
    let log = ("agent.log", state.join("agent.log"));
    let pid = ("agent.pid", cache.join("agent.pid"));
    let moved_current = migrate_layout(cache, std::slice::from_ref(&log));
    let moved_legacy = migrate_layout(legacy_cache, &[log, pid]);
    moved_current || moved_legacy
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    clippy::expect_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    #[test]
    fn resolve_base_prefers_absolute_env() {
        let home = PathBuf::from("/home/alice");
        // `is_absolute()` is platform-specific: on Windows a path needs a drive
        // (or UNC) prefix, so use a platform-appropriate absolute path.
        #[cfg(unix)]
        let abs = "/custom/config";
        #[cfg(windows)]
        let abs = r"C:\custom\config";
        let got = resolve_base(Some(OsString::from(abs)), Some(&home), &[".config"]);
        assert_eq!(got, Some(PathBuf::from(abs)));
    }

    #[test]
    fn resolve_base_ignores_relative_env() {
        let home = PathBuf::from("/home/alice");
        let got = resolve_base(
            Some(OsString::from("relative/path")),
            Some(&home),
            &[".config"],
        );
        assert_eq!(got, Some(PathBuf::from("/home/alice/.config")));
    }

    #[test]
    fn resolve_base_uses_default_when_env_unset() {
        let home = PathBuf::from("/home/alice");
        let got = resolve_base(None, Some(&home), &[".local", "state"]);
        assert_eq!(got, Some(PathBuf::from("/home/alice/.local/state")));
    }

    #[test]
    fn resolve_base_none_without_home() {
        assert_eq!(resolve_base(None, None, &[".config"]), None);
    }

    #[test]
    fn migrate_moves_files_and_preserves_mode() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let legacy = tmp.path().join(".vouch");
        std::fs::create_dir_all(&legacy)?;
        std::fs::write(legacy.join("config.json"), b"{}")?;
        std::fs::write(legacy.join("audit.log"), b"log")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                legacy.join("config.json"),
                std::fs::Permissions::from_mode(0o600),
            )?;
        }

        let config_dest = tmp.path().join(".config/vouch/config.json");
        let log_dest = tmp.path().join(".local/state/vouch/audit.log");
        let dests = vec![
            ("config.json", config_dest.clone()),
            ("audit.log", log_dest.clone()),
        ];

        assert!(migrate_layout(&legacy, &dests));
        assert!(config_dest.exists());
        assert!(log_dest.exists());
        assert!(!legacy.join("config.json").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&config_dest)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "config mode should survive migration");
            let dir_mode = std::fs::metadata(config_dest.parent().expect("parent"))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "created dir should be 0700");
        }

        // Second run is a no-op.
        assert!(!migrate_layout(&legacy, &dests));
        Ok(())
    }

    #[test]
    fn migrate_skips_when_destination_exists() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let legacy = tmp.path().join(".vouch");
        std::fs::create_dir_all(&legacy)?;
        std::fs::write(legacy.join("config.json"), b"new")?;

        let dest = tmp.path().join(".config/vouch/config.json");
        std::fs::create_dir_all(dest.parent().expect("parent"))?;
        std::fs::write(&dest, b"existing")?;

        let dests = vec![("config.json", dest.clone())];
        assert!(!migrate_layout(&legacy, &dests));
        // Existing destination is left untouched; source remains.
        assert_eq!(std::fs::read(&dest)?, b"existing");
        assert!(legacy.join("config.json").exists());
        Ok(())
    }

    #[test]
    fn migrate_cache_files_moves_pid_and_log() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let legacy = tmp.path().join("Library/Caches/vouch");
        let cache = tmp.path().join(".cache/vouch");
        let state = tmp.path().join(".local/state/vouch");
        std::fs::create_dir_all(&legacy)?;
        std::fs::write(legacy.join("agent.pid"), b"4242")?;
        std::fs::write(legacy.join("agent.log"), b"log")?;

        assert!(migrate_cache_files(&legacy, &cache, &state));
        assert_eq!(std::fs::read(cache.join("agent.pid"))?, b"4242");
        assert_eq!(std::fs::read(state.join("agent.log"))?, b"log");
        assert!(!legacy.join("agent.pid").exists());
        assert!(!legacy.join("agent.log").exists());
        Ok(())
    }

    #[test]
    fn migrate_cache_files_moves_only_log_when_dirs_equal() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let cache = tmp.path().join(".cache/vouch");
        let state = tmp.path().join(".local/state/vouch");
        std::fs::create_dir_all(&cache)?;
        std::fs::write(cache.join("agent.pid"), b"1")?;
        std::fs::write(cache.join("agent.log"), b"log")?;

        // Linux case: legacy and current cache dirs are identical.
        assert!(migrate_cache_files(&cache, &cache, &state));
        assert_eq!(std::fs::read(cache.join("agent.pid"))?, b"1");
        assert_eq!(std::fs::read(state.join("agent.log"))?, b"log");
        assert!(!cache.join("agent.log").exists());

        assert!(!migrate_cache_files(&cache, &cache, &state));
        Ok(())
    }

    #[test]
    fn migrate_cache_files_prefers_the_newer_log() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let legacy = tmp.path().join("Library/Caches/vouch");
        let cache = tmp.path().join(".cache/vouch");
        let state = tmp.path().join(".local/state/vouch");
        std::fs::create_dir_all(&legacy)?;
        std::fs::create_dir_all(&cache)?;
        std::fs::write(legacy.join("agent.log"), b"older")?;
        std::fs::write(cache.join("agent.log"), b"newer")?;

        assert!(migrate_cache_files(&legacy, &cache, &state));
        assert_eq!(std::fs::read(state.join("agent.log"))?, b"newer");
        assert_eq!(std::fs::read(legacy.join("agent.log"))?, b"older");
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn prepare_private_dir_sets_owner_only_permissions() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("state/vouch");

        prepare_private_dir(&dir)?;

        let mode = std::fs::metadata(&dir)?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "directory should be owner-only, got {mode:04o}"
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn prepare_private_dir_tightens_existing_permissions() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("vouch");
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;

        prepare_private_dir(&dir)?;

        let mode = std::fs::metadata(&dir)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "existing directory should be tightened");
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn prepare_private_dir_rejects_symlink_without_touching_target() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        std::fs::create_dir(&target)?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755))?;
        let link = tmp.path().join("vouch");
        std::os::unix::fs::symlink(&target, &link)?;

        assert!(prepare_private_dir(&link).is_err());

        // The hijack target's permissions must be unchanged.
        let mode = std::fs::metadata(&target)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "symlink target must not be modified");
        Ok(())
    }

    #[test]
    fn prepare_private_dir_rejects_regular_file() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("vouch");
        std::fs::write(&path, b"not a directory")?;

        assert!(prepare_private_dir(&path).is_err());
        Ok(())
    }

    // -- XDG base accessors --
    //
    // The accessors read the process environment, which tests must not mutate
    // (`std::env::set_var` is unsafe under edition 2024 and racy in parallel
    // tests). `resolve_base` above covers the env-vs-default logic; what is
    // left to pin is the wiring — that each vouch directory is its XDG base
    // plus `vouch`, whatever the base resolved to.

    #[test]
    fn config_dir_is_vouch_under_the_config_base() {
        assert_eq!(config_dir(), xdg_config_home().map(|b| b.join(APP_DIR)));
    }

    #[test]
    fn data_dir_is_vouch_under_the_data_base() {
        assert_eq!(data_dir(), xdg_data_home().map(|b| b.join(APP_DIR)));
    }

    #[test]
    fn executable_dir_resolves_wherever_home_does() {
        // The reason this is not `dirs::executable_dir()`: that returns `None`
        // on macOS and Windows, which would leave vouch with nowhere to install
        // its helper binaries on two of three supported platforms.
        assert_eq!(executable_dir().is_some(), home_dir().is_some());
    }
}
