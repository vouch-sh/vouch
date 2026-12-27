// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Shared utility functions for the CLI.

#![allow(
    dead_code,
    reason = "shared utilities used selectively across binary and test targets"
)]

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use vouch_cli::{tr, tr_args};
use vouch_common::fs::restrict_dir;
use vouch_common::paths;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as os;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

pub(crate) use os::{helper_installed, run_in_place, same_file};

/// Ensure a directory exists with secure permissions (0o700 on Unix).
///
/// Creates the directory and all parent directories if they don't exist.
/// On Unix systems, always enforces permissions to 0o700 (owner read/write/execute only),
/// even if the directory already exists, to guard against directories created
/// by another process with permissive modes.
pub(crate) fn ensure_secure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| {
        tr_args!(
            "err-failed-create-directory-3",
            value = path.display().to_string()
        )
    })?;
    restrict_dir(path)?;
    Ok(())
}

/// Single-quote a value for safe inclusion in a POSIX shell command.
///
/// Wraps `value` in single quotes, which make every character but `'` itself
/// literal to the shell. Each embedded `'` is closed out, escaped, and
/// reopened using the standard `'\''` idiom (end quote, escaped quote, start
/// quote). Used for values a shell will otherwise interpret — e.g. install
/// paths handed to a `!`-prefixed git credential helper, which a shell
/// evaluates on every invocation.
pub(crate) fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Get the install path for a vouch helper binary.
///
/// All vouch helper symlinks (docker-credential-vouch, git-remote-codecommit,
/// keyring, vouch-pnpm-tokenhelper) live in the user's executable directory —
/// `$XDG_BIN_HOME`, or `~/.local/bin` when that is unset.
pub(crate) fn vouch_helper_path(name: &str) -> Result<PathBuf> {
    let bin_dir = paths::executable_dir().context(tr!("err-could-not-determine-home-directory"))?;
    Ok(bin_dir.join(name))
}

/// Check if a path is a symlink pointing to a vouch binary.
///
/// Returns `true` if the path is a symlink whose target filename is `vouch`.
pub(crate) fn is_vouch_symlink(path: &Path) -> bool {
    std::fs::read_link(path).is_ok_and(|target| {
        let s = target.to_string_lossy();
        s.ends_with("/vouch") || s.ends_with("\\vouch")
    })
}

/// Create a symlink (Unix) or batch file wrapper (Windows) pointing to the vouch binary.
///
/// On Unix: creates a symlink at `symlink_path` → `vouch_path`.
/// On Windows: creates a `.bat` wrapper with the given `windows_batch_content`.
///
/// Both platforms: ensures the parent directory exists, removes existing files,
/// and warns if the directory is not in PATH.
pub(crate) fn create_symlink_with_fallback(
    vouch_path: &Path,
    symlink_path: &Path,
    windows_batch_content: &str,
) -> Result<()> {
    // Ensure parent directory exists
    if let Some(parent) = symlink_path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent).with_context(|| {
            tr_args!(
                "err-failed-create-directory-3",
                value = parent.display().to_string()
            )
        })?;
        crate::tr_println!(
            "utils-created-directory",
            path = parent.display().to_string()
        );
    }

    os::install_helper(vouch_path, symlink_path, windows_batch_content)?;

    if let Some(parent) = symlink_path.parent()
        && let Ok(path_var) = std::env::var("PATH")
        && !std::env::split_paths(&path_var).any(|p| p == parent)
    {
        println!();
        crate::tr_println!("utils-path-note", path = parent.display().to_string());
        os::print_path_hint(parent);
    }

    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    // -- shell_single_quote --

    #[test]
    fn test_shell_single_quote_plain_value() {
        assert_eq!(
            shell_single_quote("/opt/homebrew/bin/vouch"),
            "'/opt/homebrew/bin/vouch'"
        );
    }

    #[test]
    fn test_shell_single_quote_path_with_space() {
        assert_eq!(
            shell_single_quote("/Users/John Smith/.cargo/bin/vouch"),
            "'/Users/John Smith/.cargo/bin/vouch'"
        );
    }

    #[test]
    fn test_shell_single_quote_escapes_embedded_quote() {
        assert_eq!(shell_single_quote("it's/vouch"), r"'it'\''s/vouch'");
    }

    // -- vouch_helper_path --

    #[test]
    fn test_vouch_helper_path_is_in_the_executable_dir() -> anyhow::Result<()> {
        // Not `~/.local/bin` literally: `$XDG_BIN_HOME` moves it, and the test
        // may not mutate the environment to rule that out.
        let path = vouch_helper_path("keyring")?;
        assert_eq!(
            path.parent().map(Path::to_path_buf),
            paths::executable_dir(),
            "got: {}",
            path.display()
        );
        Ok(())
    }

    #[test]
    fn test_vouch_helper_path_all_helpers() -> anyhow::Result<()> {
        let names = [
            "keyring",
            "vouch-pnpm-tokenhelper",
            "docker-credential-vouch",
            "git-remote-codecommit",
        ];
        for name in names {
            let path = vouch_helper_path(name)?;
            assert_eq!(
                path.file_name().and_then(|n| n.to_str()),
                Some(name),
                "filename mismatch for {name}"
            );
            let parent = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str());
            assert_eq!(parent, Some("bin"), "parent mismatch for {name}");
        }
        Ok(())
    }

    // -- is_vouch_symlink --

    #[test]
    fn test_is_vouch_symlink_nonexistent_path() {
        let path = Path::new("/tmp/vouch_test_nonexistent_99999");
        assert!(!is_vouch_symlink(path));
    }
}
