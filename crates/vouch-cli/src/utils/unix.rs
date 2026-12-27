// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Helper symlinks, `exec(2)` and inode comparison.

use anyhow::{Context, Result};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use vouch_cli::{tr_args, tr_println};

/// Symlink `symlink_path` to the vouch binary.
pub(super) fn install_helper(
    vouch_path: &Path,
    symlink_path: &Path,
    _windows_batch_content: &str,
) -> Result<()> {
    // A relative symlink target is stored verbatim and resolved by the
    // kernel relative to the symlink's *parent directory*, not via
    // $PATH lookup. `resolve_install_path()` has a Tier 3 fallback that
    // returns a bare `"vouch"` when `canonicalize()` fails — that works
    // for config files that exec via PATH, but produces a dangling
    // symlink here. Fail fast (#453).
    if !vouch_path.is_absolute() {
        anyhow::bail!(
            "refusing to create symlink at {} with relative target {:?}: \
             a symlink stores its target verbatim and is resolved by the \
             kernel relative to the symlink's directory, not via $PATH. \
             Pass an absolute path to the vouch binary.",
            symlink_path.display(),
            vouch_path.display(),
        );
    }

    // Remove existing symlink if present
    if helper_installed(symlink_path) {
        fs::remove_file(symlink_path).with_context(|| {
            tr_args!(
                "err-failed-remove-existing-2",
                value = symlink_path.display().to_string()
            )
        })?;
    }

    std::os::unix::fs::symlink(vouch_path, symlink_path).with_context(|| {
        tr_args!(
            "err-failed-create-symlink",
            value = symlink_path.display().to_string()
        )
    })?;

    tr_println!(
        "utils-created-symlink",
        link = symlink_path.display().to_string(),
        target = vouch_path.display().to_string()
    );
    Ok(())
}

/// Whether [`install_helper`] has put a helper at `symlink_path`, dangling
/// or not.
pub(crate) fn helper_installed(symlink_path: &Path) -> bool {
    symlink_path.exists() || symlink_path.is_symlink()
}

/// How to add `dir` to PATH.
pub(super) fn print_path_hint(dir: &Path) {
    tr_println!("utils-path-profile-hint");
    println!("  export PATH=\"$PATH:{}\"", dir.display());
}

/// Run `cmd` in place of this process, so signals reach it directly. Returns
/// only on failure.
pub(crate) fn run_in_place(cmd: &mut Command) -> io::Result<()> {
    Err(cmd.exec())
}

/// Whether `a` and `b` refer to the same file. Follows symlinks, and
/// `(st_dev, st_ino)` also catches hardlinks.
pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::super::{create_symlink_with_fallback, is_vouch_symlink};
    use super::*;

    #[test]
    fn test_is_vouch_symlink_pointing_to_vouch() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let vouch = dir.path().join("vouch");
        fs::write(&vouch, b"")?;
        let link = dir.path().join("keyring");
        std::os::unix::fs::symlink(&vouch, &link)?;
        assert!(is_vouch_symlink(&link));
        Ok(())
    }

    #[test]
    fn test_is_vouch_symlink_non_vouch_target() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let other = dir.path().join("keyring-real");
        fs::write(&other, b"")?;
        let link = dir.path().join("keyring");
        std::os::unix::fs::symlink(&other, &link)?;
        assert!(!is_vouch_symlink(&link));
        Ok(())
    }

    #[test]
    fn test_is_vouch_symlink_regular_file() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("vouch");
        fs::write(&file, b"")?;
        assert!(!is_vouch_symlink(&file));
        Ok(())
    }

    #[test]
    fn test_is_vouch_symlink_dangling_link_to_vouch() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let link = dir.path().join("keyring");
        std::os::unix::fs::symlink("/nonexistent/path/vouch", &link)?;
        assert!(is_vouch_symlink(&link));
        Ok(())
    }

    #[test]
    fn test_is_vouch_symlink_dangling_link_not_vouch() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let link = dir.path().join("keyring");
        std::os::unix::fs::symlink("/nonexistent/other-binary", &link)?;
        assert!(!is_vouch_symlink(&link));
        Ok(())
    }

    #[test]
    fn test_is_vouch_symlink_target_contains_vouch_not_suffix() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let link = dir.path().join("keyring");
        std::os::unix::fs::symlink("/opt/vouch-server", &link)?;
        assert!(!is_vouch_symlink(&link));
        Ok(())
    }

    /// Regression for #453: a relative target (e.g. bare `"vouch"`) would
    /// create a dangling symlink because the kernel resolves it relative
    /// to the symlink's directory, not via $PATH. Fail fast instead.
    #[test]
    fn test_create_symlink_rejects_relative_target() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let link = dir.path().join("keyring");
        let err = create_symlink_with_fallback(Path::new("vouch"), &link, "")
            .err()
            .ok_or_else(|| anyhow::anyhow!("expected error"))?;
        let msg = format!("{err}");
        assert!(msg.contains("relative"), "got: {msg}");
        // No dangling artifact must be left behind.
        assert!(!link.exists() && !link.is_symlink());
        Ok(())
    }

    /// Same guard for multi-segment relative paths (e.g. `bin/vouch`).
    #[test]
    fn test_create_symlink_rejects_relative_nested_target() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let link = dir.path().join("keyring");
        let result = create_symlink_with_fallback(Path::new("bin/vouch"), &link, "");
        assert!(result.is_err());
        assert!(!link.exists() && !link.is_symlink());
        Ok(())
    }

    /// Happy path: an absolute target still works.
    #[test]
    fn test_create_symlink_accepts_absolute_target() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("vouch");
        fs::write(&target, b"")?;
        let link = dir.path().join("keyring");
        create_symlink_with_fallback(&target, &link, "")?;
        assert!(link.is_symlink());
        assert_eq!(fs::read_link(&link)?, target);
        Ok(())
    }
}
