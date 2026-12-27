// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Helper batch files, child processes and canonical path comparison.

use anyhow::{Context, Result};
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;
use vouch_cli::{tr_args, tr_println};
use vouch_common::fs::atomic_write;

/// Write a `.bat` wrapper beside `symlink_path`: creating a symlink needs
/// elevation on Windows.
pub(super) fn install_helper(
    _vouch_path: &Path,
    symlink_path: &Path,
    windows_batch_content: &str,
) -> Result<()> {
    let bat_path = symlink_path.with_extension("bat");

    if bat_path.exists() {
        fs::remove_file(&bat_path).with_context(|| {
            tr_args!(
                "err-failed-remove-existing-2",
                value = bat_path.display().to_string()
            )
        })?;
    }

    atomic_write(&bat_path, windows_batch_content.as_bytes())
        .with_context(|| tr_args!("err-failed-create", value = bat_path.display().to_string()))?;

    tr_println!("utils-created-file", path = bat_path.display().to_string());
    Ok(())
}

/// Whether [`install_helper`] has put a helper at `symlink_path`.
pub(crate) fn helper_installed(symlink_path: &Path) -> bool {
    symlink_path.with_extension("bat").exists()
}

/// How to add a directory to PATH.
pub(super) fn print_path_hint(_dir: &Path) {
    tr_println!("utils-path-windows-hint");
}

/// Run `cmd` as a child and wait: Windows cannot replace a process. A failing
/// child ends this process with the child's exit code, as `exec` would; an
/// error return would lose the code to `classify()`'s `GENERAL` fallback.
pub(crate) fn run_in_place(cmd: &mut Command) -> io::Result<()> {
    let status = cmd.status()?;
    if !status.success() {
        #[expect(
            clippy::exit,
            reason = "propagate the child's exit code, matching Unix exec()"
        )]
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

/// Whether `a` and `b` refer to the same file. Follows symlinks; hardlinks
/// are not detected.
pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(_), Ok(_)) => fs::canonicalize(a).ok() == fs::canonicalize(b).ok(),
        _ => false,
    }
}
