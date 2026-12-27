// SPDX-License-Identifier: Apache-2.0 OR MIT
//! File ownership and mode bits.

use super::FileMode;
use crate::paths;
use anyhow::{Context, Result};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
use std::path::Path;
use tempfile::NamedTempFile;

/// Give `tmp` the owner, and for [`FileMode::Default`] the mode, of the file
/// it is about to replace.
pub(super) fn take_owner_and_mode(
    tmp: &NamedTempFile,
    target: &Path,
    mode: FileMode,
) -> Result<()> {
    let Ok(old) = fs::metadata(target) else {
        return Ok(());
    };
    let new = tmp.as_file().metadata()?;
    if (old.uid(), old.gid()) != (new.uid(), new.gid()) {
        match fchown(tmp.as_file(), Some(old.uid()), Some(old.gid())) {
            Ok(()) => {}
            // A non-root user cannot give a file away, so it keeps the
            // writer's ownership.
            Err(e)
                if e.kind() == ErrorKind::Unsupported
                    || (paths::current_uid() != 0
                        && matches!(
                            e.kind(),
                            ErrorKind::PermissionDenied | ErrorKind::InvalidInput
                        )) => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to copy the owner of {}", target.display()));
            }
        }
    }
    // After the chown, which clears setuid and setgid bits.
    if let FileMode::Default = mode {
        fs::set_permissions(tmp.path(), old.permissions())?;
    }
    Ok(())
}

/// Make a file readable and writable by its owner only (`0600`).
///
/// # Errors
///
/// Returns an error if the mode cannot be changed.
pub fn restrict_file(path: &Path) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

/// Make a directory accessible to its owner only (`0700`).
///
/// # Errors
///
/// Returns an error if the mode cannot be changed.
pub fn restrict_dir(path: &Path) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}
