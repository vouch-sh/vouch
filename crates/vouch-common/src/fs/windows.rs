// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Windows has no mode bits: a file takes its access list from its directory.

use super::FileMode;
use anyhow::Result;
use std::path::Path;
use tempfile::NamedTempFile;

/// Nothing to copy: the replacement inherits the directory's access list.
pub(super) fn take_owner_and_mode(
    _tmp: &NamedTempFile,
    _target: &Path,
    _mode: FileMode,
) -> Result<()> {
    Ok(())
}

/// Does nothing on Windows.
///
/// # Errors
///
/// Never fails.
pub fn restrict_file(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Does nothing on Windows.
///
/// # Errors
///
/// Never fails.
pub fn restrict_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}
