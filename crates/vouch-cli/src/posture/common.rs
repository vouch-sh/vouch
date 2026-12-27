// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Cross-platform posture detection.

use std::process::Command;

use vouch_common::posture::DevicePosture;

use crate::ancestry::process_ancestry;

/// Detect execution context, setting flat fields directly.
pub(super) fn detect(posture: &mut DevicePosture) {
    posture.elevated = Some(detect_elevated());
    posture.tty = Some(std::io::IsTerminal::is_terminal(&std::io::stdin()));
    posture.parent_process = process_ancestry().into_iter().next();
}

/// Check whether the CLI is running with elevated privileges.
#[cfg(unix)]
fn detect_elevated() -> bool {
    // SAFETY: geteuid() is always safe to call.
    #[expect(
        unsafe_code,
        reason = "libc::geteuid is always safe with no side effects"
    )]
    unsafe {
        libc::geteuid() == 0
    }
}

/// Check elevation on Windows via `net session` (succeeds only if admin).
#[cfg(target_os = "windows")]
fn detect_elevated() -> bool {
    run_command("net", &["session"]).is_some()
}

/// Run a command and capture stdout. Returns `None` on any failure.
pub(super) fn run_command(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    Some(String::from_utf8_lossy_owned(output.stdout))
}
