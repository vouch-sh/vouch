// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Daemon lifecycle management.
//!
//! This module handles:
//! - PID file creation and cleanup
//! - Starting the agent in the background
//! - Checking if agent is already running

use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process;

use vouch_common::fs::atomic_write;
use vouch_common::paths;

use crate::error::{AgentError, Result};
use crate::paths::pid_file_path;

/// Get the path to the log file (`$XDG_STATE_HOME/vouch/agent.log`).
pub(crate) fn log_file_path() -> Result<PathBuf> {
    let vouch_dir = paths::state_dir()
        .ok_or_else(|| AgentError::Config("Could not determine state directory".to_string()))?;
    Ok(vouch_dir.join("agent.log"))
}

/// Check if an agent is already running.
pub fn is_running() -> Result<bool> {
    let pid_path = pid_file_path()?;

    if !pid_path.exists() {
        return Ok(false);
    }

    // Read the PID file
    let mut file = match fs::File::open(&pid_path) {
        Ok(f) => f,
        Err(_) => return Ok(false),
    };

    let mut contents = String::new();
    if file.read_to_string(&mut contents).is_err() {
        return Ok(false);
    }

    let pid: i32 = match contents.trim().parse() {
        Ok(p) => p,
        Err(_) => {
            // Invalid PID file, remove it (best-effort cleanup).
            let _removed = fs::remove_file(&pid_path);
            return Ok(false);
        }
    };

    // Check if the process is still running
    if is_process_running(pid) {
        Ok(true)
    } else {
        // Stale PID file, remove it (best-effort cleanup).
        let _removed = fs::remove_file(&pid_path);
        Ok(false)
    }
}

/// Check if a process with the given PID is running.
#[expect(
    unsafe_code,
    reason = "libc::kill(pid, 0) probe; safety documented inline"
)]
fn is_process_running(pid: i32) -> bool {
    // Send signal 0 to check if process exists
    // SAFETY: kill(pid, 0) is a standard Unix API to check if a process exists
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Write the current PID to the PID file atomically.
///
/// Uses [`atomic_write`] so a concurrent reader never sees a partial PID.
pub fn write_pid_file() -> Result<()> {
    let pid_path = pid_file_path()?;
    atomic_write(&pid_path, process::id().to_string().as_bytes())
        .map_err(|e| AgentError::Config(format!("Failed to write PID file: {e:#}")))
}

/// Remove the PID file.
pub fn remove_pid_file() -> Result<()> {
    let pid_path = pid_file_path()?;
    if pid_path.exists() {
        fs::remove_file(&pid_path)
            .map_err(|e| AgentError::Config(format!("Failed to remove PID file: {e}")))?;
    }
    Ok(())
}

/// Start the agent in the background: run this program again, with the same
/// arguments plus `--foreground`, in its own session and with its output in the
/// log file.
///
/// A new process rather than a bare `fork`, because macOS kills a forked child
/// that uses the Security framework before it calls `exec`.
#[expect(unsafe_code, reason = "setsid in the child; safety documented inline")]
pub fn spawn_background() -> Result<()> {
    let log_path = log_file_path()?;
    if let Some(parent) = log_path.parent() {
        paths::prepare_private_dir(parent)?;
    }
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;

    let mut command = process::Command::new(std::env::current_exe()?);
    command
        .args(std::env::args_os().skip(1))
        .arg("--foreground")
        .current_dir("/")
        .stdin(process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    // SAFETY: the closure runs between fork and exec, where only
    // async-signal-safe calls are allowed; setsid() is one, and reading errno
    // does not allocate.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn()?;
    Ok(())
}
