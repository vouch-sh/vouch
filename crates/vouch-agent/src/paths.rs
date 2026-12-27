// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Where the agent keeps its sockets and PID file.

use crate::error::{AgentError, Result};
use std::path::PathBuf;
use vouch_common::paths;

/// Default socket filename.
const SOCKET_FILENAME: &str = "agent.sock";

/// Get the vouch runtime directory (`$XDG_RUNTIME_DIR/vouch`, or a `0700`
/// cache fallback when `XDG_RUNTIME_DIR` is unset, e.g. on macOS).
///
/// Used for Unix sockets, which belong in the runtime directory: a private,
/// user-owned location cleared on logout.
///
/// # Errors
///
/// Returns `AgentError::SocketPath` if the directory cannot be determined.
pub(crate) fn vouch_dir() -> Result<PathBuf> {
    paths::runtime_dir()
        .ok_or_else(|| AgentError::SocketPath("could not determine runtime directory".to_string()))
}

/// Get the socket path (`$XDG_RUNTIME_DIR/vouch/agent.sock`).
///
/// # Errors
///
/// Returns `AgentError::SocketPath` if the home directory cannot be determined.
pub fn socket_path() -> Result<PathBuf> {
    Ok(vouch_dir()?.join(SOCKET_FILENAME))
}

/// Get the SSH agent socket path (`$XDG_RUNTIME_DIR/vouch/ssh-agent.sock`).
pub fn ssh_agent_socket_path() -> Result<PathBuf> {
    Ok(vouch_dir()?.join("ssh-agent.sock"))
}

/// Get the path to the PID file (`$XDG_CACHE_HOME/vouch/agent.pid`).
pub fn pid_file_path() -> Result<PathBuf> {
    let vouch_dir = paths::cache_dir()
        .ok_or_else(|| AgentError::Config("Could not determine cache directory".to_string()))?;
    Ok(vouch_dir.join("agent.pid"))
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;

    #[test]
    fn test_socket_path() {
        let path = socket_path();
        assert!(path.is_ok());
        let path = path.ok();
        assert!(path.is_some());
        assert!(path.is_some_and(|p| p.ends_with("agent.sock")));
    }

    #[test]
    fn test_ssh_agent_socket_path() {
        let path = ssh_agent_socket_path();
        assert!(path.is_ok());
        let path = path.unwrap();
        assert!(path.ends_with("ssh-agent.sock"));
    }
}
