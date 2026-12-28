// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Vouch local credential agent.
//!
//! This crate provides the vouch-agent daemon that manages session state
//! and credentials via IPC over Unix domain sockets.
//!
//! # Architecture
//!
//! The agent runs as a background daemon listening on
//! `$XDG_RUNTIME_DIR/vouch/agent.sock`.
//! It uses a JSON-RPC 2.0 protocol with 4-byte length-prefixed messages.
//!
//! # Example (CLI usage)
//!
//! ```no_run
//! use vouch_agent::client::AgentClient;
//!
//! async fn example() -> Result<(), vouch_agent::error::AgentError> {
//!     let mut client = AgentClient::connect().await?;
//!
//!     // Check if authenticated
//!     match client.get_session().await {
//!         Ok(session) => println!("Logged in as {}", session.user_email),
//!         Err(_) => println!("Not authenticated"),
//!     }
//!
//!     Ok(())
//! }
//! ```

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

// What the CLI uses to reach the agent. Builds on every OS; where the agent
// does not run, `AgentClient::connect` reports it as not running.
pub mod client;
pub mod error;
pub mod i18n;
pub mod paths;
pub mod protocol;
pub mod transport;
pub mod wire;

// The daemon.
#[cfg(unix)]
pub mod audit;
#[cfg(target_os = "macos")]
pub mod code_signature;
#[cfg(unix)]
pub mod daemon;
#[cfg(unix)]
pub mod expiry_monitor;
#[cfg(unix)]
pub mod server;
#[cfg(unix)]
pub mod socket;
#[cfg(unix)]
pub mod ssh_agent;
#[cfg(unix)]
pub mod state;

// Re-export commonly used types
pub use client::{AgentClient, SUPPORTED};
pub use error::{AgentError, Result};
pub use paths::ssh_agent_socket_path;
pub use protocol::SessionInfo;

#[cfg(any(test, feature = "test-utils"))]
pub use transport::{TestTransport, TestTransportPair};

#[cfg(all(test, unix))]
mod ipc_tests;
