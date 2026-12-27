// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The agent's Unix domain socket.

use crate::error::{AgentError, Result};
use crate::paths::socket_path;
use tokio::net::UnixStream;

pub(super) const SUPPORTED: bool = true;

pub(super) type Stream = UnixStream;

pub(super) async fn connect() -> Result<Stream> {
    let path = socket_path()?;

    UnixStream::connect(&path).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::ConnectionRefused
            || e.kind() == std::io::ErrorKind::NotFound
        {
            AgentError::NotRunning
        } else {
            AgentError::Connection(e)
        }
    })
}
