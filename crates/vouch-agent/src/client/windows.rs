// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The agent does not run on Windows, so there is never one to connect to.

use crate::error::{AgentError, Result};

pub(super) const SUPPORTED: bool = false;

/// Stands in for a connection; [`connect`] never returns one.
pub(super) type Stream = tokio::io::Empty;

pub(super) async fn connect() -> Result<Stream> {
    Err(AgentError::NotRunning)
}
