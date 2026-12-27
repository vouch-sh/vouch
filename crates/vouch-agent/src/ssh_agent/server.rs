// SPDX-License-Identifier: Apache-2.0 OR MIT
//! SSH Agent server.

use crate::error::{AgentError, Result};
use crate::paths::ssh_agent_socket_path;
use crate::socket::{
    AuthorizedStream, PeerRequirement, SocketKind, accept_authorized, bind_socket,
};
use crate::wire;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

/// Maximum number of concurrent SSH agent connections.
const MAX_SSH_CONNECTIONS: usize = 64;

/// Maximum time to wait for in-flight connections to finish during shutdown
/// before aborting them.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Grace window for a request already in flight when shutdown is signalled.
///
/// Bounds how long an otherwise-idle connection delays shutdown, so stopping
/// the agent costs this rather than [`SHUTDOWN_DRAIN_TIMEOUT`] per connection.
/// OpenSSH holds its agent connection open for the life of the ssh session, so
/// this is the common path.
const SHUTDOWN_READ_GRACE: Duration = Duration::from_millis(250);

use super::provisioning::{handle_request_identities, handle_sign_request};
use super::{SSH_AGENT_FAILURE, SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST};
use crate::state::AgentState;

/// SSH Agent server with graceful shutdown support.
pub struct SshAgentServer {
    state: Arc<AgentState>,
    shutdown_rx: watch::Receiver<bool>,
}

impl SshAgentServer {
    /// Create a new SSH agent server.
    ///
    /// Shares [`AgentState`] with the IPC server so a certificate and the
    /// session authorizing it are always read and cleared together.
    pub fn new(state: Arc<AgentState>, shutdown_rx: watch::Receiver<bool>) -> Self {
        Self { state, shutdown_rx }
    }

    /// Run the SSH agent server.
    ///
    /// Stops accepting new connections when the shutdown signal is received.
    /// In-flight connections continue until they complete naturally or the
    /// drain timeout expires.
    pub async fn run(&self) -> Result<()> {
        let path = ssh_agent_socket_path()?;
        let listener = bind_socket(&path).await?;

        info!("SSH agent listening on {}", path.display());

        self.run_listener(listener).await
    }

    /// Accept loop and graceful-drain core, separated from [`run`](Self::run)
    /// so tests can drive it against a temporary listener without touching
    /// `XDG_RUNTIME_DIR`.
    async fn run_listener(&self, listener: UnixListener) -> Result<()> {
        let mut shutdown = self.shutdown_rx.clone();
        let semaphore = Arc::new(Semaphore::new(MAX_SSH_CONNECTIONS));
        let mut tasks: JoinSet<()> = JoinSet::new();

        loop {
            tokio::select! {
                conn = accept_authorized(&listener, SocketKind::SshAgent, PeerRequirement::SameUser) => {
                    let Some(conn) = conn else { continue };
                    let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            warn!("SSH connection limit reached ({MAX_SSH_CONNECTIONS}), rejecting");
                            continue;
                        }
                    };
                    let state = Arc::clone(&self.state);
                    let conn_shutdown = self.shutdown_rx.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(e) =
                            handle_ssh_connection(conn, state, conn_shutdown).await
                        {
                            debug!("SSH agent connection error: {e}");
                        }
                    });
                }
                // Reap finished tasks so the set does not grow for the life of
                // the daemon. The guard keeps an empty set from busy-looping,
                // since `join_next` on an empty JoinSet returns immediately.
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                _ = shutdown.changed() => {
                    info!("SSH agent received shutdown signal, stopping listener");
                    break;
                }
            }
        }

        drain_connections(&mut tasks).await;

        Ok(())
    }
}

/// Wait for in-flight connection tasks to finish, aborting any that do not
/// complete within [`SHUTDOWN_DRAIN_TIMEOUT`].
async fn drain_connections(tasks: &mut JoinSet<()>) {
    if tasks.is_empty() {
        return;
    }
    info!(
        count = tasks.len(),
        "Waiting for in-flight SSH connections to complete"
    );
    let drain = async { while tasks.join_next().await.is_some() {} };
    match tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, drain).await {
        Ok(()) => info!("All in-flight SSH connections completed gracefully"),
        Err(_) => {
            let remaining = tasks.len();
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            warn!(
                count = remaining,
                "Shutdown drain timed out, aborted remaining SSH connections"
            );
        }
    }
}

/// Handle a single SSH agent connection whose peer has been verified.
async fn handle_ssh_connection(
    conn: AuthorizedStream,
    state: Arc<AgentState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut stream = conn.into_stream();
    loop {
        // Read length-prefixed message, bounding how long an idle or
        // stalled client can hold this connection task open.
        //
        // Shutdown is only honoured here, between requests. OpenSSH holds its
        // agent connection open for the life of the ssh session, so waiting on
        // an idle read is the common case; closing it immediately is what keeps
        // agent shutdown from stalling for the full drain timeout.
        let buf = tokio::select! {
            // Biased: poll the read first so a request that has already
            // arrived is served even if shutdown fires in the same tick.
            // Unbiased selection picks randomly between ready branches and
            // would drop such a request.
            biased;
            read = wire::read_message_timeout(&mut stream, wire::IDLE_READ_TIMEOUT) => {
                match read? {
                    Some(buf) => Some(buf),
                    None => return Ok(()), // Clean disconnect
                }
            }
            // `None` signals shutdown. The grace read must happen outside the
            // select: `wait_for` yields a borrow guard that is not `Send`, and
            // holding it across an await would make this task unspawnable.
            _ = shutdown.wait_for(|&stop| stop) => None,
        };

        let buf = match buf {
            Some(buf) => buf,
            None => {
                // A request the client has already written may not have reached
                // the reactor yet — signalling the watch channel wakes this task
                // synchronously, ahead of the I/O readiness event — so poll once
                // more with a short grace window instead of dropping it.
                debug!("Shutdown signalled while SSH connection idle");
                match wire::read_message_timeout(&mut stream, SHUTDOWN_READ_GRACE).await {
                    Ok(Some(buf)) => buf,
                    // Clean disconnect, grace expired, or a malformed final
                    // message: the connection is closing regardless.
                    Ok(None) | Err(_) => return Ok(()),
                }
            }
        };

        // Validate message size for SSH agent (more restrictive than general wire protocol)
        if buf.len() > 256 * 1024 {
            warn!("Invalid SSH agent message length: {}", buf.len());
            return Err(AgentError::Protocol("invalid message length".to_string()));
        }

        // Get message type (first byte)
        let msg_type = buf.first().copied().unwrap_or(0);
        debug!("SSH agent message type: {msg_type}");

        // Handle message
        let response = match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => handle_request_identities(&state).await,
            SSH_AGENTC_SIGN_REQUEST => handle_sign_request(&buf, &state).await,
            _ => {
                debug!("Unknown SSH agent message type: {msg_type}");
                Ok(vec![SSH_AGENT_FAILURE])
            }
        };

        // Send response
        let response_data = response.unwrap_or_else(|e| {
            warn!("SSH agent error: {e}");
            vec![SSH_AGENT_FAILURE]
        });
        wire::write_message(&mut stream, &response_data).await?;
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::*;
    use crate::state::AgentState;
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::sync::watch;

    /// Build an `SshAgentServer` backed by a temp-dir listener.
    fn make_server(shutdown_rx: watch::Receiver<bool>) -> Arc<SshAgentServer> {
        Arc::new(SshAgentServer::new(AgentState::new(), shutdown_rx))
    }

    /// End-to-end over a real socket: a same-UID client passes
    /// `accept_authorized` and gets an identities reply, proving the peer
    /// check does not break the happy path.
    #[tokio::test]
    async fn same_uid_client_gets_identities_reply() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("ssh-agent-test.sock");
        let listener = bind_socket(&path).await.expect("bind socket");
        let state = AgentState::new();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            if let Some(conn) =
                accept_authorized(&listener, SocketKind::SshAgent, PeerRequirement::SameUser).await
            {
                let _connection = handle_ssh_connection(conn, state, shutdown_rx).await;
            }
        });

        let mut client = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect to socket");
        wire::write_message(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES])
            .await
            .expect("write request");
        let reply = wire::read_message(&mut client)
            .await
            .expect("read reply")
            .expect("reply present");
        assert!(!reply.is_empty(), "expected an identities answer");

        drop(client);
        server.abort();
    }

    // draft-miller-ssh-agent-17 Section 3.8: "An agent that does not support extensions of the
    // supplied type MUST reply with an empty SSH_AGENT_FAILURE message."
    // draft-miller-ssh-agent-17 Section 3.2: "If an agent does not recognise the type name in a
    // request to add a key, then it MUST fail gracefully and respond with a SSH_AGENT_FAILURE
    // reply."
    #[tokio::test]
    async fn unsupported_requests_get_a_bare_failure_and_keep_the_connection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("ssh-agent-test.sock");
        let listener = bind_socket(&path).await.expect("bind socket");
        let state = AgentState::new();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            if let Some(conn) =
                accept_authorized(&listener, SocketKind::SshAgent, PeerRequirement::SameUser).await
            {
                let _connection = handle_ssh_connection(conn, state, shutdown_rx).await;
            }
        });

        let mut client = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect to socket");

        // SSH_AGENTC_EXTENSION (27) naming an extension the agent does not have.
        let mut extension = vec![27_u8];
        let name = b"query@example.com";
        extension.extend_from_slice(&u32::try_from(name.len()).expect("length").to_be_bytes());
        extension.extend_from_slice(name);

        // SSH_AGENTC_ADD_IDENTITY (17) with a key type name nobody defines.
        let mut add_identity = vec![17_u8];
        let key_type = b"ssh-nonexistent@example.com";
        add_identity
            .extend_from_slice(&u32::try_from(key_type.len()).expect("length").to_be_bytes());
        add_identity.extend_from_slice(key_type);

        for request in [extension, add_identity] {
            wire::write_message(&mut client, &request)
                .await
                .expect("write request");
            let reply = wire::read_message(&mut client)
                .await
                .expect("read reply")
                .expect("reply present");
            assert_eq!(
                reply,
                vec![SSH_AGENT_FAILURE],
                "request {:?}",
                request.first()
            );
        }

        // The same connection still answers a request the agent does support.
        wire::write_message(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES])
            .await
            .expect("write request");
        let reply = wire::read_message(&mut client)
            .await
            .expect("read reply")
            .expect("reply present");
        assert_ne!(reply, vec![SSH_AGENT_FAILURE]);

        drop(client);
        server.abort();
    }

    /// The SSH agent accept loop breaks and `run_listener` returns `Ok(())`
    /// when the shutdown watch channel is signaled.
    #[tokio::test]
    async fn run_listener_stops_on_shutdown() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("ssh-shutdown.sock");
        let listener = bind_socket(&path).await.expect("bind");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = make_server(shutdown_rx);
        let server_clone = Arc::clone(&server);
        let task = tokio::spawn(async move { server_clone.run_listener(listener).await });

        // The listener's receiver is a clone of the one handed to the server,
        // which has never observed a value, so a signal sent before the task
        // is first polled is still seen by `changed()`.
        shutdown_tx.send(true).expect("send shutdown");

        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("run_listener should return within 5s")
            .expect("task should not panic");
        assert!(result.is_ok(), "run_listener should return Ok");
    }

    /// An in-flight SSH agent request completes even when shutdown arrives
    /// immediately after the request is written.
    #[tokio::test]
    async fn inflight_request_completes_on_shutdown() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("ssh-drain.sock");
        let listener = bind_socket(&path).await.expect("bind");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = make_server(shutdown_rx);
        let server_clone = Arc::clone(&server);
        let task = tokio::spawn(async move { server_clone.run_listener(listener).await });

        // Connect and verify the server is accepting and processing.
        let mut client = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect");
        wire::write_message(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES])
            .await
            .expect("write first request");
        let reply = wire::read_message(&mut client)
            .await
            .expect("read first reply")
            .expect("reply present");
        assert!(!reply.is_empty(), "expected an identities answer");

        // Send a second request and immediately signal shutdown.
        wire::write_message(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES])
            .await
            .expect("write second request");
        shutdown_tx.send(true).expect("send shutdown");

        // The in-flight response should still arrive during drain.
        let reply = tokio::time::timeout(Duration::from_secs(10), wire::read_message(&mut client))
            .await
            .expect("reply should arrive within 10 s")
            .expect("read second reply")
            .expect("reply present");
        assert!(!reply.is_empty(), "expected an identities answer");

        drop(client);

        let result = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("run_listener should return within 10s")
            .expect("task should not panic");
        assert!(result.is_ok(), "run_listener should return Ok");
    }
}
