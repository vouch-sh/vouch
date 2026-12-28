// SPDX-License-Identifier: Apache-2.0 OR MIT
//! macOS code signature checks for this process and its socket peers.

use core_foundation::base::TCFType;
use core_foundation::data::CFData;
use security_framework::os::macos::code_signing::{
    Flags, GuestAttributes, SecCode, SecRequirement,
};
use std::os::fd::AsRawFd;
use tokio::net::UnixStream;
use tracing::warn;

/// A release build of the `vouch` CLI: the designated requirement Apple derives
/// for a Developer ID build by our team. The intermediate and leaf carry the
/// Developer ID extensions, and the leaf names the team, so a renewed
/// certificate still satisfies it.
pub const VOUCH_CLI: &str = "identifier \"sh.vouch.cli\" and anchor apple generic \
     and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
     and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
     and certificate leaf[subject.OU] = V62ZX68ELA";

/// A release build of this agent; see [`VOUCH_CLI`].
pub(crate) const VOUCH_AGENT: &str = "identifier \"vouch-agent\" and anchor apple generic \
     and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
     and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
     and certificate leaf[subject.OU] = V62ZX68ELA";

/// `errSecCSUnsigned`: "code object is not signed at all".
const UNSIGNED: i32 = -67062;

/// `errSecCSReqFailed`: "code failed to satisfy specified code
/// requirement(s)".
const REQUIREMENT_FAILED: i32 = -67050;

/// Whether this process is the release build `requirement` describes:
/// [`VOUCH_CLI`] or [`VOUCH_AGENT`].
///
/// Only a definite "no" counts as one: any other failure is answered as a
/// release build, so an error cannot switch off a protection that depends on
/// the answer.
#[must_use]
pub fn self_is_release_build(requirement: &str) -> bool {
    let checked = requirement
        .parse::<SecRequirement>()
        .and_then(|req| SecCode::for_self(Flags::NONE)?.check_validity(Flags::NONE, &req));
    match checked {
        Ok(()) => true,
        Err(e) if [UNSIGNED, REQUIREMENT_FAILED].contains(&e.code()) => false,
        Err(e) => {
            warn!("Could not check this program's own code signature: {e}");
            true
        }
    }
}

/// Check that the process on the other end of `stream` satisfies
/// `requirement`.
///
/// The peer is found by audit token, not PID: a PID can be reused, and
/// survives `exec` into another program. The token does neither.
pub(crate) fn check_peer(stream: &UnixStream, requirement: &str) -> Result<(), String> {
    let token = peer_audit_token(stream).map_err(|e| format!("no peer audit token: {e}"))?;
    let mut attributes = GuestAttributes::new();
    let token = CFData::from_buffer(&token);
    attributes.set_audit_token(token.as_concrete_TypeRef());
    requirement
        .parse::<SecRequirement>()
        .and_then(|req| {
            SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE)?
                .check_validity(Flags::NONE, &req)
        })
        .map_err(|e| e.to_string())
}

/// `getsockopt(LOCAL_PEERTOKEN)`: the peer's `audit_token_t`, eight 32-bit
/// words.
#[expect(
    unsafe_code,
    reason = "getsockopt fills a caller-owned buffer; safety documented inline"
)]
fn peer_audit_token(stream: &UnixStream) -> std::io::Result<[u8; 32]> {
    let mut token = [0_u8; 32];
    let expected = libc::socklen_t::try_from(token.len()).map_err(std::io::Error::other)?;
    let mut len = expected;
    // SAFETY: the descriptor is open for as long as `stream` is borrowed, and
    // `token` is a live, exclusively borrowed buffer of exactly `len` bytes.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if len != expected {
        return Err(std::io::Error::other("short audit token"));
    }
    Ok(token)
}
