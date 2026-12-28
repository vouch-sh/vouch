// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Apple App Attest: asks Apple to confirm that this process is a `vouch`
//! signed with Vouch's Developer ID.
//!
//! <https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity>

use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use anyhow::{Context, Result};
use block2::RcBlock;
use core_foundation::base::TCFType;
use core_foundation::bundle::CFBundle;
use core_foundation::url::CFURLRef;
use objc2_device_check::DCAppAttestService;
use objc2_foundation::{NSData, NSError, NSString};

use crate::{tr, tr_args};

/// How long to wait for each answer. Attesting contacts Apple.
const TIMEOUT: Duration = Duration::from_secs(60);

#[link(name = "CoreServices", kind = "framework")]
#[expect(unsafe_code, reason = "Launch Services has no safe binding")]
unsafe extern "C" {
    fn LSRegisterURL(url: CFURLRef, update: u8) -> i32;
}

/// Attest to `client_data_hash` with a new key, and return the attestation
/// object. Blocks for as long as Apple takes to answer.
///
/// The key is not kept: the server accepts one attestation per registration.
///
/// # Errors
///
/// Fails if this Mac or this build does not support App Attest, or Apple
/// refuses or does not answer.
#[expect(unsafe_code, reason = "App Attest has only an Objective-C API")]
pub(super) fn attest(client_data_hash: &[u8; 32]) -> Result<Vec<u8>> {
    // SAFETY: takes no arguments and returns a retained singleton.
    let service = unsafe { DCAppAttestService::sharedService() };
    // SAFETY: a property getter with no preconditions.
    let is_supported = || unsafe { service.isSupported() };
    if !is_supported() {
        register_bundle();
        anyhow::ensure!(is_supported(), tr!("err-app-attest-unsupported"));
    }

    let (sender, key_id) = channel();
    let done = RcBlock::new(move |key_id: *mut NSString, error: *mut NSError| {
        // SAFETY: the framework passes null or an object that outlives the call.
        let (key_id, error) = unsafe { (key_id.as_ref(), error.as_ref()) };
        // Sending fails only if the wait below has already timed out.
        let _timed_out = sender.send(key_id.map(NSString::to_string).ok_or(describe(error)));
    });
    // SAFETY: the block has the signature the method documents.
    unsafe { service.generateKeyWithCompletionHandler(&done) };
    let key_id = answer(&key_id)?;

    let (sender, object) = channel();
    let done = RcBlock::new(move |object: *mut NSData, error: *mut NSError| {
        // SAFETY: the framework passes null or an object that outlives the call.
        let (object, error) = unsafe { (object.as_ref(), error.as_ref()) };
        let _timed_out = sender.send(object.map(NSData::to_vec).ok_or(describe(error)));
    });
    let hash = NSData::with_bytes(client_data_hash);
    // SAFETY: the block has the signature the method documents.
    unsafe {
        service.attestKey_clientDataHash_completionHandler(
            &NSString::from_str(&key_id),
            &hash,
            &done,
        );
    }
    answer(&object)
}

/// Tell Launch Services about this app. App Attest is unsupported for a bundle
/// Launch Services does not know, and nothing introduces one that is only ever
/// run from a terminal.
#[expect(unsafe_code, reason = "Launch Services has no safe binding")]
fn register_bundle() {
    let Some(url) = CFBundle::main_bundle().bundle_url() else {
        return;
    };
    // SAFETY: `url` is a valid CFURL for the duration of the call.
    let status = unsafe { LSRegisterURL(url.as_concrete_TypeRef(), 1) };
    tracing::debug!("Registered this app with Launch Services: status {status}");
}

fn describe(error: Option<&NSError>) -> String {
    error.map_or_else(String::new, |error| {
        format!("{} {}", error.domain(), error.code())
    })
}

fn answer<T>(receiver: &Receiver<Result<T, String>>) -> Result<T> {
    receiver
        .recv_timeout(TIMEOUT)
        .context(tr!("err-app-attest-timeout"))?
        .map_err(|error| anyhow::anyhow!(tr_args!("err-app-attest", error = error)))
}
