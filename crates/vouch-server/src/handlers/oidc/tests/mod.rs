// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Tests for OIDC handlers — organized by RFC/specification.

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    reason = "test code: panic on assertion failure is acceptable"
)]

mod helpers;

mod aud_enforcement;
mod auth_flows;
mod client_attestation;
mod dpop_header;
mod e2e;
mod fapi2;
mod fido2_grant;
mod jarm;
mod oidc_core;
mod oidc_discovery;
mod oidc_userinfo;
mod rfc6749_authorize;
mod rfc6749_token;
mod rfc7009;
mod rfc7515;
mod rfc7523;
mod rfc7523_jwks_fetch;
mod rfc7591;
mod rfc7592;
mod rfc7636;
mod rfc7662;
mod rfc8176;
mod rfc8414;
mod rfc8628;
mod rfc8693;
mod rfc8705;
mod rfc8707;
mod rfc8725;
mod rfc9068;
mod rfc9101;
mod rfc9126;
mod rfc9207;
mod rfc9396;
mod rfc9449;
mod rfc9470;
mod rfc9700;
mod rfc9701;
mod rfc9728;
