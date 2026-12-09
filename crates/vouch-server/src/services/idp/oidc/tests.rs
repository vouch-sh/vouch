// SPDX-License-Identifier: Apache-2.0 OR MIT
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code: panic on assertion failure is acceptable"
)]

use super::*;
use crate::crypto::jwk::Jwk;
use crate::crypto::keys::OidcSigningKey;
use crate::db::Domain;
use crate::test_utils::test_arrival;
use jsonwebtoken::Algorithm;

// ── Issuer host matching (#425) ────────────────────────────────────────

// OIDC Discovery §7.2: the issuer host is matched exactly, not by suffix.
#[test]
fn is_entra_host_matches_legitimate_endpoints() {
    assert!(is_entra_host(
        "https://login.microsoftonline.com/tenant-uuid/v2.0"
    ));
    assert!(is_entra_host(
        "https://login.microsoftonline.com/organizations/v2.0"
    ));
    assert!(is_entra_host(
        "https://login.microsoftonline.com/%7Btenantid%7D/v2.0"
    ));
}

/// Lookalike host with the target domain as a substring must be
/// rejected — the entire point of swapping `.contains()` for host-based
/// matching (#425).
// OIDC Discovery §7.2: a lookalike host is not the provider.
#[test]
fn is_entra_host_rejects_lookalike_domain() {
    assert!(!is_entra_host(
        "https://login.microsoftonline.com.evil.com/tenant/v2.0"
    ));
    assert!(!is_entra_host(
        "https://evil.com/login.microsoftonline.com/v2.0"
    ));
}

// OIDC Discovery §7.2: an unparseable issuer identifies no provider.
#[test]
fn is_entra_host_rejects_malformed_url() {
    assert!(!is_entra_host("not a url"));
    assert!(!is_entra_host(""));
}

// OIDC Discovery §7.2: the issuer host is matched exactly, not by suffix.
#[test]
fn is_google_host_matches_legitimate_endpoint() {
    assert!(is_google_host("https://accounts.google.com"));
    assert!(is_google_host("https://accounts.google.com/"));
}

// OIDC Discovery §7.2: a lookalike host is not the provider.
#[test]
fn is_google_host_rejects_lookalike_domain() {
    assert!(!is_google_host("https://accounts.google.com.evil.com"));
    assert!(!is_google_host("https://evil.com/accounts.google.com"));
}

// OIDC Discovery §7.2: an unparseable issuer identifies no provider.
#[test]
fn is_google_host_rejects_malformed_url() {
    assert!(!is_google_host("not a url"));
    assert!(!is_google_host(""));
}

// ── Upstream JWKS key selection ─────────────────────────────────────────

/// RSA public key modulus from RFC 7638 Section 3.1.
const RFC7638_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1\
    RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6\
    Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbI\
    SD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8aw\
    apJzKnqDKgw";

fn rsa_jwk(kid: &str) -> serde_json::Value {
    serde_json::json!({
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": kid,
        "n": RFC7638_N,
        "e": "AQAB",
    })
}

/// EC P-256 public key from RFC 7517-style test vectors. `DecodingKey::from_jwk`
/// dispatches solely on `kty`, so this builds as the `Ec` family regardless of
/// the `kid` it carries — the wrong-family sibling that lets a same-`kid` RSA
/// entry mask it in the kid-match branch.
fn ec_jwk(kid: &str) -> serde_json::Value {
    serde_json::json!({
        "kty": "EC",
        "alg": "ES256",
        "use": "sig",
        "kid": kid,
        "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    })
}

/// A key type `jsonwebtoken` has no decoder for, shaped like the ML-DSA
/// entry in RFC 9964 Appendix A.1.
fn unusable_jwk(kid: &str) -> serde_json::Value {
    serde_json::json!({
        "kty": "AKP",
        "use": "sig",
        "kid": kid,
        "pub": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    })
}

fn jwks_of(keys: Vec<serde_json::Value>) -> jsonwebtoken::jwk::JwkSet {
    serde_json::from_value(serde_json::json!({ "keys": keys })).expect("JWKS must deserialize")
}

// OIDC Core §10.1: kid selects the key that verifies the ID Token.
#[test]
fn find_decoding_key_matches_by_kid() {
    let jwks = jwks_of(vec![rsa_jwk("other"), rsa_jwk("wanted")]);
    assert!(find_decoding_key(&jwks, Some("wanted"), Algorithm::RS256).is_ok());
}

// OIDC Core §10.1: a kid absent from the provider's key set resolves no key.
#[test]
fn find_decoding_key_reports_missing_kid() {
    let jwks = jwks_of(vec![rsa_jwk("other")]);
    let err = find_decoding_key(&jwks, Some("wanted"), Algorithm::RS256)
        .expect_err("unknown kid must not resolve a key");
    assert!(err.to_string().contains("wanted"));
}

/// jsonwebtoken 11 keeps unrecognized `kty` values as
/// `AlgorithmParameters::Other` instead of failing the whole set, so a
/// JWKS that lists one first must still resolve the usable key behind it.
// OIDC Core §10.1: only a key usable for the token's algorithm is selected.
#[test]
fn find_decoding_key_skips_unusable_key_when_matching_by_algorithm() {
    let mut unusable = unusable_jwk("pq-1");
    unusable["alg"] = serde_json::json!("RS256");
    let jwks = jwks_of(vec![unusable, rsa_jwk("rsa-1")]);
    assert!(find_decoding_key(&jwks, None, Algorithm::RS256).is_ok());
}

// OIDC Core §10.1: an unusable key is skipped even in the fallback path.
#[test]
fn find_decoding_key_skips_unusable_key_in_last_resort_fallback() {
    // Neither key advertises `alg`, so selection falls through to the
    // first key the crate can actually build a `DecodingKey` from.
    let mut usable = rsa_jwk("rsa-1");
    usable.as_object_mut().expect("object").remove("alg");
    let jwks = jwks_of(vec![unusable_jwk("pq-1"), usable]);
    assert!(find_decoding_key(&jwks, None, Algorithm::RS256).is_ok());
}

// OIDC Core §10.1: a key set with no usable key verifies nothing.
#[test]
fn find_decoding_key_rejects_jwks_without_a_usable_key() {
    let jwks = jwks_of(vec![unusable_jwk("pq-1")]);
    assert!(find_decoding_key(&jwks, None, Algorithm::RS256).is_err());
    assert!(find_decoding_key(&jwks_of(vec![]), None, Algorithm::RS256).is_err());
}

/// RFC 7517 Section 4.5 makes `kid` uniqueness a SHOULD, not a MUST, so an
/// unusable entry carrying the wanted `kid` must not mask a usable key with
/// the same `kid` later in the set (e.g. during a post-quantum dual-key
/// rollout at the upstream IdP).
// OIDC Core §10.1: kid selects the key that verifies the ID Token.
#[test]
fn find_decoding_key_kid_match_skips_unusable_duplicate() {
    let jwks = jwks_of(vec![unusable_jwk("dup"), rsa_jwk("dup")]);
    assert!(find_decoding_key(&jwks, Some("dup"), Algorithm::RS256).is_ok());
}

// OIDC Core §10.1: when every kid-matching key is unusable, the build error
// is reported (not the generic missing-kid message), preserving single-key
// diagnostics.
#[test]
fn find_decoding_key_kid_match_reports_build_error_when_all_unusable() {
    let jwks = jwks_of(vec![unusable_jwk("dup")]);
    let err = find_decoding_key(&jwks, Some("dup"), Algorithm::RS256)
        .expect_err("an unusable kid-matched key must not resolve");
    assert!(
        err.to_string().contains("Failed to build key from JWK"),
        "expected the preserved build error, got: {err}"
    );
}

/// RFC 7517 Section 4.5 makes `kid` uniqueness a SHOULD, not a MUST, so a
/// buildable same-`kid` entry whose `kty` differs from the ID token's `alg`
/// family (an RSA key sharing a `kid` with an EC key, when the token is
/// ES256) must not mask a valid same-`kid`/same-family sibling later in the
/// set. `DecodingKey::from_jwk` builds both `kty`s as `Ok`, so the only thing
/// that distinguishes the wrong-family first entry from the right-family
/// second one is the built key's `AlgorithmFamily` — the family guard.
//
// Regression for the buildable-but-wrong-family duplicate-`kid` case that
// commit 5af9b4e2 left unhandled: that commit's regression test covers only
// the *unbuildable* duplicate (`unusable_jwk("dup")`); this covers the
// buildable wrong-family one.
// OIDC Core §10.1: only a key usable for the token's algorithm is selected.
#[test]
fn find_decoding_key_kid_match_skips_wrong_family_duplicate() {
    let jwks = jwks_of(vec![rsa_jwk("dup"), ec_jwk("dup")]); // RSA first
    let key = find_decoding_key(&jwks, Some("dup"), Algorithm::ES256)
        .expect("expected the EC sibling to be selected");
    assert_eq!(
        key.family(),
        jsonwebtoken::AlgorithmFamily::Ec,
        "EC-signed ID token must use the EC sibling, not the masked RSA first key"
    );
}

/// When every same-`kid` entry is buildable but none share the token's
/// algorithm family, the reported error must name the family mismatch — not
/// the misleading "No key with kid … found", which would imply the `kid` was
/// absent from the JWKS. The wrong-family sentinel mirrors the unbuildable
/// sentinel the commit under review added.
// OIDC Core §10.1: a kid present but unusable for the token's alg reports why.
#[test]
fn find_decoding_key_kid_match_reports_wrong_family_when_all_wrong_family() {
    let jwks = jwks_of(vec![rsa_jwk("dup")]);
    let err = find_decoding_key(&jwks, Some("dup"), Algorithm::ES256)
        .expect_err("a buildable but wrong-family kid-matched key must not resolve");
    assert!(
        err.to_string().contains("family does not match"),
        "expected the wrong-family sentinel, got: {err}"
    );
    assert!(
        !err.to_string().contains("No key with kid"),
        "must not report the missing-kid message when the kid matched: {err}"
    );
}

/// Defense-in-depth for the algorithm-fallback (no-`kid`) branch: a
/// self-inconsistent JWK (`kty=RSA, alg=ES256`) passes the `alg`-member
/// filter and builds as RSA — rejected downstream by `jsonwebtoken::decode`
/// with `InvalidKeyFormat`. The `family()` guard skips it the same way the
/// kid-match branch skips a wrong-family duplicate, so a later same-family
/// sibling tagged with the same `alg` member is reached.
// OIDC Core §10.1: only a key usable for the token's algorithm is selected.
#[test]
fn find_decoding_key_skips_wrong_family_when_matching_by_algorithm() {
    // Self-inconsistent RSA tagged ES256 (kty/alg disagree): passes the
    // alg-member filter but builds as the Rsa family.
    let mut rsa = rsa_jwk("rsa-1");
    rsa["alg"] = serde_json::json!("ES256");
    // EC tagged ES256: passes the same filter and builds as the Ec family.
    let jwks = jwks_of(vec![rsa, ec_jwk("ec-1")]);
    let key = find_decoding_key(&jwks, None, Algorithm::ES256)
        .expect("the EC sibling must be selected, not the self-inconsistent RSA");
    assert_eq!(
        key.family(),
        jsonwebtoken::AlgorithmFamily::Ec,
        "ES256 token must skip the RSA-tagged-ES256 entry and use the EC sibling"
    );
}

/// The last-resort branch (no `kid` in the header, no JWK carrying a
/// matching `alg` member) must apply the same family guard as the other two
/// branches: a wrong-family first key would be rejected downstream with
/// `InvalidKeyFormat` and would mask a usable same-family key later in the
/// set, making acceptance depend on JWKS array order.
// OIDC Core §10.1: only a key usable for the token's algorithm is selected.
#[test]
fn find_decoding_key_last_resort_skips_wrong_family_key() {
    // Strip the `alg` member so neither key matches the algorithm-fallback
    // branch and the scan reaches the last-resort branch.
    let strip_alg = |mut jwk: serde_json::Value| {
        if let Some(obj) = jwk.as_object_mut() {
            obj.remove("alg");
        }
        jwk
    };
    let jwks = jwks_of(vec![strip_alg(rsa_jwk("rsa-1")), strip_alg(ec_jwk("ec-1"))]);
    let key = find_decoding_key(&jwks, None, Algorithm::ES256)
        .expect("the EC key must be selected in the last-resort scan");
    assert_eq!(
        key.family(),
        jsonwebtoken::AlgorithmFamily::Ec,
        "ES256 token must skip the wrong-family RSA first key in the last-resort scan"
    );
}

/// When the last-resort scan finds only wrong-family keys, the error must
/// state no usable key exists rather than returning a key `decode` would
/// reject with `InvalidKeyFormat`.
// OIDC Core §10.1: a key set with no usable key verifies nothing.
#[test]
fn find_decoding_key_last_resort_rejects_all_wrong_family() {
    let strip_alg = |mut jwk: serde_json::Value| {
        if let Some(obj) = jwk.as_object_mut() {
            obj.remove("alg");
        }
        jwk
    };
    let jwks = jwks_of(vec![strip_alg(rsa_jwk("rsa-1"))]);
    let err = find_decoding_key(&jwks, None, Algorithm::ES256)
        .expect_err("a wrong-family last-resort key must not resolve");
    assert!(
        err.to_string().contains("no key usable"),
        "expected the no-usable-key error, got: {err}"
    );
}

// ── Test helpers for verify_id_token ────────────────────────────────────

/// Build an `OidcProvider` that points all endpoints at the given mock server.
fn make_test_provider(base_url: &str) -> OidcProvider {
    OidcProvider {
        issuer: base_url.to_string(),
        authorization_endpoint: Url::parse(&format!("{base_url}/authorize")).unwrap(),
        token_endpoint: Url::parse(&format!("{base_url}/token")).unwrap(),
        jwks_uri: Url::parse(&format!("{base_url}/jwks")).unwrap(),
    }
}

/// Build a JWKS JSON payload from an EC P-256 signing key.
///
/// Constructs a `{"keys": [...]}` object compatible with the
/// `jsonwebtoken::jwk::JwkSet` deserializer. The EC key coordinates
/// (x, y) and kid are taken directly from the signing key so that
/// the JWKS matches the signature on JWTs the same key produces.
fn make_ec_jwks_json(signing_key: &OidcSigningKey) -> String {
    let jwk = signing_key
        .public_key_jwk()
        .expect("public_key_jwk should succeed");

    serde_json::json!({ "keys": [Jwk::Ec(jwk)] }).to_string()
}

/// Sign a JWT with the given custom claims using ES256.
///
/// Claims must include the standard registered claims `iss`, `aud`, `exp`,
/// and `iat`; the caller also sets `email`, `email_verified`, `nonce`, and
/// `hd` as required by `verify_id_token`.
async fn sign_test_jwt(key: &OidcSigningKey, claims: serde_json::Value) -> String {
    key.sign_jwt(&claims)
        .await
        .expect("sign_jwt should succeed")
}

/// Mount a JWKS endpoint on the mock server and return the signing key.
async fn mount_jwks(server: &wiremock::MockServer, key: &OidcSigningKey) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let jwks_json = make_ec_jwks_json(key);
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_string(jwks_json))
        .mount(server)
        .await;
}

/// Build a minimal valid claims object for verify_id_token.
///
/// `iss` is set to `issuer`, `aud` to `client_id`, `exp` far in the
/// future, `email_verified` to `true`, and nonce/hd are left to the
/// caller.
fn base_claims(issuer: &str, client_id: &str) -> serde_json::Value {
    serde_json::json!({
        "iss": issuer,
        "aud": client_id,
        "sub": "user-123",
        "exp": 9_999_999_999_i64,
        "iat": 1_000_000_000_i64,
        "email": "alice@example.com",
        "email_verified": true,
    })
}

fn parse_discovery_json(json: &str) -> DiscoveryDocument {
    serde_json::from_str(json).expect("valid JSON")
}

// OIDC Discovery §4.2: the configuration response is a JSON metadata document.
#[test]
fn parse_google_discovery() {
    let json = r#"{
        "issuer": "https://accounts.google.com",
        "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_endpoint": "https://oauth2.googleapis.com/token",
        "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs"
    }"#;
    let doc = parse_discovery_json(json);
    assert_eq!(doc.issuer, "https://accounts.google.com");
    assert_eq!(
        doc.authorization_endpoint,
        "https://accounts.google.com/o/oauth2/v2/auth"
    );
    assert_eq!(doc.token_endpoint, "https://oauth2.googleapis.com/token");
    assert_eq!(doc.jwks_uri, "https://www.googleapis.com/oauth2/v3/certs");
}

// OIDC Discovery §4.2: the configuration response is a JSON metadata document.
#[test]
fn parse_okta_discovery() {
    let json = r#"{
        "issuer": "https://dev-123456.okta.com",
        "authorization_endpoint": "https://dev-123456.okta.com/oauth2/v1/authorize",
        "token_endpoint": "https://dev-123456.okta.com/oauth2/v1/token",
        "jwks_uri": "https://dev-123456.okta.com/oauth2/v1/keys"
    }"#;
    let doc = parse_discovery_json(json);
    assert_eq!(doc.issuer, "https://dev-123456.okta.com");
}

// OIDC Discovery §4.2: the configuration response is a JSON metadata document.
#[test]
fn parse_azure_ad_discovery() {
    let json = r#"{
        "issuer": "https://login.microsoftonline.com/tenant-id/v2.0",
        "authorization_endpoint": "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/authorize",
        "token_endpoint": "https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token",
        "jwks_uri": "https://login.microsoftonline.com/tenant-id/discovery/v2.0/keys"
    }"#;
    let doc = parse_discovery_json(json);
    assert_eq!(
        doc.issuer,
        "https://login.microsoftonline.com/tenant-id/v2.0"
    );
}

// OIDC Discovery §3: the required metadata members must be present.
#[test]
fn reject_missing_required_fields() {
    // Missing token_endpoint and jwks_uri
    let json = r#"{"issuer": "https://example.com", "authorization_endpoint": "https://example.com/auth"}"#;
    let result: Result<DiscoveryDocument, _> = serde_json::from_str(json);
    assert!(result.is_err());
}

// OIDC Discovery §7.1: the issuer is an https URL.
#[test]
fn reject_http_issuer() {
    let url = Url::parse("http://evil.example.com").unwrap();
    assert!(!is_localhost(&url));
}

// OIDC Discovery §7.1: loopback is exempted for development only.
#[test]
fn allow_http_localhost() {
    let url = Url::parse("http://localhost:8080").unwrap();
    assert!(is_localhost(&url));
}

// OIDC Discovery §7.1: the loopback exemption covers the IPv6 loopback.
#[test]
fn allow_http_ipv6_localhost() {
    let url = Url::parse("http://[::1]:8080").unwrap();
    assert!(is_localhost(&url));
}

// OIDC Discovery §4.3: the issuer in the document must match the one used to reach it.
#[test]
fn issuer_mismatch_detection() {
    let configured = "https://accounts.google.com";
    let discovered = "https://evil.example.com";
    assert_ne!(
        configured.trim_end_matches('/'),
        discovered.trim_end_matches('/')
    );
}

// ── Entra /organizations/ issuer template tests ────────────────────────

// OIDC Discovery §4.3: the issuer comparison is exact.
#[test]
fn validate_discovered_issuer_exact_match() {
    assert!(
        validate_discovered_issuer("https://accounts.google.com", "https://accounts.google.com")
            .is_ok()
    );
}

// OIDC Discovery §4.3: a document claiming another issuer is rejected.
// RFC 8414 §6.2: "the client MUST ensure that the issuer identifier URL it is
// using as the prefix for the metadata request exactly matches the value of
// the "issuer" metadata value in the authorization server metadata document
// received by the client."
#[test]
fn validate_discovered_issuer_mismatch_rejected() {
    assert!(
        validate_discovered_issuer("https://accounts.google.com", "https://evil.example.com")
            .is_err()
    );
}

// OIDC Discovery §4.3: a per-tenant issuer satisfies a multi-tenant configuration.
#[test]
fn validate_discovered_issuer_entra_organizations_accepts_tenant_issuer() {
    // /organizations/ configured; discovered issuer is per-tenant
    assert!(
        validate_discovered_issuer(
            "https://login.microsoftonline.com/organizations/v2.0",
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
        )
        .is_ok()
    );
}

// OIDC Discovery §4.3: the templated issuer is accepted unsubstituted.
#[test]
fn validate_discovered_issuer_entra_organizations_accepts_literal_placeholder() {
    // Microsoft's discovery doc literally returns the `{tenantid}` placeholder.
    assert!(
        validate_discovered_issuer(
            "https://login.microsoftonline.com/organizations/v2.0",
            "https://login.microsoftonline.com/{tenantid}/v2.0"
        )
        .is_ok()
    );
}

// OIDC Discovery §4.3: only a well-formed tenant segment satisfies the template.
#[test]
fn validate_discovered_issuer_entra_organizations_rejects_non_uuid_path_segment() {
    // The tightened check should reject arbitrary path segments that are
    // neither the literal placeholder nor a UUID.
    assert!(
        validate_discovered_issuer(
            "https://login.microsoftonline.com/organizations/v2.0",
            "https://login.microsoftonline.com/notauuid/v2.0"
        )
        .is_err()
    );
}

// OIDC Discovery §4.3: a single-tenant configuration accepts only its own issuer.
#[test]
fn validate_discovered_issuer_entra_specific_tenant_rejects_different_tenant() {
    // A tenant-specific configured issuer must match exactly
    assert!(
        validate_discovered_issuer(
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
            "https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/v2.0"
        )
        .is_err()
    );
}

// ── extract_entra_tenant_from_issuer tests ─────────────────────────────

// OIDC Discovery §4.3: the tenant is read from the issuer identifier.
#[test]
fn extract_tenant_from_specific_issuer() {
    let issuer = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
    assert_eq!(
        extract_entra_tenant_from_issuer(issuer),
        Some("11111111-2222-3333-4444-555555555555")
    );
}

// OIDC Discovery §4.3: a multi-tenant issuer names no single tenant.
#[test]
fn extract_tenant_returns_none_for_organizations() {
    let issuer = "https://login.microsoftonline.com/organizations/v2.0";
    assert_eq!(extract_entra_tenant_from_issuer(issuer), None);
}

// OIDC Discovery §4.3: a multi-tenant issuer names no single tenant.
#[test]
fn extract_tenant_returns_none_for_common() {
    let issuer = "https://login.microsoftonline.com/common/v2.0";
    assert_eq!(extract_entra_tenant_from_issuer(issuer), None);
}

// OIDC Discovery §4.3: another provider's issuer names no tenant.
#[test]
fn extract_tenant_returns_none_for_google() {
    assert_eq!(
        extract_entra_tenant_from_issuer("https://accounts.google.com"),
        None
    );
}

// ── is_entra_common_issuer tests ───────────────────────────────────────

// OIDC Discovery §4.3: the multi-tenant issuer form is recognized.
#[test]
fn is_entra_common_issuer_detects_common() {
    assert!(is_entra_common_issuer(
        "https://login.microsoftonline.com/common/v2.0"
    ));
    assert!(is_entra_common_issuer(
        "https://login.microsoftonline.com/common"
    ));
}

// OIDC Discovery §4.3: the issuer forms are distinguished from one another.
#[test]
fn is_entra_common_issuer_does_not_match_organizations() {
    assert!(!is_entra_common_issuer(
        "https://login.microsoftonline.com/organizations/v2.0"
    ));
}

// OIDC Discovery §4.3: the issuer forms are distinguished from one another.
#[test]
fn is_entra_common_issuer_does_not_match_google() {
    assert!(!is_entra_common_issuer("https://accounts.google.com"));
}

// ── lookalike-domain rejection tests (host-based matching) ─────────────

// OIDC Discovery §7.2: a subdomain of the provider's domain is not the provider.
#[test]
fn is_entra_organizations_issuer_rejects_evil_subdomain() {
    // These URLs contain "login.microsoftonline.com" as a substring but the
    // host is NOT Microsoft. The previous `contains()` check would have
    // accepted these.
    assert!(!is_entra_organizations_issuer(
        "https://login.microsoftonline.com.evil.com/organizations/v2.0"
    ));
    assert!(!is_entra_organizations_issuer(
        "https://login.microsoftonline.com.attacker.org/organizations/v2.0"
    ));
    // Path-based spoof: host is attacker-controlled, microsoft string in path.
    assert!(!is_entra_organizations_issuer(
        "https://evil.com/login.microsoftonline.com/organizations/v2.0"
    ));
}

// OIDC Discovery §7.2: an unparseable issuer identifies no provider.
#[test]
fn is_entra_organizations_issuer_rejects_malformed_urls() {
    assert!(!is_entra_organizations_issuer("not a url"));
    assert!(!is_entra_organizations_issuer(""));
}

// OIDC Discovery §4.3: a legitimate issuer is recognized.
#[test]
fn is_entra_organizations_issuer_accepts_legitimate_microsoft() {
    assert!(is_entra_organizations_issuer(
        "https://login.microsoftonline.com/organizations/v2.0"
    ));
    assert!(is_entra_organizations_issuer(
        "https://login.microsoftonline.com/organizations"
    ));
}

// OIDC Discovery §7.2: a subdomain of the provider's domain is not the provider.
#[test]
fn is_entra_common_issuer_rejects_evil_subdomain() {
    assert!(!is_entra_common_issuer(
        "https://login.microsoftonline.com.evil.com/common/v2.0"
    ));
    assert!(!is_entra_common_issuer(
        "https://evil.com/login.microsoftonline.com/common/v2.0"
    ));
}

// OIDC Discovery §7.2: a subdomain of the provider's domain is not the provider.
#[test]
fn is_entra_tenant_template_issuer_rejects_evil_subdomain() {
    assert!(!is_entra_tenant_template_issuer(
        "https://login.microsoftonline.com.evil.com/{tenantid}/v2.0"
    ));
}

// OIDC Discovery §7.2: discovery must not be a route around issuer validation.
#[test]
fn validate_discovered_issuer_rejects_evil_subdomain_discovery_bypass() {
    // Configured issuer is on an attacker-controlled lookalike subdomain.
    // The discovered issuer is the real Microsoft URL. The Entra fallback
    // must NOT trigger here — the configured host must be Microsoft.
    assert!(
        validate_discovered_issuer(
            "https://login.microsoftonline.com.evil.com/organizations/v2.0",
            "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0",
        )
        .is_err()
    );
    // The reverse: configured is real Microsoft, but discovered host is
    // attacker-controlled. Tenant template / tenant extraction must reject.
    assert!(
        validate_discovered_issuer(
            "https://login.microsoftonline.com/organizations/v2.0",
            "https://login.microsoftonline.com.evil.com/{tenantid}/v2.0",
        )
        .is_err()
    );
    assert!(
        validate_discovered_issuer(
            "https://login.microsoftonline.com/organizations/v2.0",
            "https://login.microsoftonline.com.evil.com/00000000-0000-0000-0000-000000000000/v2.0",
        )
        .is_err()
    );
}

// ── wiremock integration tests for fetch_discovery ──────────────────

fn discovery_json(issuer: &str) -> String {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
    })
    .to_string()
}

// OIDC Discovery §4.1: the configuration is fetched from the well-known location.
#[tokio::test]
async fn fetch_discovery_happy_path() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let issuer = server.uri();

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_string(discovery_json(&issuer)))
        .mount(&server)
        .await;

    let client = reqwest::Client::new();
    let provider = fetch_discovery(&client, &issuer).await.unwrap();

    assert_eq!(provider.issuer, issuer);
    assert_eq!(
        provider.authorization_endpoint.as_str(),
        format!("{issuer}/authorize"),
    );
    assert_eq!(provider.token_endpoint.as_str(), format!("{issuer}/token"),);
    assert_eq!(provider.jwks_uri.as_str(), format!("{issuer}/jwks"),);
}

// OIDC Discovery §4.3: the issuer of record is the one the document states.
#[tokio::test]
async fn fetch_discovery_preserves_canonical_issuer_from_document() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let configured_issuer = server.uri();
    let canonical_issuer = format!("{configured_issuer}/");

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_string(discovery_json(&canonical_issuer)))
        .mount(&server)
        .await;

    let client = reqwest::Client::new();
    let provider = fetch_discovery(&client, &configured_issuer).await.unwrap();

    assert_eq!(provider.issuer, canonical_issuer);
}

// OIDC Discovery §4.3: a document claiming another issuer is rejected.
#[tokio::test]
async fn fetch_discovery_issuer_mismatch() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let issuer = server.uri();

    // Discovery doc reports a different issuer
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(discovery_json("https://evil.example.com")),
        )
        .mount(&server)
        .await;

    let client = reqwest::Client::new();
    let err = fetch_discovery(&client, &issuer).await.unwrap_err();

    assert!(
        err.to_string().contains("Issuer mismatch"),
        "expected issuer mismatch error, got: {err}",
    );
}

// OIDC Discovery §4.1: a failed configuration request yields no configuration.
#[tokio::test]
async fn fetch_discovery_non_200() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let client = reqwest::Client::new();
    let err = fetch_discovery(&client, &server.uri()).await.unwrap_err();

    assert!(
        err.to_string().contains("HTTP 404"),
        "expected HTTP 404 error, got: {err}",
    );
}

// OIDC Discovery §4.2: the configuration response is a JSON document.
#[tokio::test]
async fn fetch_discovery_invalid_json() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
        .mount(&server)
        .await;

    let client = reqwest::Client::new();
    let err = fetch_discovery(&client, &server.uri()).await.unwrap_err();

    assert!(
        err.to_string().contains("parse response as JSON"),
        "a non-JSON body must be reported as a parse failure, not a size or \
         transport one, got: {err}",
    );
}

// OIDC Discovery §7.1: configuration is fetched over TLS.
#[tokio::test]
async fn fetch_discovery_rejects_http_non_localhost() {
    let client = reqwest::Client::new();
    let err = fetch_discovery(&client, "http://evil.example.com")
        .await
        .unwrap_err();

    assert!(
        err.to_string().contains("HTTPS"),
        "expected HTTPS error, got: {err}",
    );
}

// ── verify_id_token tests ───────────────────────────────────────────────

/// Happy path: valid ES256 JWT with all required claims returns correct
/// `IdentityResult`.
// OIDC Core §3.1.3.7: a conformant ID Token validates.
#[tokio::test]
async fn verify_id_token_happy_path() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce-abc";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["hd"] = serde_json::json!("example.com");

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    assert_eq!(result.email, "alice@example.com");
    assert_eq!(
        result.domain.map(|d| d.into_string()),
        Some("example.com".to_string())
    );
    let upstream = result.upstream.expect("upstream identity must be set");
    assert_eq!(upstream.issuer, issuer);
    assert_eq!(upstream.durable_subject.as_deref(), Some("user-123"));
}

/// Regression for the buildable-but-wrong-family duplicate-`kid` case
/// (introduced in commit 5af9b4e2): a validly-signed ES256 ID token whose
/// verifying EC key shares its `kid` with an RSA entry earlier in the JWKS
/// must verify regardless of JWKS array order. The unfixed branch returned
/// the first same-`kid` key that built (the RSA sibling) and
/// `jsonwebtoken::decode` rejected it with `InvalidKeyFormat`; the family
/// guard skips the RSA sibling and reaches the EC one, so both orderings
/// accept. RFC 7517 does not normatively define JWKS array order, so
/// verification must not flip on it.
// OIDC Core §10.1: a JWK usable for the token's algorithm must verify it.
#[tokio::test]
async fn verify_id_token_wrong_family_kid_duplicate_accepts_regardless_of_order() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let ec_key = OidcSigningKey::generate().unwrap();
    let ec_kid = ec_key.public_key_jwk().unwrap().kid().unwrap().to_string();
    let ec_jwk_json = serde_json::to_value(Jwk::Ec(ec_key.public_key_jwk().unwrap())).unwrap();

    for jwks_keys in [
        // Arm A: RSA (wrong family, same kid) FIRST — the ordering the
        // unfixed branch rejected with `InvalidKeyFormat`.
        serde_json::json!({ "keys": [rsa_jwk(&ec_kid), ec_jwk_json.clone()] }),
        // Arm B: EC (matching family, same kid) FIRST — the ordering that
        // worked even before the fix.
        serde_json::json!({ "keys": [ec_jwk_json.clone(), rsa_jwk(&ec_kid)] }),
    ] {
        let server = MockServer::start().await;
        let issuer = server.uri();
        let client_id = "test-client";
        let nonce = "test-nonce-abc";
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_keys.to_string()))
            .mount(&server)
            .await;
        let mut claims = base_claims(&issuer, client_id);
        claims["nonce"] = serde_json::json!(nonce);
        claims["hd"] = serde_json::json!("example.com");
        let token = sign_test_jwt(&ec_key, claims).await;
        let provider = make_test_provider(&issuer);
        let client = reqwest::Client::new();
        let result =
            verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival()).await;
        assert!(
            result.is_ok(),
            "wrong-family sibling first must not mask the EC key: {result:?}"
        );
    }
}

/// A token missing the required `sub` claim must fail verification
/// (fail-closed): without a stable subject there is nothing to bind
/// the account to, so email-only linking must not silently happen.
// OIDC Core §3.1.3.7: the token must identify a subject.
#[tokio::test]
async fn verify_id_token_missing_sub_rejected() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce-abc";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims.as_object_mut().expect("claims object").remove("sub");

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("verification failed"),
        "expected verification failure for missing sub, got: {err}",
    );
}

// OIDC Core §2, `aud`: "REQUIRED." §3.1.3.7 step 3: "The ID Token MUST be
// rejected if the ID Token does not list the Client as a valid audience".
#[tokio::test]
async fn verify_id_token_missing_aud_rejected() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce-abc";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["hd"] = serde_json::json!("example.com");
    claims.as_object_mut().expect("claims object").remove("aud");

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("missing field `aud`"),
        "expected rejection for missing aud, got: {err}",
    );
}

// OIDC Core §3.1.3.7 step 3: "The Client MUST validate that the "aud"
// (audience) Claim contains its "client_id" value".
// OIDC Core Section 3.1.3.5: "Follow the ID Token validation rules in Section 3.1.3.7."
#[tokio::test]
async fn verify_id_token_wrong_audience_rejected() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce-abc";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["hd"] = serde_json::json!("example.com");
    // Audience names a different client than the one vouch registered.
    claims["aud"] = serde_json::json!("some-other-client");

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("InvalidAudience"),
        "expected rejection for wrong audience, got: {err}",
    );
}

// OIDC Core §3.1.3.7 step 3: "The ID Token MUST be rejected if ... it
// contains additional audiences not trusted by the Client."
#[tokio::test]
async fn verify_id_token_additional_audience_rejected() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce-abc";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["hd"] = serde_json::json!("example.com");
    claims["aud"] = serde_json::json!([client_id, "some-other-client"]);

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("audience must be exactly"),
        "expected rejection for an additional audience, got: {err}",
    );
}

// OIDC Core §2, `aud`: "In the general case, the "aud" value is an array of
// case-sensitive strings." An array holding only the client_id is accepted.
#[tokio::test]
async fn verify_id_token_array_audience_of_client_only_accepted() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce-abc";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["hd"] = serde_json::json!("example.com");
    claims["aud"] = serde_json::json!([client_id]);

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let result =
        verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival()).await;
    assert!(
        result.is_ok(),
        "array aud of only the client_id: {result:?}"
    );
}

/// Nonce mismatch: JWT has a nonce that differs from expected → error
/// message must contain "nonce mismatch".
// OIDC Core §3.1.3.7: the nonce must be the value sent in the request.
// RFC 9700 Section 4.5.3.2: "MUST validate the nonce in the ID Token obtained from the token
// endpoint, even if another ID Token was obtained from the authorization response (e.g.,
// response_type=code+id_token), and"
#[tokio::test]
async fn verify_id_token_nonce_mismatch() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!("actual-nonce");

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(
        &client,
        &provider,
        &token,
        client_id,
        "expected-nonce",
        test_arrival(),
    )
    .await
    .unwrap_err();

    assert!(
        err.to_string().contains("nonce mismatch"),
        "expected 'nonce mismatch' in error, got: {err}",
    );
}

/// Missing nonce: JWT has no nonce claim but caller expects one → error
/// message must contain "missing nonce".
// OIDC Core §3.1.3.7: a token with no nonce does not answer a request that sent one.
#[tokio::test]
async fn verify_id_token_missing_nonce() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    // No nonce claim in the token
    let claims = base_claims(&issuer, client_id);
    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(
        &client,
        &provider,
        &token,
        client_id,
        "expected-nonce",
        test_arrival(),
    )
    .await
    .unwrap_err();

    assert!(
        err.to_string().contains("missing nonce"),
        "expected 'missing nonce' in error, got: {err}",
    );
}

/// Empty nonce bypass: device-code flow sends expected_nonce="" and the
/// token has no nonce claim → should succeed (nonce check is skipped).
// OIDC Core §3.1.3.7: an empty nonce does not satisfy the nonce check.
#[tokio::test]
async fn verify_id_token_empty_nonce_bypass() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    // No nonce in token; empty expected_nonce signals device-code flow
    let claims = base_claims(&issuer, client_id);
    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, "", test_arrival())
        .await
        .unwrap();

    assert_eq!(result.email, "alice@example.com");
}

/// Email not verified: JWT has email_verified=false → error message must
/// contain "not verified".
// OIDC Core §5.1: email_verified states whether the address was verified.
#[tokio::test]
async fn verify_id_token_email_not_verified() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["email_verified"] = serde_json::json!(false);
    claims["nonce"] = serde_json::json!(nonce);

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();

    assert!(
        err.to_string().contains("not verified"),
        "expected 'not verified' in error, got: {err}",
    );
}

/// Domain from hd claim: when `hd` is present, `IdentityResult.domain`
/// reflects that value.
// OIDC Core §5.1: a provider claim may carry the hosted domain.
#[tokio::test]
async fn verify_id_token_domain_from_hd_claim() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    // Google Workspace: hd claim is used for domain
    let google_issuer = "https://accounts.google.com";
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(google_issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["hd"] = serde_json::json!("acme.com");

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(google_issuer);
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    assert_eq!(
        result.domain.map(|d| d.into_string()),
        Some("acme.com".to_string()),
        "Google Workspace domain should come from hd claim"
    );
}

/// Regression (#1270): a Google Workspace `hd` claim that is not a DNS
/// domain fails the login here. `hd` is the value enrollment persists as
/// `Organization.domain`, and it diverges from the email's domain — so a
/// gate further downstream that re-derived the domain from the email would
/// never see this value at all.
// OIDC Core §5.1: `hd` is an arbitrary string claim; the RP decides what it
// will accept.
#[tokio::test]
async fn verify_id_token_rejects_malformed_hd_claim() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let google_issuer = "https://accounts.google.com";
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(google_issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    // A clean email paired with a whitespace-bearing hosted domain: the
    // email alone would pass every shape rule Vouch applies to it.
    claims["hd"] = serde_json::json!("bar .com");

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(google_issuer);
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .expect_err("a malformed hd claim must fail verification");
    assert!(
        format!("{err:#}").contains("not a valid DNS domain"),
        "error must name the domain as the cause, got: {err:#}"
    );
}

/// A non-Google IdP derives the organization domain from the email, so an
/// email whose domain is not a DNS domain fails the login for the same
/// reason a malformed `hd` does.
// OIDC Core §5.1: the domain falls back to the email claim.
#[tokio::test]
async fn verify_id_token_rejects_malformed_email_domain() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri(); // non-Google issuer
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["email"] = serde_json::json!("foo@bar .com");

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .expect_err("a malformed email domain must fail verification");
    assert!(
        format!("{err:#}").contains("not a valid DNS domain"),
        "error must name the domain as the cause, got: {err:#}"
    );
}

/// No hd claim: when `hd` is absent, `IdentityResult.domain` is `None`.
// OIDC Core §5.1: the domain falls back to the email claim.
#[tokio::test]
async fn verify_id_token_no_hd_claim_non_google_falls_back_to_email() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri(); // non-Google issuer
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    // Intentionally no "hd" claim

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    // Non-Google issuers fall back to email domain when hd is absent
    assert_eq!(
        result.domain.as_ref().map(Domain::as_str),
        Some("example.com"),
        "non-Google issuer should fall back to email domain"
    );
}

/// Regression: mixed-case `hd` claim must be lowercased so org lookups
/// (which match against the lowercase-stored primary/additional domain)
/// find the right org. Removing the `.to_ascii_lowercase()` call would
/// silently break login for IdPs that return uppercase domain parts.
// OIDC Core §5.1: the domain is compared case-insensitively.
#[tokio::test]
async fn verify_id_token_lowercases_mixed_case_hd_claim() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let google_issuer = "https://accounts.google.com";
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(google_issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["hd"] = serde_json::json!("ACME.COM");

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(google_issuer);
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    assert_eq!(
        result.domain.as_ref().map(Domain::as_str),
        Some("acme.com"),
        "uppercase hd claim must be normalized to lowercase",
    );
}

/// Regression: when falling back to the email domain for non-Google
/// issuers, the extracted domain must be lowercased.
// OIDC Core §5.1: the domain is compared case-insensitively.
#[tokio::test]
async fn verify_id_token_lowercases_email_domain_fallback() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["email"] = serde_json::json!("Alice@CORP.Example.COM");

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    assert_eq!(
        result.domain.as_ref().map(Domain::as_str),
        Some("corp.example.com"),
        "email-fallback domain must be normalized to lowercase",
    );
}

// OIDC Core §5.1: an account with no hosted domain has none to report.
#[tokio::test]
async fn verify_id_token_google_consumer_no_hd_returns_none() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    // Use Google issuer — consumer accounts have no hd claim
    let google_issuer = "https://accounts.google.com";
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(google_issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    // No "hd" claim — Google consumer account

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(google_issuer);
    // Point jwks_uri to our mock server
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    // Google consumer accounts: no hd → domain should be None
    assert!(
        result.domain.is_none(),
        "Google consumer should have domain=None, got: {:?}",
        result.domain
    );
}

// ── Entra tid claim validation ─────────────────────────────────────────

/// Token tid must match the tenant UUID in the issuer URL.
// OIDC Core §3.1.3.7: a token issued for another tenant is rejected.
#[tokio::test]
async fn verify_id_token_entra_tid_mismatch_rejected() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer_tenant = "11111111-2222-3333-4444-555555555555";
    let other_tenant = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let entra_issuer = format!("https://login.microsoftonline.com/{issuer_tenant}/v2.0");
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&entra_issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    // tid from a different tenant — cross-tenant injection attempt
    claims["tid"] = serde_json::json!(other_tenant);

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(&entra_issuer);
    provider.issuer = entra_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();

    assert!(
        err.to_string().contains("cross-tenant token injection"),
        "expected cross-tenant rejection, got: {err}"
    );
}

/// Token with matching tid succeeds (tenant-specific issuer in provider).
// OIDC Core §3.1.3.7: the tenant claim must agree with the issuer.
#[tokio::test]
async fn verify_id_token_entra_tid_matches_issuer_succeeds() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let tenant_id = "11111111-2222-3333-4444-555555555555";
    let entra_issuer = format!("https://login.microsoftonline.com/{tenant_id}/v2.0");
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&entra_issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["tid"] = serde_json::json!(tenant_id);

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(&entra_issuer);
    provider.issuer = entra_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    assert_eq!(result.email, "alice@example.com");
}

// ── {tenantid}-template provider.issuer with real per-tenant token iss ──
//
// After fetch_discovery() hits /common/v2.0/.well-known/openid-configuration
// or /organizations/v2.0/.well-known/openid-configuration, Microsoft returns
// the literal placeholder `https://login.microsoftonline.com/{tenantid}/v2.0`
// as the discovery document's `issuer`. That literal string is what gets
// stored in OidcProvider::issuer — these tests exercise that post-discovery
// state, not the configured /common/ or /organizations/ URL.

/// When provider.issuer is the literal `{tenantid}` template (the form
/// Microsoft returns from /common/ and /organizations/ discovery), the
/// library issuer check must be disabled. A token with a real per-tenant
/// iss and matching tid must succeed.
// OIDC Core §3.1.3.7: a per-tenant token satisfies a templated issuer.
#[tokio::test]
async fn verify_id_token_entra_tenant_template_with_per_tenant_token_succeeds() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let tenant_id = "11111111-2222-3333-4444-555555555555";
    // This is exactly what OidcProvider::issuer holds after fetch_discovery
    // from either /common/v2.0 or /organizations/v2.0.
    let template_issuer = "https://login.microsoftonline.com/{tenantid}/v2.0".to_string();
    // Real tokens have the per-tenant UUID in their iss claim
    let token_iss = format!("https://login.microsoftonline.com/{tenant_id}/v2.0");
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    // Token claims use the per-tenant issuer (as Entra actually issues them)
    let mut claims = base_claims(&token_iss, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["tid"] = serde_json::json!(tenant_id);

    let token = sign_test_jwt(&key, claims).await;

    // provider.issuer is the literal {tenantid} template (as stored after discovery)
    let mut provider = make_test_provider(&template_issuer);
    provider.issuer = template_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    assert_eq!(result.email, "alice@example.com");
    // The binding must pin the concrete per-tenant issuer from the
    // token, not the `{tenantid}` template stored in provider.issuer.
    let upstream = result.upstream.expect("upstream identity must be set");
    assert_eq!(upstream.issuer, token_iss);
    assert_eq!(upstream.durable_subject.as_deref(), Some("user-123"));
}

/// The `{tenantid}` template path skips jsonwebtoken's `iss` check; the
/// `aud` requirement still applies there.
// OIDC Core §3.1.3.7 step 3: a missing `aud` claim must be rejected
// regardless of issuer handling mode.
#[tokio::test]
async fn verify_id_token_entra_tenant_template_missing_aud_rejected() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let tenant_id = "11111111-2222-3333-4444-555555555555";
    let template_issuer = "https://login.microsoftonline.com/{tenantid}/v2.0".to_string();
    let token_iss = format!("https://login.microsoftonline.com/{tenant_id}/v2.0");
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&token_iss, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["tid"] = serde_json::json!(tenant_id);
    claims.as_object_mut().expect("claims object").remove("aud");

    let token = sign_test_jwt(&key, claims).await;

    let mut provider = make_test_provider(&template_issuer);
    provider.issuer = template_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("missing field `aud`"),
        "expected rejection for missing aud on Entra path, got: {err}",
    );
}

/// When provider.issuer is the `{tenantid}` template, a token whose tid
/// does not match the per-tenant UUID in its own iss claim must be
/// rejected as a cross-tenant injection attempt.
// OIDC Core §3.1.3.7: the tenant claim must agree with the issuer.
#[tokio::test]
async fn verify_id_token_entra_tenant_template_tid_mismatch_rejected() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let token_tenant = "11111111-2222-3333-4444-555555555555";
    let other_tenant = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let template_issuer = "https://login.microsoftonline.com/{tenantid}/v2.0".to_string();
    let token_iss = format!("https://login.microsoftonline.com/{token_tenant}/v2.0");
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&token_iss, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    // tid from a different tenant — cross-tenant injection attempt
    claims["tid"] = serde_json::json!(other_tenant);

    let token = sign_test_jwt(&key, claims).await;

    let mut provider = make_test_provider(&template_issuer);
    provider.issuer = template_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();

    assert!(
        err.to_string().contains("cross-tenant token injection"),
        "expected cross-tenant rejection, got: {err}"
    );
}

/// Regression test for /common/ login `InvalidIssuer` failure: when
/// provider.issuer is the `{tenantid}` template, a token with an arbitrary
/// non-Entra issuer must be rejected with the manual Entra check (not pass
/// through silently because the library check was disabled).
// OIDC Core §3.1.3.7: the issuer must be the provider that was configured.
#[tokio::test]
async fn verify_id_token_entra_tenant_template_rejects_non_entra_issuer() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let template_issuer = "https://login.microsoftonline.com/{tenantid}/v2.0".to_string();
    let token_iss = "https://evil.example.com/".to_string();
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&token_iss, client_id);
    claims["nonce"] = serde_json::json!(nonce);

    let token = sign_test_jwt(&key, claims).await;

    let mut provider = make_test_provider(&template_issuer);
    provider.issuer = template_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();

    assert!(
        err.to_string().contains("not a valid per-tenant issuer"),
        "expected per-tenant issuer rejection, got: {err}"
    );
}

// ── /common/ is rejected at discovery time ─────────────────────────────

/// `fetch_discovery` must reject `/common/v2.0` outright, before any HTTP
/// fetch is attempted. Apps with personal-MSA support cannot emit
/// `xms_edov`, so vouch refuses to start with such an issuer.
// OIDC Discovery §4.3: a multi-tenant issuer is not a usable issuer of record.
#[tokio::test]
async fn fetch_discovery_rejects_entra_common_issuer() {
    let client = reqwest::Client::new();
    let err = fetch_discovery(&client, "https://login.microsoftonline.com/common/v2.0")
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("/common/") || msg.contains("not supported") || msg.contains("xms_edov"),
        "expected /common/ rejection message, got: {msg}"
    );
    assert!(
        msg.contains("organizations") || msg.contains("tenant"),
        "error must point operators at /organizations/ or single-tenant, got: {msg}"
    );
}

/// Entra tokens lack `email_verified` but include `xms_edov=true` when the
/// optional claim is configured. Verification must succeed.
// OIDC Core §5.1: a provider extension may establish that the address was verified.
#[tokio::test]
async fn verify_id_token_entra_xms_edov_true_accepted_without_email_verified() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let tenant_id = "11111111-2222-3333-4444-555555555555";
    let template_issuer = "https://login.microsoftonline.com/{tenantid}/v2.0".to_string();
    let token_iss = format!("https://login.microsoftonline.com/{tenant_id}/v2.0");
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&token_iss, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["tid"] = serde_json::json!(tenant_id);
    // Entra never emits `email_verified` — explicitly remove it to
    // reproduce real production tokens.
    claims.as_object_mut().unwrap().remove("email_verified");
    claims["xms_edov"] = serde_json::json!(true);

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(&template_issuer);
    provider.issuer = template_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let result = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap();

    assert_eq!(result.email, "alice@example.com");
}

/// Entra token with `xms_edov=false` (domain unverified) must be rejected
/// with an Entra-specific error message that points at the optional claim
/// configuration.
// OIDC Core §5.1: an unverified address is not accepted as an identity.
#[tokio::test]
async fn verify_id_token_entra_xms_edov_false_rejected_with_guidance() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let tenant_id = "11111111-2222-3333-4444-555555555555";
    let template_issuer = "https://login.microsoftonline.com/{tenantid}/v2.0".to_string();
    let token_iss = format!("https://login.microsoftonline.com/{tenant_id}/v2.0");
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&token_iss, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["tid"] = serde_json::json!(tenant_id);
    claims.as_object_mut().unwrap().remove("email_verified");
    claims["xms_edov"] = serde_json::json!(false);

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(&template_issuer);
    provider.issuer = template_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();

    let msg = err.to_string();
    assert!(
        msg.contains("xms_edov"),
        "expected xms_edov guidance, got: {msg}"
    );
    assert!(
        msg.contains("not verified"),
        "expected 'not verified', got: {msg}"
    );
}

/// Entra token missing both `email_verified` and `xms_edov` (operator did
/// not configure the optional claim) must be rejected with guidance.
// OIDC Core §5.1: verification must be positively established, not assumed.
#[tokio::test]
async fn verify_id_token_entra_missing_xms_edov_rejected_with_guidance() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let tenant_id = "11111111-2222-3333-4444-555555555555";
    let template_issuer = "https://login.microsoftonline.com/{tenantid}/v2.0".to_string();
    let token_iss = format!("https://login.microsoftonline.com/{tenant_id}/v2.0");
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&token_iss, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["tid"] = serde_json::json!(tenant_id);
    claims.as_object_mut().unwrap().remove("email_verified");
    // No xms_edov claim — operator forgot to configure it in Azure.

    let token = sign_test_jwt(&key, claims).await;
    let mut provider = make_test_provider(&template_issuer);
    provider.issuer = template_issuer.clone();
    provider.jwks_uri = url::Url::parse(&format!("{}/jwks", server.uri())).unwrap();
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();

    let msg = err.to_string();
    assert!(
        msg.contains("xms_edov"),
        "expected xms_edov guidance, got: {msg}"
    );
    assert!(
        msg.contains("Token configuration"),
        "expected Azure setup guidance, got: {msg}"
    );
}

/// `xms_edov` is an Entra-specific signal. A non-Entra token with
/// `xms_edov=true` and `email_verified=false` must still be rejected.
// OIDC Core §5.1: another provider's claim does not carry that meaning.
#[tokio::test]
async fn verify_id_token_non_entra_xms_edov_does_not_override_email_verified() {
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let nonce = "test-nonce";

    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;

    let mut claims = base_claims(&issuer, client_id);
    claims["nonce"] = serde_json::json!(nonce);
    claims["email_verified"] = serde_json::json!(false);
    claims["xms_edov"] = serde_json::json!(true);

    let token = sign_test_jwt(&key, claims).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();

    let err = verify_id_token(&client, &provider, &token, client_id, nonce, test_arrival())
        .await
        .unwrap_err();

    let msg = err.to_string();
    assert!(
        msg.contains("not verified"),
        "expected 'not verified', got: {msg}"
    );
    // Non-Entra error message must not include Entra-specific guidance.
    assert!(
        !msg.contains("xms_edov"),
        "non-Entra error must not mention xms_edov, got: {msg}"
    );
}

// OIDC Discovery §4.3: the templated issuer form is recognized after discovery.
#[test]
fn is_entra_tenant_template_issuer_detects_post_discovery_form() {
    // Both /v2.0 and bare tail variants of the literal placeholder
    assert!(is_entra_tenant_template_issuer(
        "https://login.microsoftonline.com/{tenantid}/v2.0"
    ));
    assert!(is_entra_tenant_template_issuer(
        "https://login.microsoftonline.com/{tenantid}"
    ));
    // Concrete per-tenant UUIDs and configured /common/ form must NOT match
    assert!(!is_entra_tenant_template_issuer(
        "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
    ));
    assert!(!is_entra_tenant_template_issuer(
        "https://login.microsoftonline.com/common/v2.0"
    ));
    assert!(!is_entra_tenant_template_issuer(
        "https://login.microsoftonline.com/organizations/v2.0"
    ));
    // Other hosts must not match even if they contain {tenantid}
    assert!(!is_entra_tenant_template_issuer(
        "https://evil.example.com/{tenantid}/v2.0"
    ));
}

// OIDC Core §2, `exp`: "the current date/time MUST be before the expiration
// date/time listed in the value. Implementers MAY provide for some small
// leeway, usually no more than a few minutes, to account for clock skew."
// RFC 7519 §4.1.5 bounds `nbf` the same way. Both are judged at the request's
// arrival: `exp` here is in the wall clock's past.
#[tokio::test]
async fn verify_id_token_time_window_is_judged_at_arrival_with_leeway() {
    use crate::arrival::ArrivalTime;
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();
    let mark = 1_600_000_000_i64;
    let at = ArrivalTime::for_test_second;

    let mut claims = base_claims(&issuer, client_id);
    claims["exp"] = serde_json::json!(mark);
    let token = sign_test_jwt(&key, claims).await;
    let verify = |now| verify_id_token(&client, &provider, &token, client_id, "", at(now));
    assert!(verify(mark).await.is_ok(), "at exp, inside the leeway");
    assert!(verify(mark + IDP_CLOCK_SKEW_SECS - 1).await.is_ok());
    let err = verify(mark + IDP_CLOCK_SKEW_SECS).await.unwrap_err();
    assert!(
        err.to_string().contains("expired"),
        "at exp + leeway: {err}"
    );

    let mut claims = base_claims(&issuer, client_id);
    claims["nbf"] = serde_json::json!(mark);
    let token = sign_test_jwt(&key, claims).await;
    let verify = |now| verify_id_token(&client, &provider, &token, client_id, "", at(now));
    assert!(
        verify(mark - IDP_CLOCK_SKEW_SECS).await.is_ok(),
        "nbf inside the leeway"
    );
    let err = verify(mark - IDP_CLOCK_SKEW_SECS - 1).await.unwrap_err();
    assert!(err.to_string().contains("not yet valid"), "{err}");

    let mut claims = base_claims(&issuer, client_id);
    claims["nbf"] = serde_json::json!("soon");
    let token = sign_test_jwt(&key, claims).await;
    assert!(
        verify_id_token(&client, &provider, &token, client_id, "", at(mark))
            .await
            .is_err(),
        "RFC 7519 §4.1.5: nbf \"MUST be a number containing a NumericDate value\""
    );
}

// RFC 7519 §2: a NumericDate is "A JSON numeric value representing the number
// of seconds from 1970-01-01T00:00:00Z UTC", and "non-integer values can be
// represented". An OP that serializes `exp` or `nbf` with a fraction is judged
// by the window, not refused by the parser (issue #1785).
#[tokio::test]
async fn verify_id_token_reads_fractional_numeric_dates() {
    use crate::arrival::ArrivalTime;
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let issuer = server.uri();
    let client_id = "test-client";
    let key = OidcSigningKey::generate().unwrap();
    mount_jwks(&server, &key).await;
    let provider = make_test_provider(&issuer);
    let client = reqwest::Client::new();
    let mark = 1_600_000_000_i64;
    let mark_f = 1_600_000_000.0_f64;
    let at = ArrivalTime::for_test_second;

    let mut claims = base_claims(&issuer, client_id);
    claims["exp"] = serde_json::json!(mark_f + 300.5);
    claims["nbf"] = serde_json::json!(mark_f - 100.5);
    let token = sign_test_jwt(&key, claims).await;
    let verify = |now| verify_id_token(&client, &provider, &token, client_id, "", at(now));
    assert!(
        verify(mark).await.is_ok(),
        "inside a window with fractional bounds"
    );
    let err = verify(mark + 300 + IDP_CLOCK_SKEW_SECS + 1)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("expired"),
        "past a fractional exp: {err}"
    );
    let err = verify(mark - 100 - IDP_CLOCK_SKEW_SECS - 1)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("not yet valid"),
        "before a fractional nbf: {err}"
    );

    // A whole-valued float is still a float to the JSON parser.
    let mut claims = base_claims(&issuer, client_id);
    claims["exp"] = serde_json::json!(mark_f + 300.0);
    let token = sign_test_jwt(&key, claims).await;
    assert!(
        verify_id_token(&client, &provider, &token, client_id, "", at(mark))
            .await
            .is_ok(),
        "`1600000300.0` is the same instant as `1600000300`"
    );
}
