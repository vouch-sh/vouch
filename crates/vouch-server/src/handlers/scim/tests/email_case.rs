// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End-to-end regression for the email-case-sensitivity bug.
//!
//! Bug: a user pre-provisioned via SCIM with `Alice@example.com` was not
//! found during OIDC enrollment with `alice@example.com`, producing a
//! duplicate user row. The fix normalizes email to ASCII lowercase in
//! `enroll_user_with_org`, `create_scim_user`, and `get_user_by_email`.
//!
//! These tests exercise the actual HTTP SCIM `POST /scim/v2/Users`
//! endpoint (the same path Entra/Okta hit) and then call the production
//! `enroll_user_with_org` function the OIDC callback handler invokes —
//! closing the gap between the two protocols at the integration level.

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code: panicking on an assertion failure is the point"
)]

use crate::db::{enroll_user_with_org, get_user_by_email};
use crate::test_utils::TestHarness;
use crate::test_utils::test_domain;
use serde_json::json;

/// A user provisioned via the SCIM HTTP endpoint with a mixed-case email
/// must be reused (not duplicated) when the same person enrolls via the
/// OIDC path with a different casing.
#[tokio::test]
async fn scim_provisioned_user_reused_by_oidc_enrollment_across_casing() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("e2e-case.example.com")
        .await
        .expect("create org");
    let scim_token = harness
        .create_scim_token("E2E SCIM token", &org.id)
        .await
        .expect("create scim token");

    // 1. IdP/SCIM provisions the user with a mixed-case email.
    let resp = harness
        .post_json_authenticated(
            "/scim/v2/Users",
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "Alice@E2E-Case.example.com",
                "active": true,
            }),
            &scim_token,
        )
        .await
        .expect("SCIM user creation HTTP call");
    assert_eq!(resp.status, 201, "SCIM user creation should succeed");
    let created: serde_json::Value = resp.json().expect("parse SCIM response");
    let scim_user_id = created["id"]
        .as_str()
        .expect("SCIM response must include user id")
        .to_string();
    // The SCIM endpoint must return the email lowercased.
    assert_eq!(
        created["userName"].as_str(),
        Some("alice@e2e-case.example.com"),
        "SCIM endpoint must store/return the email lowercased"
    );

    // 2. The same person enrolls via OIDC; the IdP returns the email in
    //    different casing. The OIDC callback handler calls
    //    `enroll_user_with_org` exactly like this.
    let oidc_user = enroll_user_with_org(
        &harness.state.store,
        "ALICE@e2e-case.example.com",
        Some("Alice Smith"),
        Some(&test_domain("e2e-case.example.com")),
        None,
    )
    .await
    .expect("OIDC enrollment should succeed");

    // The fix: the existing SCIM-provisioned user is found — no duplicate.
    assert_eq!(
        oidc_user.id, scim_user_id,
        "OIDC enrollment must reuse the SCIM-provisioned user id"
    );
    assert_eq!(
        oidc_user.email, "alice@e2e-case.example.com",
        "OIDC enrollment must report the normalized email"
    );
    assert_eq!(
        oidc_user.org_id.as_deref(),
        Some(org.id.as_str()),
        "OIDC user must be bound to the same org as the SCIM user"
    );

    // No duplicate user row: the SCIM list endpoint reports exactly one
    // user for this org (the totalResults field).
    let list_resp = harness
        .get_authenticated("/scim/v2/Users?count=100", &scim_token)
        .await
        .expect("SCIM list users HTTP call");
    assert_eq!(list_resp.status, 200);
    let list: serde_json::Value = list_resp.json().expect("parse SCIM list response");
    assert_eq!(
        list["totalResults"].as_u64(),
        Some(1),
        "exactly one user row must exist for the org; got {list}"
    );
}

/// A second SCIM provisioning with the same email in a different case is
/// rejected by the HTTP endpoint with a 409 and leaves exactly one row.
// RFC 7644 Section 5: "Before comparing or evaluating the uniqueness of a "userName" or
// "password" attribute, service providers MUST use the preparation, enforcement, and comparison
// of internationalized strings (PRECIS) preparation and comparison rules described in Sections
// 3 and 4, respectively, of [RFC7613], which is based on the PRECIS framework specification
// [RFC7564]."
#[tokio::test]
async fn scim_duplicate_user_rejected_across_email_casing() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("e2e-dup.example.com")
        .await
        .expect("create org");
    let scim_token = harness
        .create_scim_token("E2E SCIM token", &org.id)
        .await
        .expect("create scim token");

    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "dup@e2e-dup.example.com",
        "active": true,
    });
    let first = harness
        .post_json_authenticated("/scim/v2/Users", &body, &scim_token)
        .await
        .expect("first SCIM provisioning HTTP call");
    assert_eq!(first.status, 201, "first provisioning should succeed");

    // Second provisioning with the same email in a different case.
    let body_diff_case = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "DUP@e2e-dup.example.com",
        "active": true,
    });
    let second = harness
        .post_json_authenticated("/scim/v2/Users", &body_diff_case, &scim_token)
        .await
        .expect("second SCIM provisioning HTTP call");
    assert_eq!(
        second.status, 409,
        "second provisioning with a different-case duplicate email must be rejected with 409"
    );

    // Exactly one row exists (totalResults == 1).
    let list_resp = harness
        .get_authenticated("/scim/v2/Users?count=100", &scim_token)
        .await
        .expect("SCIM list users HTTP call");
    assert_eq!(list_resp.status, 200);
    let list: serde_json::Value = list_resp.json().expect("parse SCIM list response");
    assert_eq!(
        list["totalResults"].as_u64(),
        Some(1),
        "only one user row should exist; got {list}"
    );
}

/// `get_user_by_email` (the production read path used by handlers) finds
/// a user provisioned via SCIM when given a different-cased email.
#[tokio::test]
async fn get_user_by_email_finds_scim_user_across_casing() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("e2e-get.example.com")
        .await
        .expect("create org");
    let scim_token = harness
        .create_scim_token("E2E SCIM token", &org.id)
        .await
        .expect("create scim token");

    let resp = harness
        .post_json_authenticated(
            "/scim/v2/Users",
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "Carol@E2E-Get.example.com",
                "active": true,
            }),
            &scim_token,
        )
        .await
        .expect("SCIM user creation HTTP call");
    assert_eq!(resp.status, 201);
    let created: serde_json::Value = resp.json().expect("parse SCIM response");
    let scim_user_id = created["id"].as_str().expect("user id").to_string();

    // Look up with a different casing than what was provisioned.
    let fetched = get_user_by_email(&harness.state.store, "carol@e2e-get.example.com")
        .await
        .expect("get_user_by_email query")
        .expect("user should be found via case-insensitive lookup");
    assert_eq!(fetched.id, scim_user_id);
    assert_eq!(fetched.email, "carol@e2e-get.example.com");
}

/// `GET /scim/v2/Users?filter=userName eq "..."` finds a user when the
/// filter value uses different casing than the stored (lowercase) email.
///
/// This is the end-to-end regression for the SCIM filter path: RFC 7643
/// defines `userName` with `caseExact: false`, so a client (Entra/Okta)
/// sending `userName eq "Alice@..."` must find the user stored as
/// `alice@...`. The indexed lookup in `try_indexed_user_lookup` must
/// lowercase the filter value to match the lowercase index.
// RFC 7644 Section 7.8: "When comparing Unicode strings such as those in query filters or
// testing for uniqueness of usernames and passwords, strings MUST be appropriately prepared
// before comparison."
#[tokio::test]
async fn scim_list_filter_user_name_eq_is_case_insensitive() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("e2e-filter.example.com")
        .await
        .expect("create org");
    let scim_token = harness
        .create_scim_token("E2E SCIM token", &org.id)
        .await
        .expect("create scim token");

    // Provision with a lowercase email (the storage path lowercases it).
    let resp = harness
        .post_json_authenticated(
            "/scim/v2/Users",
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "filter@e2e-filter.example.com",
                "active": true,
            }),
            &scim_token,
        )
        .await
        .expect("SCIM user creation HTTP call");
    assert_eq!(resp.status, 201, "SCIM user creation should succeed");
    let created: serde_json::Value = resp.json().expect("parse SCIM response");
    let scim_user_id = created["id"]
        .as_str()
        .expect("SCIM response must include user id")
        .to_string();

    // Mixed-case `userName eq` filter must find the user.
    let path = "/scim/v2/Users?filter=userName%20eq%20%22Filter@E2E-Filter.example.com%22";
    let list_resp = harness
        .get_authenticated(path, &scim_token)
        .await
        .expect("SCIM list users HTTP call");
    assert_eq!(list_resp.status, 200);
    let list: serde_json::Value = list_resp.json().expect("parse SCIM list response");
    assert_eq!(
        list["totalResults"].as_u64(),
        Some(1),
        "mixed-case userName eq filter should find 1 user; got {list}"
    );
    let resources = list["Resources"]
        .as_array()
        .expect("Resources must be an array");
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["id"].as_str(), Some(scim_user_id.as_str()));
    assert_eq!(
        resources[0]["userName"].as_str(),
        Some("filter@e2e-filter.example.com"),
        "returned email must be the stored lowercase form"
    );

    // A genuinely different address (not a case variant) must not match.
    let path = "/scim/v2/Users?filter=userName%20eq%20%22filter@other.example.com%22";
    let list_resp = harness
        .get_authenticated(path, &scim_token)
        .await
        .expect("SCIM list users HTTP call");
    assert_eq!(list_resp.status, 200);
    let list: serde_json::Value = list_resp.json().expect("parse SCIM list response");
    assert_eq!(
        list["totalResults"].as_u64(),
        Some(0),
        "a different address must not match; got {list}"
    );
}

/// `GET /scim/v2/Groups?filter=displayName eq "..."` finds a group when the
/// filter value uses different casing than the stored display name.
///
/// The group counterpart of the `userName` test above. RFC 7643 Section 8.7.2
/// defines Group `displayName` with `caseExact: false`, so a provisioner
/// sending `displayName eq "ENGINEERING"` must find a group stored as
/// "Engineering". The indexed lookup lowercases both sides to match.
///
/// This runs through the real router because the db-level test passes against
/// a correct parser while the endpoint is wrong — the same shape of gap that
/// let the `userName` bug ship.
#[tokio::test]
async fn scim_list_filter_group_display_name_eq_is_case_insensitive() {
    let harness = TestHarness::new().await;

    let org = harness
        .create_org("e2e-groupfilter.example.com")
        .await
        .expect("create org");
    let scim_token = harness
        .create_scim_token("E2E SCIM group token", &org.id)
        .await
        .expect("create scim token");

    let resp = harness
        .post_json_authenticated(
            "/scim/v2/Groups",
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "displayName": "Engineering",
            }),
            &scim_token,
        )
        .await
        .expect("SCIM group creation HTTP call");
    assert_eq!(resp.status, 201, "SCIM group creation should succeed");
    let created: serde_json::Value = resp.json().expect("parse SCIM response");
    let group_id = created["id"]
        .as_str()
        .expect("SCIM response must include group id")
        .to_string();

    // Uppercase filter must find the mixed-case group.
    let path = "/scim/v2/Groups?filter=displayName%20eq%20%22ENGINEERING%22";
    let list_resp = harness
        .get_authenticated(path, &scim_token)
        .await
        .expect("SCIM list groups HTTP call");
    assert_eq!(list_resp.status, 200);
    let list: serde_json::Value = list_resp.json().expect("parse SCIM list response");
    assert_eq!(
        list["totalResults"].as_u64(),
        Some(1),
        "uppercase displayName eq filter should find 1 group; got {list}"
    );
    let resources = list["Resources"]
        .as_array()
        .expect("Resources must be an array");
    assert_eq!(resources[0]["id"].as_str(), Some(group_id.as_str()));
    assert_eq!(
        resources[0]["displayName"].as_str(),
        Some("Engineering"),
        "the response body keeps the original casing"
    );

    // A different name must still not match, and must return an empty list
    // rather than an error — provisioners query this to decide whether to
    // create a group.
    let path = "/scim/v2/Groups?filter=displayName%20eq%20%22Marketing%22";
    let list_resp = harness
        .get_authenticated(path, &scim_token)
        .await
        .expect("SCIM list groups HTTP call");
    assert_eq!(
        list_resp.status, 200,
        "a miss is an empty list, not an error"
    );
    let list: serde_json::Value = list_resp.json().expect("parse SCIM list response");
    assert_eq!(list["totalResults"].as_u64(), Some(0));
}
