// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Device posture policies — browser UI handlers.

use crate::AppState;
use crate::arrival::ArrivalTime;
use crate::db::documents::audit::{CustomPolicyAdminData, PreconfiguredPolicyToggleData};
use crate::db::{self, MAX_CUSTOM_POLICIES};
use crate::error::ServiceError;
use crate::handlers::admin::flash;
use crate::impl_template_response;
use crate::infra::i18n::Tr;
use crate::services::policy as posture;
use askama::Template;
use aws_lc_rs::digest::{self, SHA256};
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use std::sync::Arc;
use vouch_common::ResourceLabel;

use crate::handlers::ValidPath;
use crate::handlers::extractors::{AdminPage, OptionalClientCert, OrgAdmin};
use crate::handlers::session::{AuthContext, extract_org_admin};

const REDIRECT_BASE: &str = "/admin/policies";

fn redirect_error(jar: CookieJar, msg: impl Into<flash::FlashText>) -> Response {
    (flash::set_err(jar, msg), Redirect::to(REDIRECT_BASE)).into_response()
}

/// Maximum length of a policy description, in Unicode characters. Matches the
/// `maxlength` the admin form advertises.
const MAX_POLICY_DESCRIPTION_CHARS: usize = 500;

/// Size bound on a stored builder spec. A legitimate spec is well under
/// this; anything larger is dropped rather than stored.
const MAX_BUILDER_SPEC_LEN: usize = 8192;

/// One row of the merged policy list — built-in (code-defined) and custom
/// (admin-authored) policies together, active first.
pub(crate) struct PolicyRow {
    /// The preconfigured slug, or `"custom"` — selects the icon and the
    /// per-OS notes in the detail drawer.
    pub slug: String,
    /// Mutation target: the slug for built-ins, the document id for
    /// customs.
    pub key: String,
    pub name: String,
    pub description: String,
    pub policy_text: String,
    /// Seed text for the editor: the rule without its header comment for
    /// built-ins, the stored text for customs.
    pub editable_text: String,
    pub active: bool,
    pub builtin: bool,
    /// Whether the stored text still validates. A policy that does not
    /// denies every request while active, so the page flags it rather than
    /// letting an admin discover that through locked-out users.
    pub valid: bool,
    /// The stored builder spec, for customs authored with the builder.
    pub builder_spec: Option<String>,
}

/// Policies page template.
#[derive(Template)]
#[template(path = "admin/policies.html")]
pub(crate) struct AdminPoliciesTemplate {
    pub auth: AuthContext,
    pub policies: Vec<PolicyRow>,
    pub flash_message: Option<String>,
    /// The builder catalog, labels pre-translated, parsed by
    /// `policy-builder.js` from a `data-` attribute.
    pub catalog_json: String,
    pub field_groups: Vec<posture::catalog::FieldRefGroup>,
    pub event_groups: Vec<posture::catalog::EventRefGroup>,
    pub custom_count: usize,
    pub max_custom: usize,
    pub active_count: usize,
    pub max_active: usize,
}

impl_template_response!(AdminPoliciesTemplate);

/// GET /admin/policies — Device posture policies page.
pub(crate) async fn admin_policies_page(
    State(state): State<Arc<AppState>>,
    jar: CookieJar,
    admin: AdminPage,
) -> Response {
    let AdminPage {
        auth,
        user_id: _,
        org_id,
    } = admin;

    let active_slugs = match db::get_active_preconfigured_slugs(&state.store, &org_id).await {
        Ok(slugs) => slugs,
        Err(e) => {
            tracing::error!("Failed to load posture config: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let mut policies: Vec<PolicyRow> = posture::PRECONFIGURED_POLICIES
        .iter()
        .map(|p| PolicyRow {
            slug: p.slug.to_string(),
            key: p.slug.to_string(),
            name: p.slug.name(),
            description: p.slug.description(),
            policy_text: p.policy_text.to_string(),
            editable_text: posture::as_editable(p.policy_text),
            active: active_slugs.iter().any(|s| s == p.slug.as_str()),
            builtin: true,
            valid: true,
            builder_spec: None,
        })
        .collect();

    let custom_count = match db::list_custom_policies(&state.store, &org_id).await {
        Ok(customs) => {
            let count = customs.len();
            policies.extend(customs.into_iter().map(|p| PolicyRow {
                slug: "custom".to_string(),
                key: p.id,
                name: p.name,
                description: p.description.unwrap_or_default(),
                valid: posture::validate_policy_text(&p.policy_text).is_ok(),
                editable_text: p.policy_text.clone(),
                policy_text: p.policy_text,
                active: p.active,
                builtin: false,
                builder_spec: p.builder_spec,
            }));
            count
        }
        Err(e) => {
            tracing::error!("Failed to load custom policies: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let active_count = policies.iter().filter(|p| p.active).count();
    // Active first; the sort is stable, so built-ins keep their catalog
    // order and customs their creation order within each half.
    policies.sort_by_key(|p| !p.active);

    // Consume any flash messages set by a prior POST → redirect, then expire
    // the cookies in the response so a refresh doesn't re-show them.
    let messages = flash::read(&jar);
    let jar = flash::clear(jar);

    let body = AdminPoliciesTemplate {
        auth,
        policies,
        flash_message: messages.err,
        catalog_json: posture::catalog::catalog_json(),
        field_groups: posture::catalog::field_reference_groups(),
        event_groups: posture::catalog::event_reference_groups(),
        custom_count,
        max_custom: MAX_CUSTOM_POLICIES,
        active_count,
        max_active: posture::MAX_ACTIVE_POLICIES,
    };
    (jar, body).into_response()
}

/// POST /admin/policies/preconfigured/{slug}/toggle
#[expect(
    clippy::too_many_arguments,
    reason = "axum extractors, one per request input; they cannot be bundled"
)]
pub(crate) async fn toggle_preconfigured_policy(
    method: Method,
    uri: OriginalUri,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    client_cert: OptionalClientCert,
    ValidPath(slug): ValidPath<String>,
    arrival: ArrivalTime,
) -> Result<Response, ServiceError> {
    if !posture::is_valid_preconfigured_slug(&slug) {
        return Err(ServiceError::api(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("Unknown preconfigured policy: {slug}"),
        ));
    }

    let (admin, org_id) = extract_org_admin(
        &state,
        &headers,
        &jar,
        method.as_str(),
        uri.path(),
        &client_cert,
        arrival,
    )
    .await?;

    // Single read of the posture config that captures the document id and
    // version alongside the active slugs. The previous flow read the slugs
    // here and then called the blind `set_preconfigured_active` helper, which
    // re-reads the doc internally and writes it back unconditionally
    // (`store.update`): two concurrent admin toggles on the same org each read
    // the same stale slug list, each mutate their own copy, and the second
    // write silently overwrites the first — one toggle is lost while both
    // requests succeed and log audit events. Capturing the version here and
    // compare-and-update-ing makes a concurrent toggle surface as a 409 the
    // admin re-reads and re-issues, instead of a silent lost update (cf.
    // `update_custom_policy`, which uses `store.modify` to the same end).
    let config = db::get_preconfigured_active_with_version(&state.store, &org_id)
        .await
        .map_err(|e| ServiceError::Internal(format!("Failed to load posture config: {e}")))?;

    let mut active_slugs = config.as_ref().map_or_default(|c| c.active_slugs.clone());

    let already_active = active_slugs.iter().any(|s| s == &slug);

    if already_active {
        active_slugs.retain(|s| s != &slug);
    } else {
        // Without App Attest no client registers with a proof, so the policy
        // would lock the organization out.
        if slug == posture::PreconfiguredSlug::ClientAttestation.as_str()
            && !state.config().require_app_attest
        {
            return Ok(redirect_error(
                jar,
                Tr::new("admin-policies-error-app-attest-off"),
            ));
        }
        // Check max active limit (count custom active inline)
        let custom_active_count = db::get_active_custom_policies(&state.store, &org_id)
            .await
            .map_err(|e| ServiceError::Internal(format!("Failed to count policies: {e}")))?
            .len();
        let total_active = active_slugs.len().saturating_add(custom_active_count);

        if total_active >= posture::MAX_ACTIVE_POLICIES {
            return Ok(redirect_error(
                jar,
                Tr::new("admin-policies-error-max-active").arg("max", posture::MAX_ACTIVE_POLICIES),
            ));
        }
        active_slugs.push(slug.clone());
    }

    // Optimistic-concurrency write: guard on the version captured above so a
    // concurrent toggle cannot silently clobber this one. The first-time
    // activation (no config doc yet) inserts.
    let applied = match config.as_ref() {
        Some(cfg) => db::compare_and_set_preconfigured_active(
            &state.store,
            &cfg.doc_id,
            cfg.version,
            &org_id,
            active_slugs,
        )
        .await
        .map_err(|e| ServiceError::Internal(format!("Failed to update posture config: {e}")))?,
        // First activation for this org: there is no version to guard on, so
        // the deterministic document ID is the serialization point. A
        // concurrent first activation returns `false` here for the same
        // reason a lost compare-and-update does, and takes the same path.
        None => db::create_preconfigured_active(&state.store, &org_id, active_slugs)
            .await
            .map_err(|e| ServiceError::Internal(format!("Failed to create posture config: {e}")))?,
    };

    if !applied {
        // A concurrent toggle won the version race and persisted its change.
        // Refuse rather than overwrite it; the admin re-reads the page and
        // re-issues the toggle against the current state. No audit event is
        // recorded — the toggle did not persist (see the custom-path analog
        // in `toggle_custom_policy`, which returns 404 + no audit event when
        // `update_custom_policy` loses the OCC race).
        return Err(ServiceError::Conflict(format!(
            "The posture policy configuration changed concurrently; please retry the '{slug}' toggle."
        )));
    }

    let action = if already_active {
        "disabled"
    } else {
        "enabled"
    };
    let data = PreconfiguredPolicyToggleData {
        action: format!("preconfigured_policy_{action}"),
        slug: &slug,
        admin_user_id: &admin.id,
    };
    state
        .audit
        .record_event(
            db::AuditEventKind::AdminPolicyToggle,
            Some(&admin.id),
            Some(&admin.email),
            &data,
        )
        .await;

    tracing::info!(
        "Admin {} {} preconfigured policy '{}'",
        admin.email,
        action,
        slug
    );

    Ok(Redirect::to("/admin/policies").into_response())
}

/// Form data for creating/updating a custom policy.
#[derive(Debug, Deserialize)]
pub(crate) struct CustomPolicyForm {
    #[serde(alias = "policy_name")]
    pub name: String,
    #[serde(default, alias = "policy_description")]
    pub description: Option<String>,
    pub policy_text: String,
    /// The serialized builder `RuleSpec` the text was generated from,
    /// absent when the admin edited the text directly.
    #[serde(default)]
    pub builder_spec: Option<String>,
}

/// Accept a submitted builder spec only if it regenerates exactly the
/// submitted text — a spec that disagrees would reopen the builder showing
/// conditions the saved policy does not enforce. A rejected spec is
/// dropped, not an error: the spec is advisory and the text is what is
/// enforced.
fn verified_builder_spec(form: &CustomPolicyForm) -> Option<&str> {
    let spec_json = form.builder_spec.as_deref()?;
    if spec_json.is_empty() {
        return None;
    }
    if spec_json.len() > MAX_BUILDER_SPEC_LEN {
        tracing::warn!("builder spec dropped: exceeds size bound");
        return None;
    }
    let spec: posture::rule::RuleSpec = match serde_json::from_str(spec_json) {
        Ok(spec) => spec,
        Err(e) => {
            tracing::warn!("builder spec dropped: does not parse: {e}");
            return None;
        }
    };
    match posture::rule::generate(&spec) {
        Ok(text) if text == form.policy_text => Some(spec_json),
        Ok(_) => {
            tracing::warn!("builder spec dropped: does not regenerate the submitted text");
            None
        }
        Err(e) => {
            tracing::warn!("builder spec dropped: does not generate: {e}");
            None
        }
    }
}

/// POST /admin/policies/custom — Create a new custom policy.
#[expect(
    clippy::too_many_arguments,
    reason = "axum extractors, one per request input; they cannot be bundled"
)]
pub(crate) async fn create_custom_policy(
    arrival: ArrivalTime,
    method: Method,
    uri: OriginalUri,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    client_cert: OptionalClientCert,
    axum::Form(form): axum::Form<CustomPolicyForm>,
) -> Result<Response, ServiceError> {
    // Validate inputs before auth
    let Ok(name) = ResourceLabel::parse(&form.name) else {
        return Ok(redirect_error(
            jar,
            Tr::new("admin-policies-error-name-length"),
        ));
    };

    if form.policy_text.is_empty()
        || form.policy_text.chars().count() > posture::catalog::MAX_POLICY_TEXT_LEN
    {
        return Ok(redirect_error(
            jar,
            Tr::new("admin-policies-error-text-length")
                .arg("max", posture::catalog::MAX_POLICY_TEXT_LEN),
        ));
    }

    if let Some(ref desc) = form.description
        && desc.chars().count() > MAX_POLICY_DESCRIPTION_CHARS
    {
        return Ok(redirect_error(
            jar,
            Tr::new("admin-policies-error-description-length")
                .arg("max", MAX_POLICY_DESCRIPTION_CHARS),
        ));
    }

    // Authenticate before parsing: policy text is attacker-influenced
    // input, so only an authenticated org admin may reach the parser.
    let (admin, org_id) = extract_org_admin(
        &state,
        &headers,
        &jar,
        method.as_str(),
        uri.path(),
        &client_cert,
        arrival,
    )
    .await?;

    if let Err(e) = posture::validate_policy_text(&form.policy_text) {
        return Ok(redirect_error(
            jar,
            Tr::new("admin-policies-error-invalid").arg("detail", e.to_string()),
        ));
    }

    let description = form.description.clone().filter(|d| !d.is_empty());

    let policy = db::create_custom_policy(
        &state.store,
        db::CreateCustomPolicyParams {
            name: name.as_str(),
            description: description.as_deref(),
            policy_text: &form.policy_text,
            org_id: &org_id,
            builder_spec: verified_builder_spec(&form),
        },
    )
    .await;
    let policy = match policy {
        Ok(policy) => policy,
        Err(db::CreateCustomPolicyError::LimitReached) => {
            return Ok(redirect_error(
                jar,
                Tr::new("admin-policies-error-max-custom").arg("max", MAX_CUSTOM_POLICIES),
            ));
        }
        Err(db::CreateCustomPolicyError::Other(e)) => return Err(e),
    };

    let policy_hash = policy_text_hash(&form.policy_text);
    let data = CustomPolicyAdminData {
        action: "custom_policy_created".to_string(),
        policy_id: &policy.id,
        policy_name: Some(&policy.name),
        admin_user_id: &admin.id,
        policy_text_hash: Some(policy_hash),
    };
    state
        .audit
        .record_event(
            db::AuditEventKind::AdminPolicyCreate,
            Some(&admin.id),
            Some(&admin.email),
            &data,
        )
        .await;

    tracing::info!(
        "Admin {} created custom policy '{}'",
        admin.email,
        policy.name
    );

    Ok(Redirect::to("/admin/policies").into_response())
}

/// POST /admin/policies/custom/{id} — Update a custom policy.
#[expect(
    clippy::too_many_arguments,
    reason = "axum extractors, one per request input; they cannot be bundled"
)]
pub(crate) async fn update_custom_policy(
    arrival: ArrivalTime,
    method: Method,
    uri: OriginalUri,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    client_cert: OptionalClientCert,
    ValidPath(id): ValidPath<String>,
    axum::Form(form): axum::Form<CustomPolicyForm>,
) -> Result<Response, ServiceError> {
    let Ok(name) = ResourceLabel::parse(&form.name) else {
        return Ok(redirect_error(
            jar,
            Tr::new("admin-policies-error-name-length"),
        ));
    };

    if form.policy_text.is_empty()
        || form.policy_text.chars().count() > posture::catalog::MAX_POLICY_TEXT_LEN
    {
        return Ok(redirect_error(
            jar,
            Tr::new("admin-policies-error-text-length")
                .arg("max", posture::catalog::MAX_POLICY_TEXT_LEN),
        ));
    }

    if let Some(ref desc) = form.description
        && desc.chars().count() > MAX_POLICY_DESCRIPTION_CHARS
    {
        return Ok(redirect_error(
            jar,
            Tr::new("admin-policies-error-description-length")
                .arg("max", MAX_POLICY_DESCRIPTION_CHARS),
        ));
    }

    let (admin, org_id) = extract_org_admin(
        &state,
        &headers,
        &jar,
        method.as_str(),
        uri.path(),
        &client_cert,
        arrival,
    )
    .await?;

    if let Err(e) = posture::validate_policy_text(&form.policy_text) {
        return Ok(redirect_error(
            jar,
            Tr::new("admin-policies-error-invalid").arg("detail", e.to_string()),
        ));
    }

    let description = form.description.clone().filter(|d| !d.is_empty());

    let result = db::update_custom_policy(
        &state.store,
        &id,
        &org_id,
        db::UpdateCustomPolicyParams {
            name: Some(name.as_str()),
            description: description
                .as_deref()
                .map_or(db::FieldUpdate::Clear, db::FieldUpdate::Set),
            policy_text: Some(&form.policy_text),
            active: None,
            // The text is being replaced, so a stale spec must not
            // survive: set the verified one or clear.
            builder_spec: verified_builder_spec(&form)
                .map_or(db::FieldUpdate::Clear, db::FieldUpdate::Set),
        },
    )
    .await
    .map_err(|e| ServiceError::Internal(format!("Failed to update policy: {e}")))?;

    if result.is_none() {
        return Err(ServiceError::api(
            StatusCode::NOT_FOUND,
            "not_found",
            "Policy not found",
        ));
    }

    let policy_hash = policy_text_hash(&form.policy_text);
    let data = CustomPolicyAdminData {
        action: "custom_policy_updated".to_string(),
        policy_id: &id,
        // Record the same trimmed name that was persisted, not the raw form
        // input, so the audit row never names a value no policy row holds.
        policy_name: Some(name.as_str()),
        admin_user_id: &admin.id,
        policy_text_hash: Some(policy_hash),
    };
    state
        .audit
        .record_event(
            db::AuditEventKind::AdminPolicyUpdate,
            Some(&admin.id),
            Some(&admin.email),
            &data,
        )
        .await;

    tracing::info!("Admin {} updated custom policy '{}'", admin.email, id);

    Ok(Redirect::to("/admin/policies").into_response())
}

/// POST /admin/policies/custom/{id}/delete — Delete a custom policy.
pub(crate) async fn delete_custom_policy(
    State(state): State<Arc<AppState>>,
    admin: OrgAdmin,
    ValidPath(id): ValidPath<String>,
) -> Result<Response, ServiceError> {
    let OrgAdmin {
        user: admin,
        org_id,
    } = admin;

    let deleted = db::delete_custom_policy(&state.store, &id, &org_id)
        .await
        .map_err(|e| ServiceError::Internal(format!("Failed to delete policy: {e}")))?;

    if !deleted {
        return Err(ServiceError::api(
            StatusCode::NOT_FOUND,
            "not_found",
            "Policy not found",
        ));
    }

    let data = CustomPolicyAdminData {
        action: "custom_policy_deleted".to_string(),
        policy_id: &id,
        policy_name: None,
        admin_user_id: &admin.id,
        policy_text_hash: None,
    };
    state
        .audit
        .record_event(
            db::AuditEventKind::AdminPolicyDelete,
            Some(&admin.id),
            Some(&admin.email),
            &data,
        )
        .await;

    tracing::info!("Admin {} deleted custom policy '{}'", admin.email, id);

    Ok(Redirect::to("/admin/policies").into_response())
}

/// POST /admin/policies/custom/{id}/toggle — Toggle active state.
pub(crate) async fn toggle_custom_policy(
    State(state): State<Arc<AppState>>,
    admin: OrgAdmin,
    jar: CookieJar,
    ValidPath(id): ValidPath<String>,
) -> Result<Response, ServiceError> {
    let OrgAdmin {
        user: admin,
        org_id,
    } = admin;

    let policy = db::get_custom_policy(&state.store, &id)
        .await
        .map_err(|e| ServiceError::Internal(format!("Failed to get policy: {e}")))?
        .ok_or_else(|| ServiceError::api(StatusCode::NOT_FOUND, "not_found", "Policy not found"))?;

    if policy.org_id != org_id {
        return Err(ServiceError::api(
            StatusCode::NOT_FOUND,
            "not_found",
            "Policy not found",
        ));
    }

    let new_active = !policy.active;

    // Check max active limit when activating.
    // Read count and write in sequence — document-store operations are
    // serialized per-org so the window is narrow, and the worst case is
    // exceeding MAX by 1 (benign for a UI toggle).
    if new_active {
        let preconfigured_count = db::get_active_preconfigured_slugs(&state.store, &org_id)
            .await
            .map_err(|e| ServiceError::Internal(format!("Failed to count policies: {e}")))?
            .len();
        let custom_active_count = db::get_active_custom_policies(&state.store, &org_id)
            .await
            .map_err(|e| ServiceError::Internal(format!("Failed to count policies: {e}")))?
            .len();
        // Subtract 1 if this policy was already counted as active
        let other_active = preconfigured_count
            .saturating_add(custom_active_count)
            .saturating_sub(usize::from(policy.active));

        if other_active >= posture::MAX_ACTIVE_POLICIES {
            return Ok(redirect_error(
                jar,
                Tr::new("admin-policies-error-max-active").arg("max", posture::MAX_ACTIVE_POLICIES),
            ));
        }
    }

    let result = db::update_custom_policy(
        &state.store,
        &id,
        &org_id,
        db::UpdateCustomPolicyParams {
            name: None,
            description: db::FieldUpdate::Keep,
            policy_text: None,
            active: Some(new_active),
            builder_spec: db::FieldUpdate::Keep,
        },
    )
    .await
    .map_err(|e| ServiceError::Internal(format!("Failed to toggle policy: {e}")))?;

    // Audit from the refreshed post-commit document returned by
    // `update_custom_policy`, not the pre-toggle `policy` snapshot: the
    // OCC retry loop can absorb a concurrent rename/re-text, in which case
    // the stale snapshot would name/hash a version the row no longer holds.
    // Cf. the sibling `update_custom_policy` handler (#1135).
    let Some(updated) = result else {
        return Err(ServiceError::api(
            StatusCode::NOT_FOUND,
            "not_found",
            "Policy not found",
        ));
    };

    let action = if new_active {
        "activated"
    } else {
        "deactivated"
    };
    let policy_hash = policy_text_hash(&updated.policy_text);
    let data = CustomPolicyAdminData {
        action: format!("custom_policy_{action}"),
        policy_id: &id,
        policy_name: Some(&updated.name),
        admin_user_id: &admin.id,
        policy_text_hash: Some(policy_hash),
    };
    state
        .audit
        .record_event(
            db::AuditEventKind::AdminPolicyToggle,
            Some(&admin.id),
            Some(&admin.email),
            &data,
        )
        .await;

    tracing::info!(
        "Admin {} {} custom policy '{}'",
        admin.email,
        action,
        updated.name
    );

    Ok(Redirect::to("/admin/policies").into_response())
}

/// SHA-256 hash of policy text, truncated to 16 hex chars. Audit
/// events record the hash so a policy change is attributable without
/// copying the policy itself into the log.
///
/// Included in audit events to trace which version of a policy was in
/// effect at the time of an admin action.
fn policy_text_hash(expression: &str) -> String {
    let hash = digest::digest(&SHA256, expression.as_bytes());
    hash.as_ref()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    reason = "test code: panic on assertion failure is acceptable"
)]
mod tests {
    use super::{MAX_POLICY_DESCRIPTION_CHARS, PolicyRow, posture};
    use crate::db;
    use crate::test_utils::*;
    use axum::http::StatusCode;
    use std::sync::Arc;
    use vouch_common::ResourceLabel;

    fn admin_cookie(token: &str) -> String {
        format!("{}={token}", vouch_common::SESSION_COOKIE_NAME)
    }

    /// Policy text that parses, for tests whose subject is a different field.
    const VALID_POLICY_TEXT: &str = "forbid (principal, action == Vouch::Action::\"IssueToken\", resource) unless { context.device.os == \"macos\" };";

    #[tokio::test]
    async fn test_update_custom_policy_audit_records_trimmed_name() {
        // #1135: the update audit event must name the value actually persisted
        // (trimmed), not the raw form input — otherwise it names a value no
        // policy row holds. Parsing once into a ResourceLabel and using it for
        // both the write and the audit is what keeps them from diverging.
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        let created = db::create_custom_policy(
            &state.store,
            db::CreateCustomPolicyParams {
                name: "Original",
                description: None,
                policy_text: VALID_POLICY_TEXT,
                org_id: &org_id,
                builder_spec: None,
            },
        )
        .await
        .expect("create custom policy");

        let form = format!(
            "policy_name={}&policy_text={}",
            urlencoding::encode(" My Policy "),
            urlencoding::encode(VALID_POLICY_TEXT),
        );
        let (status, _body) = http_post_form(
            &app,
            &format!("/admin/policies/custom/{}", created.id),
            &form,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        let stored = db::list_custom_policies(&state.store, &org_id)
            .await
            .expect("list")
            .into_iter()
            .find(|p| p.id == created.id)
            .expect("still present");
        assert_eq!(stored.name, "My Policy", "stored name is trimmed");

        let filter = db::AuditEventFilter {
            event_types: Some(vec![
                db::AuditEventKind::AdminPolicyUpdate.as_str().to_string(),
            ]),
            user_id: Some(admin.id.clone()),
            ..Default::default()
        };
        let events = state
            .audit
            .query_events(&filter)
            .await
            .expect("query audit events");
        assert_eq!(events.len(), 1, "one update -> one audit event");
        let v: serde_json::Value = serde_json::from_str(&events[0].data).expect("json");
        assert_eq!(
            v["policy_name"].as_str().expect("policy_name present"),
            stored.name.as_str(),
            "audit records the persisted (trimmed) name, not raw form.name",
        );
    }

    #[tokio::test]
    async fn test_create_stores_verified_builder_spec_and_drops_mismatched() {
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        let spec = serde_json::json!({
            "decision": "issue_token",
            "body": { "kind": "device", "conditions": [
                { "kind": "field", "field": "firewall_enabled", "op": "eq", "value": true }
            ]}
        });
        let text = posture::rule::generate(&serde_json::from_value(spec.clone()).unwrap())
            .expect("spec generates");

        // Matching spec is stored.
        let form = format!(
            "policy_name={}&policy_text={}&builder_spec={}",
            urlencoding::encode("Firewall via builder"),
            urlencoding::encode(&text),
            urlencoding::encode(&spec.to_string()),
        );
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            &form,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let stored = db::list_custom_policies(&state.store, &org_id)
            .await
            .expect("list")
            .into_iter()
            .find(|p| p.name == "Firewall via builder")
            .expect("created");
        assert!(
            stored.builder_spec.is_some(),
            "a spec that regenerates the text must be stored"
        );

        // A spec that does not regenerate the submitted text is dropped.
        let form = format!(
            "policy_name={}&policy_text={}&builder_spec={}",
            urlencoding::encode("Hand-tweaked"),
            urlencoding::encode(
                "forbid (principal, action == Vouch::Action::\"IssueToken\", resource) \
                 unless { context.device.tty };"
            ),
            urlencoding::encode(&spec.to_string()),
        );
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            &form,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let stored = db::list_custom_policies(&state.store, &org_id)
            .await
            .expect("list")
            .into_iter()
            .find(|p| p.name == "Hand-tweaked")
            .expect("created");
        assert!(
            stored.builder_spec.is_none(),
            "a spec that disagrees with the text must be dropped, not stored"
        );
    }

    // ── Admin UI Endpoints — Auth checks ─────────────────────────────────────

    #[tokio::test]
    async fn test_admin_policies_page_redirects_unauthenticated() {
        let (app, _state) = test_app().await;

        let (status, _body) = http_get(&app, "/admin/policies", &[]).await;

        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "Unauthenticated GET /admin/policies must redirect"
        );
    }

    #[tokio::test]
    async fn test_admin_policies_page_redirects_non_admin() {
        let (app, state) = test_app().await;
        let org = create_test_org(&state.store, "example.com").await;
        let member =
            create_test_user_in_org(&state.store, "member@example.com", &org.id, false).await;
        let auth_id = create_test_authenticator(&state.store, &member.id).await;
        let token = create_test_session_with(
            &state,
            TestSessionSpec {
                user_id: &member.id,
                email: &member.email,
                auth_id: Some(&auth_id),
                ..Default::default()
            },
        )
        .await;
        let cookie = admin_cookie(&token);

        let (status, _body) = http_get(&app, "/admin/policies", &[("Cookie", &cookie)]).await;

        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "Non-admin GET /admin/policies must redirect"
        );
    }

    /// The page renders for an org admin, carrying the builder's moving
    /// parts: the catalog data attribute, the three row templates, and the
    /// generated field reference — including the fields the old
    /// hand-written table had drifted away from.
    #[tokio::test]
    async fn test_admin_policies_page_renders_builder_scaffolding() {
        let (app, state) = test_app().await;
        let (_admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);

        let (status, body) = http_get(&app, "/admin/policies", &[("Cookie", &cookie)]).await;

        assert_eq!(status, StatusCode::OK, "org admin must get the page");
        for marker in [
            "id=\"policy-catalog\"",
            "data-catalog=",
            "id=\"tpl-device-row\"",
            "id=\"tpl-osfloor-row\"",
            "id=\"tpl-history-row\"",
            "id=\"policy-preview\"",
            "/static/js/policy-builder.js",
            // Generated reference covers the fields the 29-row table missed.
            "context.device.tpm_version",
            "context.device.collected_at",
            // The event reference for hand-written temporal rules.
            "input.user_agent",
            "Vouch::Action::\"IssueCredential\"::response",
        ] {
            assert!(body.contains(marker), "page must contain {marker}");
        }
        // All 11 built-ins render in the merged list.
        for policy in posture::PRECONFIGURED_POLICIES {
            assert!(
                body.contains(&policy.slug.name()),
                "built-in '{}' must appear in the merged list",
                policy.slug
            );
        }
    }

    // ── Admin UI Endpoints — CSRF checks ─────────────────────────────────────

    #[tokio::test]
    async fn test_create_custom_policy_requires_origin() {
        let (app, state) = test_app().await;
        let (_admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);

        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            "policy_name=Test&policy_text=posture.os+%3D%3D+%22macos%22",
            &[("Cookie", &cookie)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "POST without Origin header must be rejected with 403"
        );
    }

    #[tokio::test]
    async fn test_toggle_preconfigured_requires_origin() {
        let (app, state) = test_app().await;
        let (_admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);

        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/preconfigured/disk_encryption/toggle",
            "",
            &[("Cookie", &cookie)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "POST without Origin header must be rejected with 403"
        );
    }

    // ── Input Validation ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_create_custom_policy_rejects_empty_name() {
        let (app, state) = test_app().await;
        let (_admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";

        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            "policy_name=&policy_text=posture.os+%3D%3D+%22macos%22",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;

        // Empty name triggers redirect with error query param
        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "Empty name must result in redirect"
        );
    }

    // The name and description guards count Unicode characters, not UTF-8
    // bytes, so a multibyte value within the limit the form advertises is
    // stored rather than rejected.
    #[tokio::test]
    async fn test_create_custom_policy_accepts_multibyte_name_and_description() {
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        // 90 CJK characters = 270 bytes; 400 CJK characters = 1200 bytes.
        let name = "名".repeat(90);
        let description = "説".repeat(400);
        assert!(name.len() > ResourceLabel::MAX_CHARS);
        assert!(description.len() > MAX_POLICY_DESCRIPTION_CHARS);

        let form = format!(
            "policy_name={}&policy_description={}&policy_text={}",
            urlencoding::encode(&name),
            urlencoding::encode(&description),
            urlencoding::encode(VALID_POLICY_TEXT),
        );
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            &form,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        let stored = db::list_custom_policies(&state.store, &org_id)
            .await
            .expect("list")
            .into_iter()
            .find(|p| p.name == name)
            .expect("multibyte name within the character limit must be stored");
        assert_eq!(stored.description.as_deref(), Some(description.as_str()));
    }

    #[tokio::test]
    async fn test_create_custom_policy_rejects_multibyte_name_over_char_limit() {
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        let name = "名".repeat(101);
        let form = format!(
            "policy_name={}&policy_text={}",
            urlencoding::encode(&name),
            urlencoding::encode(VALID_POLICY_TEXT),
        );
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            &form,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        assert!(
            db::list_custom_policies(&state.store, &org_id)
                .await
                .expect("list")
                .is_empty(),
            "a name over the character limit must not be stored"
        );
    }

    // A name of only whitespace is empty once trimmed, and the trimmed form is
    // what gets stored.
    #[tokio::test]
    async fn test_create_custom_policy_rejects_whitespace_only_name() {
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        let form = format!(
            "policy_name={}&policy_text={}",
            urlencoding::encode("   "),
            urlencoding::encode(VALID_POLICY_TEXT),
        );
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            &form,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        assert!(
            db::list_custom_policies(&state.store, &org_id)
                .await
                .expect("list")
                .is_empty(),
            "a whitespace-only name must not be stored"
        );
    }

    // The update path bounds the description too, so a policy cannot be given
    // an unbounded description after creation.
    #[tokio::test]
    async fn test_update_custom_policy_rejects_description_over_char_limit() {
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        let form = format!(
            "policy_name={}&policy_text={}",
            urlencoding::encode("Original"),
            urlencoding::encode(VALID_POLICY_TEXT),
        );
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            &form,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let created = db::list_custom_policies(&state.store, &org_id)
            .await
            .expect("list")
            .into_iter()
            .find(|p| p.name == "Original")
            .expect("created");

        let long_description = "x".repeat(501);
        let form = format!(
            "policy_name={}&policy_description={}&policy_text={}",
            urlencoding::encode("Renamed"),
            urlencoding::encode(&long_description),
            urlencoding::encode(VALID_POLICY_TEXT),
        );
        let (status, _body) = http_post_form(
            &app,
            &format!("/admin/policies/custom/{}", created.id),
            &form,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        let after = db::list_custom_policies(&state.store, &org_id)
            .await
            .expect("list")
            .into_iter()
            .find(|p| p.id == created.id)
            .expect("still present");
        assert_eq!(
            after.name, "Original",
            "an over-long description must reject the whole update"
        );
        assert!(after.description.is_none());
    }

    #[tokio::test]
    async fn test_create_custom_policy_rejects_long_cel() {
        let (app, state) = test_app().await;
        let (_admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";

        let long_cel = "a".repeat(1025);
        let body = format!(
            "policy_name=Test&policy_text={}",
            urlencoding::encode(&long_cel)
        );
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/custom",
            &body,
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "over-length policy text must result in redirect"
        );
    }

    #[tokio::test]
    async fn test_toggle_preconfigured_invalid_slug() {
        let (app, state) = test_app().await;
        let (_admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";

        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/preconfigured/nonexistent_slug_xyz/toggle",
            "",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "Unknown preconfigured slug must return 404"
        );
    }

    #[tokio::test]
    async fn test_toggle_preconfigured_activates_and_logs_audit_event() {
        // Happy path: activating a preconfigured policy on an org with no
        // prior config takes the insert branch, persists the slug, and logs
        // exactly one `admin_policy_toggle` audit event.
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        let before = count_toggle_audit_events(&state, &admin.id).await;
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/preconfigured/firewall/toggle",
            "",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "successful toggle must redirect"
        );

        let slugs = db::get_active_preconfigured_slugs(&state.store, &org_id)
            .await
            .expect("slugs");
        assert!(
            slugs.iter().any(|s| s == "firewall"),
            "firewall must be active after the toggle: {slugs:?}"
        );

        let after = count_toggle_audit_events(&state, &admin.id).await;
        assert_eq!(
            after,
            before + 1,
            "exactly one audit event must follow a successful toggle"
        );
    }

    /// Client Attestation would lock the organization out of a server that asks
    /// for no proof, so it cannot be turned on there. It can be turned off.
    #[tokio::test]
    async fn test_toggle_client_attestation_needs_app_attest() {
        for (required, was_active, is_active) in [
            (false, false, false),
            (true, false, true),
            (false, true, false),
        ] {
            let (app, state) = test_app().await;
            let mut config = (**state.config()).clone();
            config.require_app_attest = required;
            state.config.store(std::sync::Arc::new(config));
            let (admin, token) = create_test_org_admin(&state).await;
            let cookie = admin_cookie(&token);
            let org_id = admin.org_id.clone().expect("admin has org");
            if was_active {
                db::set_preconfigured_active(
                    &state.store,
                    &org_id,
                    vec!["client_attestation".to_string()],
                )
                .await
                .expect("seed active");
            }

            let before = count_toggle_audit_events(&state, &admin.id).await;
            let (status, _body) = http_post_form(
                &app,
                "/admin/policies/preconfigured/client_attestation/toggle",
                "",
                &[("Cookie", &cookie), ("Origin", "https://test.example.com")],
            )
            .await;
            assert_eq!(status, StatusCode::SEE_OTHER);

            let slugs = db::get_active_preconfigured_slugs(&state.store, &org_id)
                .await
                .expect("slugs");
            assert_eq!(slugs.contains(&"client_attestation".to_string()), is_active);
            let recorded = count_toggle_audit_events(&state, &admin.id).await - before;
            assert_eq!(recorded, usize::from(was_active != is_active));
        }
    }

    #[tokio::test]
    async fn test_toggle_preconfigured_deactivates_and_logs_audit_event() {
        // Happy path: toggling an already-active slug removes it and logs one
        // audit event. Covers the `Some(doc)` + already_active → retain branch.
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        db::set_preconfigured_active(&state.store, &org_id, vec!["firewall".to_string()])
            .await
            .expect("seed active");

        let before = count_toggle_audit_events(&state, &admin.id).await;
        let (status, _body) = http_post_form(
            &app,
            "/admin/policies/preconfigured/firewall/toggle",
            "",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "deactivate must redirect");

        let slugs = db::get_active_preconfigured_slugs(&state.store, &org_id)
            .await
            .expect("slugs");
        assert!(
            !slugs.iter().any(|s| s == "firewall"),
            "firewall must be deactivated: {slugs:?}"
        );

        let after = count_toggle_audit_events(&state, &admin.id).await;
        assert_eq!(
            after,
            before + 1,
            "exactly one audit event must follow a successful deactivation"
        );
    }

    /// Regression: two concurrent admin toggles on the same org previously
    /// each read the same stale slug list, each mutated their own copy, and
    /// the blind `store.update` made the second write silently overwrite the
    /// first — one toggle was lost while both requests returned a success
    /// redirect and logged an audit event.
    ///
    /// The handler now captures the document version and writes via
    /// `compare_and_set_preconfigured_active` (a single-shot
    /// `compare_and_update`), so a concurrent toggle surfaces as a `409
    /// Conflict` and the earlier write survives. This deterministically
    /// reproduces the race using the `compare_and_update` test seam: the hook
    /// fires inside `compare_and_update` right before the guarded `UPDATE`
    /// and commits a concurrent admin's activation of `firewall` through a
    /// hookless writer (`store.update`, which does not re-enter the hook),
    /// bumping the config's version. The handler's guarded `UPDATE` (with the
    /// stale version) then matches zero rows → `Ok(false)` → `409`.
    #[tokio::test]
    async fn test_toggle_preconfigured_concurrent_toggle_returns_conflict() {
        use crate::db::documents::posture_policy::PostureConfigDoc;

        let (app, state) = test_app_with_modify_hook(|store| {
            let writer = store.clone();
            store.set_compare_and_update_test_hook(Arc::new(move |doc_id: &str| {
                let writer = writer.clone();
                let doc_id = doc_id.to_string();
                Box::pin(async move {
                    // Only act on the posture-config document; `get::<T>`
                    // filters by `doc_type`, so any other `compare_and_update`
                    // (none in this test, but defensively) returns `None`.
                    let Some(doc) = writer.get::<PostureConfigDoc>(&doc_id).await.expect("read")
                    else {
                        return;
                    };
                    // Simulate a concurrent admin activating `firewall` on top
                    // of the current slugs. `store.update` is the blind path
                    // that does NOT fire the `compare_and_update` hook, so
                    // there is no recursion.
                    let mut data = doc.data;
                    if !data.active_slugs.iter().any(|s| s == "firewall") {
                        data.active_slugs.push("firewall".to_string());
                    }
                    writer
                        .update(&doc_id, &data)
                        .await
                        .expect("concurrent toggle");
                })
            }));
        })
        .await;

        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");

        // Start from `disk_encryption` active so the handler reads a
        // non-empty list and toggles `screen_lock` on top of it — the exact
        // interleaving from the bug report (Request A adds screen_lock while a
        // concurrent request adds firewall).
        db::set_preconfigured_active(&state.store, &org_id, vec!["disk_encryption".to_string()])
            .await
            .expect("seed");

        let before = count_toggle_audit_events(&state, &admin.id).await;
        let (status, body) = http_post_form(
            &app,
            "/admin/policies/preconfigured/screen_lock/toggle",
            "",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "a concurrent toggle must surface as 409, not a silent overwrite: {body}"
        );
        assert!(
            body.contains("conflict"),
            "the 409 body must carry the conflict code: {body}"
        );

        // No audit event for the losing (rejected) toggle.
        let after = count_toggle_audit_events(&state, &admin.id).await;
        assert_eq!(
            after, before,
            "no audit event must be logged when the toggle did not persist"
        );

        // The concurrent winner's write survives; the rejected toggle's slug
        // does not. Before the fix the handler's blind write would have
        // clobbered the list with `["disk_encryption", "screen_lock"]`,
        // silently losing the concurrent `firewall` activation.
        let slugs = db::get_active_preconfigured_slugs(&state.store, &org_id)
            .await
            .expect("slugs");
        assert!(
            slugs.iter().any(|s| s == "firewall"),
            "the concurrent winner's slug must survive: {slugs:?}"
        );
        assert!(
            !slugs.iter().any(|s| s == "screen_lock"),
            "the rejected toggle's slug must NOT persist: {slugs:?}"
        );
        assert!(
            slugs.iter().any(|s| s == "disk_encryption"),
            "the pre-existing slug must survive: {slugs:?}"
        );
    }

    // ── Custom policy toggle ─────────────────────────────────────────────────

    /// Helper: create a custom policy (inactive) owned by `create_test_org_admin`'s org
    /// and return its id.
    async fn create_inactive_custom_policy(state: &crate::AppState, org_id: &str) -> String {
        let policy = db::create_custom_policy(
            &state.store,
            db::CreateCustomPolicyParams {
                name: "Toggle Me",
                description: None,
                policy_text: "posture.os == \"linux\"",
                org_id,
                builder_spec: None,
            },
        )
        .await
        .expect("create custom policy");
        policy.id
    }

    /// Count `admin_policy_toggle` audit events for `admin_id`.
    async fn count_toggle_audit_events(state: &crate::AppState, admin_id: &str) -> usize {
        let filter = db::AuditEventFilter {
            event_types: Some(vec![
                db::AuditEventKind::AdminPolicyToggle.as_str().to_string(),
            ]),
            user_id: Some(admin_id.to_string()),
            ..Default::default()
        };
        state
            .audit
            .query_events(&filter)
            .await
            .expect("query audit events")
            .len()
    }

    #[tokio::test]
    async fn test_toggle_custom_policy_activates_and_logs_audit_event() {
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";

        let org_id = admin.org_id.clone().expect("admin has org");
        let policy_id = create_inactive_custom_policy(&state, &org_id).await;

        let before = count_toggle_audit_events(&state, &admin.id).await;
        let (status, _body) = http_post_form(
            &app,
            &format!("/admin/policies/custom/{policy_id}/toggle"),
            "",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "Successful toggle must redirect"
        );

        // The policy is now active in the DB.
        let updated = db::get_custom_policy(&state.store, &policy_id)
            .await
            .expect("get policy")
            .expect("policy exists");
        assert!(updated.active, "policy must be activated by the toggle");

        // Exactly one new toggle audit event was logged for the admin.
        let after = count_toggle_audit_events(&state, &admin.id).await;
        assert_eq!(
            after,
            before + 1,
            "exactly one audit event must follow a successful toggle"
        );
    }

    #[tokio::test]
    async fn test_toggle_custom_policy_unknown_id_returns_not_found() {
        let (app, state) = test_app().await;
        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";

        let before = count_toggle_audit_events(&state, &admin.id).await;
        let (status, body) = http_post_form(
            &app,
            "/admin/policies/custom/does-not-exist/toggle",
            "",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "Toggle of unknown policy id must return 404: {body}"
        );
        assert!(
            body.contains("not_found"),
            "404 body must carry the not_found code: {body}"
        );

        // No audit event may be logged for a failed toggle.
        let after = count_toggle_audit_events(&state, &admin.id).await;
        assert_eq!(
            after, before,
            "no audit event must be logged when the policy is not found"
        );
    }

    /// Regression: when the policy is deleted between the handler's initial
    /// GET and its `db::update_custom_policy` call (the OCC race window),
    /// `update_custom_policy` returns `Ok(None)`. The handler must return
    /// 404 NOT_FOUND and must NOT log an audit event.
    ///
    /// Before the fix the handler ignored the `None` result, logged a
    /// fraudulent `admin_policy_toggle` audit event, and returned a success
    /// redirect.
    #[tokio::test]
    async fn test_toggle_custom_policy_concurrent_delete_returns_not_found() {
        // Build the app with a `modify` hook that deletes whichever document
        // is being modified on the first OCC attempt. There is exactly one
        // custom policy in this test, so the hook deterministically deletes
        // it mid-flight, forcing `update_custom_policy` to return `Ok(None)`
        // exactly as it does in production when a policy is deleted
        // concurrently.
        //
        // The hook writes through a hookless clone of the store (mirroring the
        // pattern in `db::tests`) so the delete does not re-enter the hook.
        let (app, state) = test_app_with_modify_hook(|store| {
            let writer = store.clone();
            store.set_modify_test_hook(Arc::new(move |doc_id: &str, attempt: u32| {
                let writer = writer.clone();
                let doc_id = doc_id.to_string();
                Box::pin(async move {
                    if attempt != 0 {
                        return;
                    }
                    // Delete the policy mid-flight so `modify` re-reads a
                    // missing document and `update_custom_policy` returns
                    // `Ok(None)`.
                    let _ = writer.delete(&doc_id).await;
                })
            }));
        })
        .await;

        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";

        let org_id = admin.org_id.clone().expect("admin has org");
        let policy_id = create_inactive_custom_policy(&state, &org_id).await;

        let before = count_toggle_audit_events(&state, &admin.id).await;
        let (status, body) = http_post_form(
            &app,
            &format!("/admin/policies/custom/{policy_id}/toggle"),
            "",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "Toggle of a policy deleted mid-flight must return 404, not a success redirect: {body}"
        );
        assert!(
            body.contains("not_found"),
            "race-condition 404 body must carry the not_found code: {body}"
        );

        // The fraudulent audit event must NOT be logged.
        let after = count_toggle_audit_events(&state, &admin.id).await;
        assert_eq!(
            after, before,
            "no audit event must be logged when the update did not occur"
        );

        // Confirm the policy is really gone (the hook deleted it).
        let gone = db::get_custom_policy(&state.store, &policy_id)
            .await
            .expect("get policy");
        assert!(
            gone.is_none(),
            "policy must have been deleted by the OCC hook"
        );
    }

    /// Regression: a concurrent full update that renames/re-texts the policy
    /// between `toggle_custom_policy`'s initial `get_custom_policy` and its
    /// `update_custom_policy` commit is absorbed by the OCC retry loop — the
    /// toggle's `modify` closure only touches `active`, so it re-reads the
    /// concurrent update's name/text and commits on top. The toggle succeeds
    /// (303), the DB row holds the concurrent update's name/text plus the
    /// toggled `active`, and `db::update_custom_policy` returns the refreshed
    /// post-commit document. The `AdminPolicyToggle` audit event must reflect
    /// that persisted state (name + `policy_text_hash`), not the stale
    /// pre-toggle snapshot — otherwise it names/hashes a version the row no
    /// longer holds at commit time, defeating `policy_text_hash`'s purpose of
    /// tracing "which version was in effect at the time of an admin action."
    ///
    /// This deterministically drives the race with `set_modify_test_hook` (the
    /// same seam as the concurrent-delete test above): on the toggle's first
    /// OCC attempt the hook issues a blind `store.update` that renames +
    /// re-texts the policy, bumping its version. The toggle's first
    /// `compare_and_update` then matches zero rows, the loop retries, re-reads
    /// the new name/text, applies `active`, and commits.
    #[tokio::test]
    async fn test_toggle_custom_policy_concurrent_update_audits_persisted_name_and_hash() {
        use crate::db::documents::posture_policy::CustomPosturePolicyDoc;

        let new_text = VALID_POLICY_TEXT;
        let (app, state) = test_app_with_modify_hook(|store| {
            let writer = store.clone();
            store.set_modify_test_hook(Arc::new(move |doc_id: &str, attempt: u32| {
                let writer = writer.clone();
                let doc_id = doc_id.to_string();
                let new_text = new_text.to_string();
                Box::pin(async move {
                    if attempt != 0 {
                        return;
                    }
                    let Some(doc) = writer
                        .get::<CustomPosturePolicyDoc>(&doc_id)
                        .await
                        .expect("read policy")
                    else {
                        return;
                    };
                    let mut data = doc.data;
                    data.name = "ConcurrentRename".to_string();
                    data.policy_text = new_text;
                    writer
                        .update(&doc_id, &data)
                        .await
                        .expect("concurrent full update");
                })
            }));
        })
        .await;

        let (admin, token) = create_test_org_admin(&state).await;
        let cookie = admin_cookie(&token);
        let origin = "https://test.example.com";
        let org_id = admin.org_id.clone().expect("admin has org");
        let policy_id = create_inactive_custom_policy(&state, &org_id).await;
        let pre_toggle_text = "posture.os == \"linux\"";

        let (status, body) = http_post_form(
            &app,
            &format!("/admin/policies/custom/{policy_id}/toggle"),
            "",
            &[("Cookie", &cookie), ("Origin", origin)],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SEE_OTHER,
            "toggle must succeed after the OCC retry: {body}"
        );

        let stored = db::get_custom_policy(&state.store, &policy_id)
            .await
            .expect("get")
            .expect("policy exists");
        assert!(stored.active, "toggle must flip active to true");
        assert_eq!(
            stored.name, "ConcurrentRename",
            "concurrent rename persisted"
        );
        assert_eq!(
            stored.policy_text, VALID_POLICY_TEXT,
            "concurrent re-text persisted"
        );

        // The audit event must agree with the persisted post-commit row, not
        // the pre-toggle snapshot. Before the fix this asserted the stale
        // `policy_name == "Toggle Me"` and `policy_text_hash ==
        // hash(pre_toggle_text)`.
        let filter = db::AuditEventFilter {
            event_types: Some(vec![
                db::AuditEventKind::AdminPolicyToggle.as_str().to_string(),
            ]),
            user_id: Some(admin.id.clone()),
            ..Default::default()
        };
        let events = state
            .audit
            .query_events(&filter)
            .await
            .expect("query audit events");
        assert_eq!(events.len(), 1, "exactly one toggle audit event");
        let v: serde_json::Value = serde_json::from_str(&events[0].data).expect("json");
        assert_eq!(
            v["policy_name"].as_str().unwrap(),
            stored.name,
            "audit policy_name must match the persisted (post-commit) name, not the pre-toggle snapshot"
        );
        assert_eq!(
            v["policy_name"].as_str().unwrap(),
            "ConcurrentRename",
            "audit must not record the stale pre-toggle name 'Toggle Me'"
        );
        assert_eq!(
            v["policy_text_hash"].as_str().unwrap(),
            super::policy_text_hash(&stored.policy_text),
            "audit hash must match the persisted (post-commit) text"
        );
        assert_eq!(
            v["policy_text_hash"].as_str().unwrap(),
            super::policy_text_hash(VALID_POLICY_TEXT),
            "audit must not record the stale pre-toggle text hash"
        );
        assert_ne!(
            v["policy_text_hash"].as_str().unwrap(),
            super::policy_text_hash(pre_toggle_text),
            "audit must not record the hash of the superseded text"
        );
    }

    /// A stored policy that fails validation is flagged on the page, so an
    /// admin sees it before users are locked out.
    #[tokio::test]
    async fn test_policies_page_flags_invalid_custom_policy() {
        let (app, state) = test_app().await;
        let (admin, _token) = create_test_org_admin(&state).await;
        let org_id = admin.org_id.clone().expect("admin must have an org");

        // A bare boolean expression stores fine but is not a policy.
        db::create_custom_policy(
            &state.store,
            db::CreateCustomPolicyParams {
                name: "Unparseable",
                description: None,
                policy_text: "posture.disk_encryption_enabled == true",
                org_id: &org_id,
                builder_spec: None,
            },
        )
        .await
        .expect("create unparseable policy");

        let rows: Vec<PolicyRow> = db::list_custom_policies(&state.store, &org_id)
            .await
            .expect("list")
            .into_iter()
            .map(|p| PolicyRow {
                slug: "custom".to_string(),
                key: p.id,
                name: p.name,
                description: p.description.unwrap_or_default(),
                valid: posture::validate_policy_text(&p.policy_text).is_ok(),
                editable_text: p.policy_text.clone(),
                policy_text: p.policy_text,
                active: p.active,
                builtin: false,
                builder_spec: p.builder_spec,
            })
            .collect();

        let unparseable = rows
            .iter()
            .find(|r| r.name == "Unparseable")
            .expect("unparseable policy row");
        assert!(
            !unparseable.valid,
            "text that does not validate must be flagged on the policies page"
        );
        drop(app);
    }
}
