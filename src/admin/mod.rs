//! Private administrative API (`/v1/admin/*`).
//!
//! Admin routes are deliberately isolated from user authentication: they only
//! accept the `__Host-zyl_admin` cookie, require site-origin + per-session CSRF
//! on mutations, and can be restricted to an operator network with
//! `ADMIN_ALLOWED_CIDRS`.

pub mod api_keys;
pub mod audit;
pub mod auth;
pub mod credits;
pub mod keys;
pub mod models;
pub mod monitoring;
pub mod operators;
pub mod overview;
pub mod performance;
pub mod providers;
pub mod roles;
pub mod session;
pub mod totp;
pub mod users;

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::Router;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/auth/login", post(auth::login))
        .route("/v1/admin/auth/session", get(auth::session))
        .route("/v1/admin/auth/reauth", post(auth::reauth))
        .route("/v1/admin/auth/logout", post(auth::logout))
        .route("/v1/admin/auth/sessions", get(auth::list_sessions))
        .route("/v1/admin/auth/sessions/{id}", delete(auth::revoke_session))
        .route("/v1/admin/overview", get(overview::overview))
        .route(
            "/v1/admin/operators",
            get(operators::list_operators).post(operators::create_operator),
        )
        .route(
            "/v1/admin/operators/{id}",
            patch(operators::update_operator),
        )
        .route(
            "/v1/admin/operators/{id}/revoke",
            post(operators::revoke_operator),
        )
        .route(
            "/v1/admin/operators/{id}/revoke-sessions",
            post(operators::revoke_operator_sessions),
        )
        .route("/v1/admin/monitoring", get(monitoring::snapshot))
        .route("/v1/admin/performance", get(performance::snapshot))
        .route(
            "/v1/admin/monitoring/evaluate",
            post(monitoring::evaluate_now),
        )
        .route(
            "/v1/admin/monitoring/alerts/{rule_key}/acknowledge",
            post(monitoring::acknowledge_alert),
        )
        .route("/v1/admin/users", get(users::list_users))
        .route(
            "/v1/admin/users/{id}",
            get(users::get_user).delete(users::delete_user),
        )
        .route("/v1/admin/users/{id}/status", patch(users::update_status))
        .route(
            "/v1/admin/users/{id}/revoke-sessions",
            post(users::revoke_sessions),
        )
        .route(
            "/v1/admin/users/{id}/revoke-api-keys",
            post(users::revoke_api_keys),
        )
        .route("/v1/admin/api-keys", get(api_keys::list_api_keys))
        .route(
            "/v1/admin/api-keys/{id}",
            get(api_keys::get_api_key).patch(api_keys::update_api_key),
        )
        .route(
            "/v1/admin/api-keys/{id}/revoke",
            post(api_keys::revoke_api_key),
        )
        .route(
            "/v1/admin/users/{id}/ledger",
            get(credits::list_user_ledger),
        )
        .route(
            "/v1/admin/users/{id}/credits/adjust",
            post(credits::adjust_credits),
        )
        .route("/v1/admin/users/{id}/quota", patch(credits::update_quota))
        .route("/v1/admin/models", get(models::list_models))
        .route(
            "/v1/admin/models/availability",
            patch(models::update_model_availability),
        )
        .route(
            "/v1/admin/providers/availability",
            patch(models::update_provider_availability),
        )
        .route("/v1/admin/providers", get(providers::list_providers))
        .route(
            "/v1/admin/providers/{upstream}/keys",
            post(providers::create_provider_key),
        )
        .route(
            "/v1/admin/providers/{upstream}/keys/{id}",
            patch(providers::update_provider_key).delete(providers::revoke_provider_key),
        )
        .route("/v1/admin/audit", get(audit::list_audit))
}

fn ip_in_cidrs(ip: IpAddr, cidrs: &[ipnet::IpNet]) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    cidrs.iter().any(|network| network.contains(&ip))
}

/// Optional network gate for every admin endpoint. Runs before handlers so an
/// unauthorised network cannot probe login or sessions and sees a plain 404.
pub async fn ip_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if state.config.admin_allowed_cidrs.is_empty() {
        return next.run(request).await;
    }
    let Some(peer) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0)
    else {
        return ApiError::not_found("not_found", "Recurso não encontrado.").into_response();
    };
    let ip = resolve_client_ip(&state, request.headers(), peer);
    let Ok(parsed) = ip.parse::<IpAddr>() else {
        return ApiError::not_found("not_found", "Recurso não encontrado.").into_response();
    };
    if !ip_in_cidrs(parsed, &state.config.admin_allowed_cidrs) {
        return ApiError::not_found("not_found", "Recurso não encontrado.").into_response();
    }
    next.run(request).await
}

pub(crate) fn resolve_client_ip(state: &AppState, headers: &HeaderMap, peer: SocketAddr) -> String {
    crate::client_ip::resolve_client_ip(headers, peer, &state.config.trusted_proxy_cidrs)
}

pub(crate) fn user_agent(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

pub(crate) fn normalize_reason(raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if !(3..=200).contains(&count) || trimmed.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_reason",
            "Informe um motivo entre 3 e 200 caracteres, sem caracteres de controle.",
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn normalize_optional_reason(raw: Option<&str>) -> ApiResult<Option<String>> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value) => {
            let count = value.chars().count();
            if count > 200 || value.chars().any(char::is_control) {
                return Err(ApiError::bad_request(
                    "invalid_reason",
                    "O motivo deve ter até 200 caracteres, sem caracteres de controle.",
                ));
            }
            Ok(Some(value.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_gate_handles_ipv4_ipv6_and_mapped_addresses() {
        let cidrs: Vec<ipnet::IpNet> = vec![
            "10.0.0.0/8".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        assert!(ip_in_cidrs("10.1.2.3".parse().unwrap(), &cidrs));
        assert!(ip_in_cidrs("2001:db8::1".parse().unwrap(), &cidrs));
        assert!(ip_in_cidrs("::ffff:10.1.2.3".parse().unwrap(), &cidrs));
        assert!(!ip_in_cidrs("192.0.2.1".parse().unwrap(), &cidrs));
    }

    #[test]
    fn reasons_are_trimmed_and_validated() {
        assert_eq!(
            normalize_reason("  ajuste de teste  ").unwrap(),
            "ajuste de teste"
        );
        assert!(normalize_reason("").is_err());
        assert!(normalize_reason("ab").is_err());
        assert!(normalize_reason("linha\nquebrada").is_err());
        assert_eq!(normalize_optional_reason(None).unwrap(), None);
        assert_eq!(normalize_optional_reason(Some("  ")).unwrap(), None);
        assert_eq!(
            normalize_optional_reason(Some(" manutenção ")).unwrap(),
            Some("manutenção".to_string())
        );
    }
}
