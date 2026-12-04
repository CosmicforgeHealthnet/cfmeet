//! ADR 0075 (Partner Portal) at the gateway, against the REAL generated routes of the
//! Developer Platform family and a real (fake) Developer Platform upstream:
//!
//! * `API_GATEWAY_PARTNER_ACCOUNTS_ENABLED`: off, `/v1/partner-auth/*` and
//!   `/v1/partner-account*` are NOT_FOUND exactly like an unknown route;
//! * `/v1/partner-auth/*` is anonymous (no service token), sign-out transports exactly a
//!   `Bearer cfps_…`; `/v1/partner-account*` and the console additions transport `cfps_`
//!   as the session; `cfpr_` / `cfpsu_` / `cfpmf_` are never a bearer credential and no
//!   partner token is ever a machine credential;
//! * the per-client-address ceiling of `/v1/partner-auth/*` (TCP peer, or the entry the
//!   trusted proxy wrote);
//! * CORS for the Partner Portal origin on the `developer-platform` family only;
//! * request logs: one entry per proxied request of an environment, route templates
//!   only, the validated `X-CF-SDK` header and the upstream `error.code`, flushed to
//!   `POST /internal/v1/gateway/request-logs` (`developer-request-log.ingest`).

mod common;

use std::sync::{Arc, Mutex};

use api_gateway::{
    catalogue,
    quota::{Limits, QuotaAuthority, QuotaEngine, UsageBatch},
    request_logs::{
        DeveloperPlatformRequestLogs, RequestLogBuffer, RequestLogRecord, RequestLogSink,
    },
    routing::{RouteDefinition, RoutingControls},
};
use axum::http::{Method, StatusCode};
use cf_service_auth::{services, ApplicationEnvironmentKind, CorrelationId, ServiceId};
use common::*;
use serde_json::json;
use uuid::Uuid;

const CRED: &str = "cfmk_sbx_aaaaaaaaaaaaaaaaaaaaaaaa_bbbb";
const SESSION: &str = "cfps_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const REFRESH: &str = "cfpr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SIGN_UP: &str = "cfpsu_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MFA: &str = "cfpmf_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const PORTAL: &str = "https://console.cfmeet.com";
const ENV_ID: &str = "3f0f4c1e-6a7b-4c2d-9e8f-0a1b2c3d4e5f";

/// The generated Developer Platform routes (Partner Portal accounts on or off) plus the
/// synthetic test table.
fn routes(partner_accounts: bool) -> Vec<RouteDefinition> {
    let controls = RoutingControls {
        partner_accounts,
        ..RoutingControls::default()
    };
    let mut r: Vec<_> = catalogue::definitions(&controls)
        .unwrap()
        .into_iter()
        .filter(|d| d.domain == "developer-platform")
        .collect();
    r.extend(test_routes());
    r
}

async fn gateway(partner_accounts: bool) -> Gateway {
    Gateway::with(Options {
        routes: Some(routes(partner_accounts)),
        controls: RoutingControls {
            partner_accounts,
            ..RoutingControls::default()
        },
        oauth: true,
        ..Options::default()
    })
    .await
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn partner_accounts_routes_are_not_found_like_unknown_routes_while_the_flag_is_off() {
    let g = gateway(false).await;
    let unknown = g
        .call(
            Method::POST,
            "/v1/partner-auth/nothing-here",
            &[],
            Some("{}"),
        )
        .await;
    for (method, path) in [
        (Method::POST, "/v1/partner-auth/email-codes"),
        (Method::POST, "/v1/partner-auth/sign-out"),
        (Method::GET, "/v1/partner-account"),
        (Method::GET, "/v1/partner-account/sessions"),
    ] {
        let r = g.call(method, path, &[], None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(r.code(), unknown.code(), "{path}");
        assert_eq!(r.headers.get("allow"), None, "{path}");
    }
    assert_eq!(g.dp().count(), 0);
    // The console additions, status and changelog do not depend on the flag.
    let r = g.get("/v1/changelog", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(g.dp().last().path, "/v1/changelog");
}

/// Every Partner Portal route (flag on) reaches the Developer Platform with its declared
/// authentication: the anonymous sign-in family without a gateway token, the partner
/// account and console routes with the `cfps_` session as `X-CF-User-Session`.
#[tokio::test]
async fn every_partner_portal_route_reaches_the_developer_platform_with_its_auth_mode() {
    let g = gateway(true).await;
    let anonymous = [
        (Method::POST, "/v1/partner-auth/email-codes"),
        (Method::POST, "/v1/partner-auth/email-codes/verify"),
        (Method::POST, "/v1/partner-auth/sign-up"),
        (Method::POST, "/v1/partner-auth/refresh"),
        (Method::POST, "/v1/partner-auth/sso/start"),
        (Method::POST, "/v1/partner-auth/sso/complete"),
        (Method::POST, "/v1/partner-auth/mfa/verify"),
        (Method::GET, "/v1/platform-status"),
        (Method::GET, "/v1/changelog"),
    ];
    for (method, path) in anonymous {
        let body = (method == Method::POST).then_some(r#"{"email":"ada@acme.io"}"#);
        let headers: &[(&str, &str)] = if body.is_some() {
            &[("content-type", "application/json")]
        } else {
            &[]
        };
        let r = g.call(method.clone(), path, headers, body).await;
        assert_eq!(r.status, StatusCode::OK, "{method} {path}: {}", r.json);
        let got = g.dp().last();
        assert_eq!(
            (got.method.as_str(), got.path.as_str()),
            (method.as_str(), path)
        );
        assert!(got.issuer.is_none(), "{path}: anonymous, no service token");
        assert!(got.headers.get("authorization").is_none(), "{path}");
        assert!(got.headers.get("x-cf-user-session").is_none(), "{path}");
    }
    let session = [
        (Method::GET, "/v1/partner-account".to_string()),
        (Method::PATCH, "/v1/partner-account".into()),
        (Method::GET, "/v1/partner-account/sessions".into()),
        (
            Method::DELETE,
            format!("/v1/partner-account/sessions/{ENV_ID}"),
        ),
        (
            Method::POST,
            "/v1/partner-account/sessions/revoke-others".into(),
        ),
        (Method::GET, "/v1/partner-account/security-events".into()),
        (Method::GET, "/v1/partner-account/invitations".into()),
        (
            Method::POST,
            format!("/v1/partner-account/invitations/{ENV_ID}/accept"),
        ),
        (
            Method::POST,
            format!("/v1/partner-account/invitations/{ENV_ID}/decline"),
        ),
        (Method::GET, "/v1/partner-account/notifications".into()),
        (
            Method::POST,
            "/v1/partner-account/notifications/read".into(),
        ),
        (Method::POST, "/v1/partner-account/mfa/totp".into()),
        (Method::DELETE, "/v1/partner-account/mfa/totp".into()),
        (Method::POST, "/v1/partner-account/mfa/totp/confirm".into()),
        (
            Method::POST,
            format!("/v1/organizations/{ENV_ID}/invitations/i-1/resend"),
        ),
        (
            Method::GET,
            format!("/v1/organizations/{ENV_ID}/onboarding"),
        ),
        (Method::GET, format!("/v1/organizations/{ENV_ID}/overview")),
        (
            Method::GET,
            format!("/v1/organizations/{ENV_ID}/usage/series"),
        ),
        (
            Method::GET,
            format!("/v1/organizations/{ENV_ID}/usage/endpoints"),
        ),
        (
            Method::GET,
            format!("/v1/environments/{ENV_ID}/request-logs"),
        ),
        (
            Method::GET,
            format!("/v1/environments/{ENV_ID}/request-logs/req_1"),
        ),
        (
            Method::GET,
            format!("/v1/environments/{ENV_ID}/error-groups"),
        ),
        (
            Method::GET,
            format!("/v1/environments/{ENV_ID}/webhooks/health"),
        ),
        (
            Method::GET,
            format!("/v1/organizations/{ENV_ID}/alert-rules"),
        ),
        (
            Method::PUT,
            format!("/v1/organizations/{ENV_ID}/alert-rules"),
        ),
        (Method::GET, format!("/v1/organizations/{ENV_ID}/alerts")),
        (
            Method::GET,
            format!("/v1/projects/{ENV_ID}/production-access/prechecks"),
        ),
        (
            Method::POST,
            format!("/v1/production-access-requests/{ENV_ID}/respond"),
        ),
        (
            Method::GET,
            format!("/v1/production-access-requests/{ENV_ID}/timeline"),
        ),
        (Method::GET, format!("/v1/organizations/{ENV_ID}/sso")),
        (Method::PUT, format!("/v1/organizations/{ENV_ID}/sso")),
        (
            Method::GET,
            format!("/v1/organizations/{ENV_ID}/sso/domains"),
        ),
        (
            Method::POST,
            format!("/v1/organizations/{ENV_ID}/sso/domains"),
        ),
        (
            Method::POST,
            format!("/v1/organizations/{ENV_ID}/sso/domains/acme.io/verify"),
        ),
        (
            Method::DELETE,
            format!("/v1/organizations/{ENV_ID}/sso/domains/acme.io"),
        ),
        (
            Method::GET,
            format!("/v1/organizations/{ENV_ID}/security-policy"),
        ),
        (
            Method::PUT,
            format!("/v1/organizations/{ENV_ID}/security-policy"),
        ),
        (
            Method::GET,
            format!("/v1/organizations/{ENV_ID}/support-tickets"),
        ),
        (
            Method::POST,
            format!("/v1/organizations/{ENV_ID}/support-tickets"),
        ),
        (Method::GET, format!("/v1/support-tickets/{ENV_ID}")),
        (
            Method::POST,
            format!("/v1/support-tickets/{ENV_ID}/messages"),
        ),
        (Method::POST, format!("/v1/support-tickets/{ENV_ID}/close")),
    ];
    let auth = bearer(SESSION);
    for (method, path) in session {
        let r = g
            .call(
                method.clone(),
                &path,
                &[("authorization", auth.as_str())],
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{method} {path}: {}", r.json);
        let got = g.dp().last();
        assert_eq!(
            (got.method.as_str(), got.path.as_str()),
            (method.as_str(), path.as_str())
        );
        assert_eq!(got.issuer.as_deref(), Some(services::API_GATEWAY), "{path}");
        assert_eq!(
            got.headers.get("x-cf-user-session").unwrap(),
            SESSION,
            "{path}: the partner session is the console session"
        );
        assert!(got.headers.get("authorization").is_none(), "{path}");
        assert!(got.delegated.is_none(), "{path}: never a machine context");
    }
    // Console-only: no route of the family answers a session without a token.
    let r = g.get("/v1/partner-account", None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sign_out_transports_exactly_the_partner_session() {
    let g = gateway(true).await;
    let auth = bearer(SESSION);
    let r = g
        .call(
            Method::POST,
            "/v1/partner-auth/sign-out",
            &[("authorization", auth.as_str())],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let got = g.dp().last();
    assert_eq!(got.path, "/v1/partner-auth/sign-out");
    assert_eq!(got.headers.get("authorization").unwrap(), auth.as_str());
    assert!(
        got.issuer.is_none(),
        "no gateway authority next to the session"
    );
    assert!(got.headers.get("x-cf-user-session").is_none());
    let before = g.dp().count();
    // Nothing else is transported on sign-out.
    for (value, status) in [
        (bearer(REFRESH), StatusCode::UNAUTHORIZED),
        (bearer(SIGN_UP), StatusCode::UNAUTHORIZED),
        (bearer(MFA), StatusCode::UNAUTHORIZED),
        (bearer(CRED), StatusCode::UNAUTHORIZED),
        (
            "Basic Y2xpZW50OnNlY3JldA==".to_string(),
            StatusCode::UNAUTHORIZED,
        ),
        (format!("Basic {SESSION}"), StatusCode::UNAUTHORIZED),
        (
            bearer("cfoa_live_0123456789abcdef01234567_abcd"),
            StatusCode::FORBIDDEN,
        ),
        (bearer("some-cf-meet-session"), StatusCode::UNAUTHORIZED),
    ] {
        let r = g
            .call(
                Method::POST,
                "/v1/partner-auth/sign-out",
                &[("authorization", value.as_str())],
                None,
            )
            .await;
        assert_eq!(r.status, status, "{value}: {}", r.json);
    }
    assert_eq!(g.dp().count(), before);
}

#[tokio::test]
async fn partner_tokens_are_never_machine_credentials() {
    let g = gateway(true).await;
    // Refresh, sign-up and two-step tokens are never a bearer credential.
    for token in [REFRESH, SIGN_UP, MFA] {
        for path in [
            "/v1/partner-account",
            "/v1/test-orgs",
            "/v1/platform-status",
        ] {
            let r = g.get(path, Some(token)).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{token} {path}");
        }
    }
    // A partner session on a machine-only route: refused, never sent to Platform Access.
    let r = g.get("/v1/users", Some(SESSION)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json);
    let r = g.get("/v1/test/items/i-1", Some(SESSION)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(*g.authority.calls.lock().unwrap(), 0);
    // On a route taking both a session and a machine credential it is the session.
    let r = g.get("/v1/test-orgs", Some(SESSION)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        g.dp().last().headers.get("x-cf-user-session").unwrap(),
        SESSION
    );
    assert!(g.dp().last().delegated.is_none());
    assert_eq!(*g.authority.calls.lock().unwrap(), 0);
    // A signed-in portal calling an anonymous route: the session is dropped.
    let r = g.get("/v1/platform-status", Some(SESSION)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(g.dp().last().headers.get("authorization").is_none());
    // X-CF-SDK travels upstream unchanged.
    let auth = bearer(SESSION);
    g.call(
        Method::GET,
        "/v1/partner-account",
        &[
            ("authorization", auth.as_str()),
            ("x-cf-sdk", "cfmeet-ts/1.4.0"),
        ],
        None,
    )
    .await;
    assert_eq!(
        g.dp().last().headers.get("x-cf-sdk").unwrap(),
        "cfmeet-ts/1.4.0"
    );
}

/// Never limits: the platform quotas are not under test here.
struct Unlimited;

#[async_trait::async_trait]
impl QuotaAuthority for Unlimited {
    async fn limits(
        &self,
        _e: Uuid,
        _k: ApplicationEnvironmentKind,
        _c: &CorrelationId,
    ) -> Option<Limits> {
        None
    }
    async fn durable_count(&self, _e: Uuid, _d: &str) -> Option<u64> {
        Some(0)
    }
    async fn record(&self, _b: Uuid, _u: &UsageBatch) -> bool {
        true
    }
}

fn engine() -> Arc<QuotaEngine> {
    Arc::new(QuotaEngine::new(None, "t:".into(), Arc::new(Unlimited)))
}

#[tokio::test]
async fn partner_sign_in_is_limited_per_client_address() {
    let g = Gateway::with(Options {
        routes: Some(routes(true)),
        controls: RoutingControls {
            partner_accounts: true,
            ..RoutingControls::default()
        },
        quota: Some(engine()),
        partner_auth_rate_limit: 2,
        ..Options::default()
    })
    .await;
    let send = |peer: &'static str| {
        let g = &g;
        async move {
            g.call_from(
                peer,
                Method::POST,
                "/v1/partner-auth/email-codes",
                &[("content-type", "application/json")],
                Some(r#"{"email":"ada@acme.io"}"#),
            )
            .await
        }
    };
    assert_eq!(send("203.0.113.7:4711").await.status, StatusCode::OK);
    assert_eq!(send("203.0.113.7:4712").await.status, StatusCode::OK);
    let r = send("203.0.113.7:4713").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.code(), "RATE_LIMITED");
    let retry: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry));
    assert_eq!(r.headers["x-cf-quota-level"], "GATEWAY_CLIENT_ADDRESS");
    assert_eq!(g.dp().count(), 2, "the refused request is not forwarded");
    // Another address has its own budget; other routes are not limited.
    assert_eq!(send("198.51.100.1:1").await.status, StatusCode::OK);
    for _ in 0..3 {
        assert_eq!(
            g.call_from("203.0.113.7:1", Method::GET, "/v1/changelog", &[], None)
                .await
                .status,
            StatusCode::OK
        );
    }
    // One IPv6 subscriber (/64) shares a bucket.
    assert_eq!(send("[2001:db8:1:2::1]:1").await.status, StatusCode::OK);
    assert_eq!(send("[2001:db8:1:2::ffff]:1").await.status, StatusCode::OK);
    assert_eq!(
        send("[2001:db8:1:2:aaaa::1]:1").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn behind_a_trusted_proxy_the_address_is_the_entry_the_proxy_wrote() {
    let g = Gateway::with(Options {
        routes: Some(routes(true)),
        controls: RoutingControls {
            partner_accounts: true,
            ..RoutingControls::default()
        },
        quota: Some(engine()),
        partner_auth_rate_limit: 1,
        client_address: api_gateway::config::ClientAddressPolicy {
            header: Some(axum::http::HeaderName::from_static("x-forwarded-for")),
            trusted_proxy_hops: 1,
        },
        ..Options::default()
    })
    .await;
    let send = |xff: &'static str| {
        let g = &g;
        async move {
            g.call_from(
                "10.0.0.2:5000",
                Method::POST,
                "/v1/partner-auth/refresh",
                &[
                    ("x-forwarded-for", xff),
                    ("content-type", "application/json"),
                ],
                Some(r#"{"refreshToken":"x"}"#),
            )
            .await
            .status
        }
    };
    assert_eq!(send("192.0.2.10").await, StatusCode::OK);
    // A forged leftmost entry does not pick another bucket: the proxy's entry counts.
    assert_eq!(
        send("198.51.100.99, 192.0.2.10").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(send("192.0.2.11").await, StatusCode::OK);
}

#[tokio::test]
async fn the_partner_portal_origin_gets_cors_on_the_developer_platform_family_only() {
    let g = Gateway::with(Options {
        routes: Some(routes(true)),
        controls: RoutingControls {
            partner_accounts: true,
            ..RoutingControls::default()
        },
        partner_portal_origins: vec![PORTAL.into()],
        ..Options::default()
    })
    .await;
    let preflight = |path: &'static str| {
        let g = &g;
        async move {
            g.call(
                Method::OPTIONS,
                path,
                &[
                    ("origin", PORTAL),
                    ("access-control-request-method", "POST"),
                ],
                None,
            )
            .await
        }
    };
    let r = preflight("/v1/partner-auth/email-codes").await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(r.headers["access-control-allow-origin"], PORTAL);
    assert_eq!(r.headers["access-control-allow-methods"], "POST");
    assert!(r.headers["access-control-allow-headers"]
        .to_str()
        .unwrap()
        .contains("x-cf-sdk"));
    let r = preflight("/v1/partner-account").await;
    assert_eq!(r.headers["access-control-allow-methods"], "GET, PATCH");
    // Not a developer-platform route (or no route): refused.
    for path in ["/v1/test/items/i-1", "/v1/unknown"] {
        let r = preflight(path).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(r.code(), "ORIGIN_NOT_ALLOWED");
    }
    // Actual responses.
    let r = g
        .call(Method::GET, "/v1/changelog", &[("origin", PORTAL)], None)
        .await;
    assert_eq!(r.headers["access-control-allow-origin"], PORTAL);
    assert!(r.headers["access-control-expose-headers"]
        .to_str()
        .unwrap()
        .contains("retry-after"));
    g.authority.add(CRED, customer(&["test.read"]));
    let auth = bearer(CRED);
    let r = g
        .call(
            Method::GET,
            "/v1/test/items/i-1",
            &[("origin", PORTAL), ("authorization", auth.as_str())],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get("access-control-allow-origin").is_none());
    assert!(r
        .headers
        .get_all("vary")
        .iter()
        .any(|v| v.to_str().unwrap().contains("origin")));
    // Another origin gets nothing.
    let r = g
        .call(
            Method::GET,
            "/v1/changelog",
            &[("origin", "https://evil.example")],
            None,
        )
        .await;
    assert!(r.headers.get("access-control-allow-origin").is_none());
}

#[derive(Default)]
struct Captured(Mutex<Vec<RequestLogRecord>>);

#[async_trait::async_trait]
impl RequestLogSink for Captured {
    async fn send(&self, records: &[RequestLogRecord]) -> bool {
        self.0.lock().unwrap().extend_from_slice(records);
        true
    }
}

#[tokio::test]
async fn request_logs_record_proxied_requests_of_an_environment_only() {
    let sink = Arc::new(Captured::default());
    let buffer = Arc::new(RequestLogBuffer::new(sink.clone(), 1000));
    let g = Gateway::with(Options {
        routes: Some(routes(true)),
        controls: RoutingControls {
            partner_accounts: true,
            ..RoutingControls::default()
        },
        request_logs: Some(buffer.clone()),
        ..Options::default()
    })
    .await;
    let c = customer(&["test.read"]);
    let (environment, tenant, credential) = (c.environment_id, c.tenant_id, c.credential_id);
    g.authority.add(CRED, c);
    let auth = bearer(CRED);
    // A credential request with a query string and an SDK header.
    let r = g
        .call(
            Method::GET,
            "/v1/test/items/i-1?secret=hunter2",
            &[
                ("authorization", auth.as_str()),
                ("x-cf-sdk", "cfmeet-ts/1.4.0"),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let first_request_id = r.headers["x-request-id"].to_str().unwrap().to_string();
    // An upstream error: its code is recorded and the body relayed unchanged.
    let r = g
        .call(
            Method::GET,
            "/v1/test/not-yours",
            &[
                ("authorization", auth.as_str()),
                ("x-cf-sdk", "bad sdk value"),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.code(), "CALL_NOT_FOUND_OR_FORBIDDEN");
    assert_eq!(r.json["error"]["message"], "Not yours.");
    // A console request on an environment route (2xx): recorded without tenant/credential.
    let session = bearer(SESSION);
    let path = format!("/v1/environments/{ENV_ID}/request-logs?status=500");
    assert_eq!(
        g.call(
            Method::GET,
            &path,
            &[("authorization", session.as_str())],
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    // Not recorded: console route without an environment, anonymous, gateway refusals.
    g.call(
        Method::GET,
        "/v1/partner-account",
        &[("authorization", session.as_str())],
        None,
    )
    .await;
    g.get("/v1/changelog", None).await;
    g.call(
        Method::POST,
        "/v1/partner-auth/email-codes",
        &[],
        Some("{}"),
    )
    .await;
    g.get(
        "/v1/test/items/i-1",
        Some("cfmk_sbx_unknownunknownunknown00_xxxx"),
    )
    .await;
    assert_eq!(buffer.buffered(), 3);
    assert_eq!(buffer.flush().await, 3);
    let records = sink.0.lock().unwrap().clone();
    let ok = &records[0];
    assert_eq!(ok.path, "/v1/test/items/{item_id}");
    assert_eq!(ok.operation, "items.get");
    assert_eq!(ok.method, "GET");
    assert_eq!(
        (ok.environment_id, ok.tenant_id, ok.credential_id),
        (environment, Some(tenant), Some(credential))
    );
    assert_eq!(
        (ok.status, ok.sdk.as_deref(), ok.error_code.as_deref()),
        (200, Some("cfmeet-ts/1.4.0"), None)
    );
    assert_eq!(ok.request_id, first_request_id);
    let failed = &records[1];
    assert_eq!(
        (
            failed.status,
            failed.sdk.as_deref(),
            failed.error_code.as_deref()
        ),
        (403, None, Some("CALL_NOT_FOUND_OR_FORBIDDEN"))
    );
    let console = &records[2];
    assert_eq!(
        console.path,
        "/v1/environments/{environmentId}/request-logs"
    );
    assert_eq!(console.operation, "listRequestLogs");
    assert_eq!(console.environment_id.to_string(), ENV_ID);
    assert_eq!((console.tenant_id, console.credential_id), (None, None));
    let batch = json!({ "records": records });
    assert!(!batch.to_string().contains("hunter2"));
    assert!(!batch.to_string().contains(SESSION));
    // (The synthetic `calling.not-yours` route id is not a contract operationId; real
    // manifest routes always are.)
    let batch = json!({ "records": [&records[0], &records[2]] });
    conforms(
        "platform-developer/control/v1.schema.json#/$defs/GatewayRequestLogBatch",
        &batch,
    );
}

#[tokio::test]
async fn request_logs_are_off_without_the_flag() {
    let g = gateway(true).await;
    assert!(g.state.request_log_buffer().is_none());
    let r = g.get("/ready", None).await;
    assert!(r.json.get("requestLogs").is_none());
    assert_eq!(r.json["partnerAccounts"], true);
}

/// The batch reaches the Developer Platform's ingestion route with a gateway service
/// token its trust bundle grants `developer-request-log.ingest`.
#[tokio::test]
async fn request_log_batches_go_to_the_developer_platform_ingestion_route() {
    let k = key("api-gateway-test-logs");
    let dp = Upstream::start(
        &k,
        Some((services::DEVELOPER_PLATFORM, "developer-request-log.ingest")),
    )
    .await;
    let rt = runtime(k, &[(ServiceId::developer_platform(), dp.base_url.clone())]);
    let buffer = RequestLogBuffer::new(
        Arc::new(DeveloperPlatformRequestLogs::new(rt.client())),
        100,
    );
    buffer.push(RequestLogRecord {
        request_id: "req_1".into(),
        occurred_at: "2026-12-04T10:00:00.000Z".into(),
        environment_id: Uuid::new_v4(),
        tenant_id: Some(Uuid::new_v4()),
        credential_id: None,
        method: "POST".into(),
        path: "/v1/calls".into(),
        operation: "createCall".into(),
        status: 201,
        latency_ms: 12,
        sdk: Some("cfmeet-dart/0.3.0".into()),
        error_code: None,
    });
    assert_eq!(buffer.flush().await, 1);
    let got = dp.last();
    assert_eq!(
        (got.method.as_str(), got.path.as_str()),
        ("POST", "/internal/v1/gateway/request-logs")
    );
    assert_eq!(got.issuer.as_deref(), Some(services::API_GATEWAY));
    assert_eq!(got.body["records"][0]["operation"], "createCall");
    conforms(
        "platform-developer/control/v1.schema.json#/$defs/GatewayRequestLogBatch",
        &got.body,
    );
}
