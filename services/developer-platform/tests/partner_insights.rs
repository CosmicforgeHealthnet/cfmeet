//! ADR 0075 P4 — Partner Portal dashboard data and automations through the REAL router
//! (CI: real PostgreSQL): request-log ingestion (idempotency, validation, permission,
//! rollups), overview / series / endpoints, the request log (filters, cursor, detail),
//! error groups, onboarding ticks, alert rules (roles, validation), alert firing /
//! resolution with portal notifications and emails, notifications read, the weekly digest
//! once per week, tenant isolation, and the flag off.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::http::{HeaderMap, Method, StatusCode};
use cf_notification_client::{seal::generate_keypair, SealingKey};
use chrono::{Duration, SecondsFormat, Utc};
use common::*;
use developer_platform::{
    insights::{alerts, digest, worker as insights_worker},
    notification_publications::{IngestResult, NotificationEventSink, PublishFailure},
    partner::{emails, PartnerAccounts},
};
use sea_orm::ConnectionTrait;
use serde_json::{json, Value};
use uuid::Uuid;

const EMAIL: &str = "ada@insights.example.com";
const INGEST: &str = "/internal/v1/gateway/request-logs";

/// The Notification Service I1: accepts everything and keeps the envelopes.
#[derive(Default)]
struct Sink {
    seen: Mutex<Vec<Value>>,
}

#[async_trait]
impl NotificationEventSink for Sink {
    async fn ingest(&self, events: &[Value]) -> Result<Vec<IngestResult>, PublishFailure> {
        self.seen.lock().unwrap().extend(events.iter().cloned());
        Ok(events
            .iter()
            .map(|e| IngestResult {
                event_id: e["eventId"].as_str().unwrap().to_string(),
                outcome: "ACCEPTED".into(),
                reason: None,
            })
            .collect())
    }
}

struct Portal {
    c: Control,
    key: SealingKey,
    sink: Arc<Sink>,
}

impl Portal {
    async fn anon(&self, method: Method, path: &str, body: Option<Value>) -> Response {
        let mut headers = HeaderMap::new();
        headers.insert(
            "user-agent",
            "Mozilla/5.0 (Macintosh; Mac OS X 14) Chrome/131.0"
                .parse()
                .unwrap(),
        );
        self.c.raw(method, path.to_string(), headers, body).await
    }

    async fn relay(&self) -> Vec<Value> {
        emails::relay_due(&self.c.db.conn, self.sink.as_ref(), Utc::now())
            .await
            .unwrap();
        self.sink.seen.lock().unwrap().clone()
    }

    async fn code_for(&self, email: &str) -> (String, String) {
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/email-codes",
                Some(json!({ "email": email })),
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.json);
        let challenge = r.json["challengeId"].as_str().unwrap().to_string();
        // The code is sealed: read it the way the Notification Service would.
        let seen = self.relay().await;
        let env = seen
            .iter()
            .rev()
            .find(|e| {
                e["eventType"] == emails::SIGN_IN_CODE
                    && e["data"]["challengeId"] == challenge.as_str()
            })
            .expect("a code email")
            .clone();
        (challenge, open_code(&env))
    }

    /// Signs a new partner up: `(access token, organization id, environment id)`.
    async fn sign_up(&self, email: &str, company: &str) -> (String, String, String) {
        let (challenge, code) = self.code_for(email).await;
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/email-codes/verify",
                Some(json!({ "challengeId": challenge, "code": code })),
            )
            .await;
        assert_eq!(r.json["outcome"], "PROFILE_REQUIRED", "{:?}", r.json);
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/sign-up",
                Some(json!({
                    "signUpToken": r.json["signUpToken"], "displayName": "Ada Lovelace",
                    "companyName": company, "acceptTerms": true,
                })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
        assert_eq!(r.json["starter"]["status"], "READY", "{:?}", r.json);
        (
            r.json["session"]["accessToken"]
                .as_str()
                .unwrap()
                .to_string(),
            r.json["starter"]["organizationId"]
                .as_str()
                .unwrap()
                .to_string(),
            r.json["starter"]["environmentId"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    }

    async fn ingest(&self, records: Vec<Value>) -> Response {
        self.c
            .internal(
                &self.c.peers.gateway,
                Method::POST,
                INGEST,
                Some(json!({ "records": records })),
            )
            .await
    }

    async fn get(&self, token: &str, path: &str) -> Response {
        self.c.req(As::User(token), Method::GET, path, None).await
    }
}

/// Opens the sealed sign-in code of a relayed envelope with the harness keypair.
fn open_code(env: &Value) -> String {
    OPENING.with(|o| {
        let o = o.borrow();
        let (kid, private) = o.as_ref().expect("opening key");
        let opening = cf_notification_client::seal::OpeningKey::from_bytes(kid, private).unwrap();
        let e: cf_notification_client::Envelope = serde_json::from_value(env.clone()).unwrap();
        cf_notification_client::seal::open(
            &opening,
            &e.producer,
            &e.event_id,
            &e.event_type,
            e.sealed.as_ref().unwrap(),
        )
        .unwrap()
        .code
        .clone()
        .unwrap()
    })
}

thread_local! {
    static OPENING: std::cell::RefCell<Option<(String, Vec<u8>)>> = const { std::cell::RefCell::new(None) };
}

/// A portal whose sealing key can also be opened by the test (sign-in codes).
async fn portal(insights: bool) -> Option<Portal> {
    let (public, private) = generate_keypair("notif-hpke-2026-12").unwrap();
    OPENING.with(|o| *o.borrow_mut() = Some(("notif-hpke-2026-12".to_string(), private.to_vec())));
    let key = SealingKey::parse(&public).unwrap();
    let sealing = key.clone();
    let c = Control::with_state(move |s| {
        s.with_partner(PartnerAccounts {
            pepper: Arc::new(vec![7u8; 32]),
            sealing_key: Some(sealing),
        })
        .with_insights(insights)
    })
    .await?;
    Some(Portal {
        c,
        key,
        sink: Arc::new(Sink::default()),
    })
}

fn at(minutes_ago: i64) -> String {
    (Utc::now() - Duration::minutes(minutes_ago)).to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[allow(clippy::too_many_arguments)]
fn rec(
    id: &str,
    env: &str,
    status: u16,
    latency: u32,
    minutes_ago: i64,
    operation: &str,
    path: &str,
    credential: Option<&str>,
) -> Value {
    json!({
        "requestId": id, "occurredAt": at(minutes_ago), "environmentId": env, "tenantId": null,
        "credentialId": credential, "method": if path.contains("tokens") { "POST" } else { "GET" },
        "path": path, "operation": operation, "status": status, "latencyMs": latency,
        "sdk": "cfmeet-js/1.0.0",
        "errorCode": if status >= 400 { json!(if status == 429 { "RATE_LIMITED" } else { "VALIDATION_ERROR" }) } else { Value::Null },
    })
}

fn items(r: &Response) -> Vec<Value> {
    r.json["items"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn request_logs_are_ingested_idempotently_validated_and_rolled_up() {
    let Some(p) = portal(true).await else {
        return;
    };
    let (token, org, env) = p.sign_up(EMAIL, "Acme").await;
    let batch = vec![
        rec("req_a1", &env, 200, 40, 5, "listUsers", "/v1/users", None),
        rec(
            "req_a2",
            &env,
            201,
            120,
            5,
            "issueUserToken",
            "/v1/users/{userId}/tokens",
            None,
        ),
        rec("req_a3", &env, 422, 8, 4, "listUsers", "/v1/users", None),
    ];
    let r = p.ingest(batch.clone()).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.json);
    assert_eq!(r.json["accepted"], 3);
    // Replayed batch: nothing new, rollups unchanged.
    let r = p.ingest(batch).await;
    assert_eq!(r.json["accepted"], 0);
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_request_logs").await,
        3
    );
    assert_eq!(
        p.c.count("SELECT COALESCE(SUM(requests), 0)::bigint FROM devplat_request_rollups_hourly")
            .await,
        3
    );
    assert_eq!(
        p.c.count("SELECT COALESCE(SUM(errors), 0)::bigint FROM devplat_request_rollups_hourly")
            .await,
        1
    );
    // Unknown environment without a tenant, and a tenant mismatch: skipped, not stored.
    let mut wrong = rec("req_b2", &env, 200, 1, 1, "listUsers", "/v1/users", None);
    wrong["tenantId"] = json!(Uuid::new_v4());
    let r = p
        .ingest(vec![
            rec(
                "req_b1",
                &Uuid::new_v4().to_string(),
                200,
                1,
                1,
                "listUsers",
                "/v1/users",
                None,
            ),
            wrong,
        ])
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert_eq!(r.json["accepted"], 0);
    // Strict validation: one bad record refuses the batch.
    for bad in [
        json!({ "records": [] }),
        json!({ "records": [{ "requestId": "x" }] }),
        json!({ "records": [rec("req_c1", &env, 200, 1, 1, "list users", "/v1/users", None)] }),
        json!({ "records": [rec("req_c2", &env, 200, 1, 1, "listUsers", "/v1/users?id=1", None)] }),
        json!({ "records": [rec("req_c3", &env, 700, 1, 1, "listUsers", "/v1/users", None)] }),
        json!({ "records": [rec("req_c4", &env, 200, 1, -60, "listUsers", "/v1/users", None)] }),
        json!({ "records": (0..501).map(|i| rec(&format!("req_d{i}"), &env, 200, 1, 1, "listUsers", "/v1/users", None)).collect::<Vec<_>>() }),
    ] {
        let r =
            p.c.internal(&p.c.peers.gateway, Method::POST, INGEST, Some(bad))
                .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.json);
        assert_eq!(r.json["error"]["code"], "VALIDATION_ERROR");
    }
    // Only the API Gateway's permission may write.
    let r = p
        .c
        .internal(&p.c.peers.messaging, Method::POST, INGEST, Some(json!({ "records": [rec("req_e1", &env, 200, 1, 1, "listUsers", "/v1/users", None)] })))
        .await;
    assert!(
        r.status == StatusCode::FORBIDDEN || r.status == StatusCode::UNAUTHORIZED,
        "{:?}",
        r.status
    );
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_request_logs").await,
        3
    );
    // The overview reflects the rollups.
    let r = p
        .get(&token, &format!("/v1/organizations/{org}/overview"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["calls"], 3);
    assert!(
        (r.json["errorRate"].as_f64().unwrap() - 0.3333).abs() < 0.001,
        "{}",
        r.json
    );
    assert!(r.json["p95LatencyMs"].as_u64().unwrap() > 100);
    assert!(r.json["webhookSuccessRate"].is_null());
    let r = p
        .get(
            &token,
            &format!(
                "/v1/organizations/{org}/overview?environmentId={}",
                Uuid::new_v4()
            ),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dashboard_reads_series_endpoints_logs_errors_and_onboarding() {
    let Some(p) = portal(true).await else {
        return;
    };
    let (token, org, env) = p.sign_up(EMAIL, "Acme").await;
    // Onboarding before any call: the starter key ticks API_KEY_CREATED only.
    let r = p
        .get(&token, &format!("/v1/organizations/{org}/onboarding"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let step = |v: &Value, k: &str| {
        v["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["key"] == k)
            .unwrap()
            .clone()
    };
    assert_eq!(step(&r.json, "API_KEY_CREATED")["done"], true, "{}", r.json);
    assert_eq!(step(&r.json, "FIRST_API_CALL")["done"], false);
    assert!(r.json["timeToFirstCallSeconds"].is_null());
    let cred = Uuid::new_v4().to_string();
    let mut records = Vec::new();
    for i in 0..60 {
        let status = if i % 10 == 0 { 429 } else { 200 };
        records.push(rec(
            &format!("req_s{i:02}"),
            &env,
            status,
            20 + i,
            60 - i as i64,
            "listUsers",
            "/v1/users",
            Some(&cred),
        ));
    }
    records.push(rec(
        "req_tok",
        &env,
        201,
        300,
        0,
        "issueUserToken",
        "/v1/users/{userId}/tokens",
        None,
    ));
    assert_eq!(p.ingest(records).await.json["accepted"], 61);
    // Onboarding ticks the first call and the user token.
    let r = p
        .get(&token, &format!("/v1/organizations/{org}/onboarding"))
        .await;
    assert_eq!(step(&r.json, "FIRST_API_CALL")["done"], true);
    assert_eq!(step(&r.json, "USER_TOKEN_ISSUED")["done"], true);
    assert_eq!(step(&r.json, "WEBHOOK_ADDED")["done"], false);
    assert_eq!(step(&r.json, "GO_LIVE_REQUESTED")["done"], false);
    assert!(r.json["timeToFirstCallSeconds"].as_i64().unwrap() >= 0);
    assert!(r.json["firstSuccessfulCallAt"].is_string());
    // Series: hourly buckets, zero-filled, totals add up.
    let r = p
        .get(
            &token,
            &format!("/v1/organizations/{org}/usage/series?granularity=hour"),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let series = r.json["series"].as_array().unwrap();
    assert!(series.len() >= 24 && series.len() <= 25, "{}", series.len());
    let total: i64 = series.iter().map(|b| b["requests"].as_i64().unwrap()).sum();
    let errors: i64 = series.iter().map(|b| b["errors"].as_i64().unwrap()).sum();
    assert_eq!((total, errors), (61, 6));
    assert!(series
        .iter()
        .any(|b| b["requests"] == 0 && b["p95Ms"].is_null()));
    let r = p
        .get(
            &token,
            &format!("/v1/organizations/{org}/usage/series?granularity=day"),
        )
        .await;
    assert_eq!(r.json["series"].as_array().unwrap().len(), 31);
    for bad in [
        "granularity=week",
        "from=yesterday",
        "from=2026-01-01T00:00:00Z&to=2026-12-01T00:00:00Z",
    ] {
        let r = p
            .get(
                &token,
                &format!("/v1/organizations/{org}/usage/series?{bad}"),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {:?}", r.json);
    }
    let r = p
        .get(
            &token,
            &format!(
                "/v1/organizations/{org}/usage/series?projectId={}",
                Uuid::new_v4()
            ),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Endpoints: busiest first, with percentiles.
    let r = p
        .get(
            &token,
            &format!("/v1/organizations/{org}/usage/endpoints?environmentId={env}"),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let eps = items(&r);
    assert_eq!(eps.len(), 2);
    assert_eq!(eps[0]["operation"], "listUsers");
    assert_eq!(eps[0]["requests"], 60);
    assert_eq!(eps[0]["errors"], 6);
    assert!(eps[0]["p50Ms"].as_u64().unwrap() <= eps[0]["p95Ms"].as_u64().unwrap());
    assert_eq!(eps[1]["method"], "POST");
    // Request log: filters and cursor pages.
    let base = format!("/v1/environments/{env}/request-logs");
    let r = p.get(&token, &format!("{base}?limit=25")).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let first = items(&r);
    assert_eq!(first.len(), 25);
    assert_eq!(first[0]["requestId"], "req_tok");
    let mut seen: Vec<String> = first
        .iter()
        .map(|e| e["requestId"].as_str().unwrap().to_string())
        .collect();
    let mut cursor = r.json["nextCursor"].as_str().map(str::to_string);
    while let Some(c) = cursor {
        let r = p.get(&token, &format!("{base}?limit=25&cursor={c}")).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        seen.extend(
            items(&r)
                .iter()
                .map(|e| e["requestId"].as_str().unwrap().to_string()),
        );
        cursor = r.json["nextCursor"].as_str().map(str::to_string);
    }
    assert_eq!(seen.len(), 61);
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 61, "no duplicates across pages");
    let r = p.get(&token, &format!("{base}?status=429")).await;
    assert_eq!(items(&r).len(), 6);
    assert!(items(&r).iter().all(|e| e["errorCode"] == "RATE_LIMITED"));
    let r = p.get(&token, &format!("{base}?method=POST")).await;
    assert_eq!(items(&r).len(), 1);
    let r = p
        .get(&token, &format!("{base}?credentialId={cred}&limit=100"))
        .await;
    assert_eq!(items(&r).len(), 60);
    let r = p
        .get(&token, &format!("{base}?operation=issueUserToken"))
        .await;
    assert_eq!(items(&r).len(), 1);
    let r = p
        .get(
            &token,
            &format!("{base}?from={}", at(10).replace('+', "%2B")),
        )
        .await;
    assert!(items(&r).len() < 20, "{}", items(&r).len());
    for bad in [
        "status=99",
        "method=TRACE",
        "limit=0",
        "cursor=nope",
        "from=x",
    ] {
        let r = p.get(&token, &format!("{base}?{bad}")).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // One entry with its related deliveries (none here); unknown ids are 404.
    let r = p.get(&token, &format!("{base}/req_tok")).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["entry"]["operation"], "issueUserToken");
    assert_eq!(r.json["webhookDeliveries"], json!([]));
    assert_eq!(
        p.get(&token, &format!("{base}/req_nope")).await.status,
        StatusCode::NOT_FOUND
    );
    // Error groups with hints and docs.
    let r = p
        .get(&token, &format!("/v1/environments/{env}/error-groups"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let groups = items(&r);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["errorCode"], "RATE_LIMITED");
    assert_eq!(groups[0]["count"], 6);
    assert_eq!(groups[0]["status"], 429);
    assert!(groups[0]["hint"].as_str().unwrap().contains("Retry-After"));
    assert_eq!(
        groups[0]["docsUrl"],
        "https://console.cfmeet.com/docs/errors#rate-limited"
    );
    // Webhook health without webhooks.
    let r = p
        .get(&token, &format!("/v1/environments/{env}/webhooks/health"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert!(r.json["successRate24h"].is_null());
    assert_eq!(r.json["failingEndpoints"], json!([]));
    // Another partner sees none of it.
    let (other, _, _) = p.sign_up("eve@other.example.com", "Other").await;
    assert_eq!(p.get(&other, &base).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        p.get(&other, &format!("/v1/organizations/{org}/overview"))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn alert_rules_fire_notify_email_and_resolve() {
    let Some(p) = portal(true).await else {
        return;
    };
    let (token, org, env) = p.sign_up(EMAIL, "Acme").await;
    let rules_path = format!("/v1/organizations/{org}/alert-rules");
    let r = p.get(&token, &rules_path).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["rules"], json!([]));
    // Validation: unknown kind, out-of-range threshold, duplicate, foreign environment.
    for bad in [
        json!({ "rules": [{ "kind": "NOPE", "enabled": true, "threshold": 1 }] }),
        json!({ "rules": [{ "kind": "ERROR_RATE", "enabled": true, "threshold": 150 }] }),
        json!({ "rules": [{ "kind": "KEY_EXPIRING", "enabled": true, "threshold": 1.5 }] }),
        json!({ "rules": [{ "kind": "ERROR_RATE", "enabled": true, "threshold": 5 }, { "kind": "ERROR_RATE", "enabled": false, "threshold": 6 }] }),
        json!({ "rules": [{ "kind": "ERROR_RATE", "enabled": true, "threshold": 5, "extra": 1 }] }),
    ] {
        let r =
            p.c.req(
                As::User(&token),
                Method::PUT,
                &rules_path,
                Some(bad.clone()),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {:?}", r.json);
    }
    let r = p
        .c
        .req(
            As::User(&token),
            Method::PUT,
            &rules_path,
            Some(json!({ "rules": [{ "kind": "ERROR_RATE", "enabled": true, "threshold": 5, "environmentId": Uuid::new_v4() }] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let rules = json!({ "rules": [
        { "kind": "ERROR_RATE", "enabled": true, "threshold": 20 },
        { "kind": "WEBHOOK_FAILURES", "enabled": true, "threshold": 3, "environmentId": env },
        { "kind": "KEY_EXPIRING", "enabled": false, "threshold": 14 },
    ] });
    let r =
        p.c.req(As::User(&token), Method::PUT, &rules_path, Some(rules))
            .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["rules"].as_array().unwrap().len(), 3);
    assert_eq!(p.get(&token, &rules_path).await.json, r.json);
    // A DEVELOPER may read but not change the rules.
    let r =
        p.c.req(
            As::User(&token),
            Method::POST,
            &format!("/v1/organizations/{org}/invitations"),
            Some(json!({ "email": "dev@insights.example.com", "role": "DEVELOPER" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
    let invitation = r.json["id"].as_str().unwrap().to_string();
    let (dev, _, _) = p.sign_up("dev@insights.example.com", "Dev Co").await;
    let r =
        p.c.req(
            As::User(&dev),
            Method::POST,
            &format!("/v1/partner-account/invitations/{invitation}/accept"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(p.get(&dev, &rules_path).await.status, StatusCode::OK);
    let r =
        p.c.req(
            As::User(&dev),
            Method::PUT,
            &rules_path,
            Some(json!({ "rules": [] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json);
    // 10 requests, 5 errors in the last 15 minutes: 50 % > 20 %.
    let records: Vec<Value> = (0..10)
        .map(|i| {
            rec(
                &format!("req_al{i}"),
                &env,
                if i < 5 { 422 } else { 200 },
                10,
                2,
                "listUsers",
                "/v1/users",
                None,
            )
        })
        .collect();
    assert_eq!(p.ingest(records).await.json["accepted"], 10);
    let now = Utc::now();
    let report = alerts::evaluate(&p.c.db.conn, None, Some(&p.key), now)
        .await
        .unwrap();
    assert_eq!(report.fired, 1, "{report:?}");
    assert_eq!(
        report.notified, 1,
        "only the partner OWNER (the DEVELOPER is not told)"
    );
    assert_eq!(report.emails, 1);
    // A second pass does not fire it again.
    let again = alerts::evaluate(&p.c.db.conn, None, Some(&p.key), now + Duration::minutes(1))
        .await
        .unwrap();
    assert_eq!((again.fired, again.resolved), (0, 0));
    let r = p
        .get(&token, &format!("/v1/organizations/{org}/alerts"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let fired = items(&r);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0]["kind"], "ERROR_RATE");
    assert_eq!(fired[0]["environmentId"], env.as_str());
    assert!(fired[0]["resolvedAt"].is_null());
    assert!(
        fired[0]["summary"].as_str().unwrap().contains("50%"),
        "{}",
        fired[0]
    );
    // The email is sealed and ids-only.
    let seen = p.relay().await;
    let email = seen
        .iter()
        .find(|e| e["eventType"] == emails::ALERT_FIRED)
        .expect("alert email");
    assert_eq!(email["data"]["kind"], "ERROR_RATE");
    assert_eq!(email["data"]["organizationId"], org.as_str());
    assert_eq!(email["data"]["alertId"], fired[0]["id"]);
    assert!(!email.to_string().contains(EMAIL));
    // The portal notification, then read.
    let r = p.get(&token, "/v1/partner-account/notifications").await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let notes = items(&r);
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["kind"], "ALERT_FIRED");
    assert_eq!(notes[0]["link"], "/alerts");
    assert!(notes[0]["readAt"].is_null());
    assert!(items(&p.get(&dev, "/v1/partner-account/notifications").await).is_empty());
    for bad in [
        json!({}),
        json!({ "ids": [] }),
        json!({ "all": false }),
        json!({ "ids": [notes[0]["id"]], "all": true }),
    ] {
        let r =
            p.c.req(
                As::User(&token),
                Method::POST,
                "/v1/partner-account/notifications/read",
                Some(bad.clone()),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Someone else's ids change nothing.
    let r =
        p.c.req(
            As::User(&dev),
            Method::POST,
            "/v1/partner-account/notifications/read",
            Some(json!({ "ids": [notes[0]["id"]] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(
        items(&p.get(&token, "/v1/partner-account/notifications").await)[0]["readAt"].is_null()
    );
    let r =
        p.c.req(
            As::User(&token),
            Method::POST,
            "/v1/partner-account/notifications/read",
            Some(json!({ "ids": [notes[0]["id"]] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(
        items(&p.get(&token, "/v1/partner-account/notifications").await)[0]["readAt"].is_string()
    );
    let r =
        p.c.req(
            As::User(&token),
            Method::POST,
            "/v1/partner-account/notifications/read",
            Some(json!({ "all": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    // 20 minutes later the window is empty: the alert resolves.
    let later = alerts::evaluate(
        &p.c.db.conn,
        None,
        Some(&p.key),
        now + Duration::minutes(20),
    )
    .await
    .unwrap();
    assert_eq!(later.resolved, 1, "{later:?}");
    let r = p
        .get(&token, &format!("/v1/organizations/{org}/alerts"))
        .await;
    assert!(items(&r)[0]["resolvedAt"].is_string());
    // Removing every rule resolves nothing more and fires nothing.
    let r =
        p.c.req(
            As::User(&token),
            Method::PUT,
            &rules_path,
            Some(json!({ "rules": [] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let none = alerts::evaluate(
        &p.c.db.conn,
        None,
        Some(&p.key),
        now + Duration::minutes(21),
    )
    .await
    .unwrap();
    assert_eq!((none.fired, none.resolved), (0, 0));
}

#[tokio::test]
async fn the_weekly_digest_goes_once_per_account_and_week() {
    let Some(p) = portal(true).await else {
        return;
    };
    let (token, _, _) = p.sign_up(EMAIL, "Acme").await;
    let (_, _, _) = p.sign_up("quiet@insights.example.com", "Quiet").await;
    // The second account opted out.
    let r =
        p.c.req(As::User(&token), Method::GET, "/v1/partner-account", None)
            .await;
    assert_eq!(r.json["weeklyDigest"], true);
    p.c.db
        .conn
        .execute_unprepared(
            "UPDATE devplat_partner_accounts SET weekly_digest = false WHERE email = 'quiet@insights.example.com'",
        )
        .await
        .unwrap();
    // Before Monday 08:00 UTC the week's digest is not due yet.
    let early = "2026-12-07T07:00:00Z".parse().unwrap();
    assert_eq!(
        digest::run(&p.c.db.conn, &p.key, early).await.unwrap().sent,
        0
    );
    let monday = "2026-12-07T08:05:00Z".parse().unwrap();
    assert_eq!(
        digest::run(&p.c.db.conn, &p.key, monday)
            .await
            .unwrap()
            .sent,
        1
    );
    let tuesday = "2026-12-08T10:00:00Z".parse().unwrap();
    assert_eq!(
        digest::run(&p.c.db.conn, &p.key, tuesday)
            .await
            .unwrap()
            .sent,
        0
    );
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_emails WHERE event_type = 'developer-platform.partner.weekly-digest'")
            .await,
        1
    );
    // The queued envelope (scheduled at the simulated Monday) is ids and counters only.
    assert_eq!(
        p.c.count(
            "SELECT count(*) FROM devplat_partner_emails WHERE event_type = 'developer-platform.partner.weekly-digest'                AND envelope -> 'data' ->> 'weekStart' = '2026-12-07'                AND (envelope -> 'data' ->> 'workspaces')::int = 1                AND envelope::text NOT LIKE '%ada@insights%'"
        )
        .await,
        1
    );
    // The next week goes again.
    let next = "2026-12-14T09:00:00Z".parse().unwrap();
    assert_eq!(
        digest::run(&p.c.db.conn, &p.key, next).await.unwrap().sent,
        1
    );
    // The worker pass runs the jobs once per interval.
    let jobs = insights_worker::InsightsJobs {
        sealing_key: Some(p.key.clone()),
    };
    insights_worker::pass(&p.c.db.conn, &jobs, None, Utc::now()).await;
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_worker_schedules WHERE job LIKE 'partner-%'")
            .await,
        3
    );
}

#[tokio::test]
async fn old_request_logs_are_purged_and_skipped() {
    let Some(p) = portal(true).await else {
        return;
    };
    let (_, _, env) = p.sign_up(EMAIL, "Acme").await;
    // A record past the retention is skipped at ingestion.
    let r = p
        .ingest(vec![rec(
            "req_old",
            &env,
            200,
            1,
            60 * 24 * 31,
            "listUsers",
            "/v1/users",
            None,
        )])
        .await;
    assert_eq!(r.json["accepted"], 0);
    assert_eq!(
        p.ingest(vec![rec(
            "req_new",
            &env,
            200,
            1,
            1,
            "listUsers",
            "/v1/users",
            None
        )])
        .await
        .json["accepted"],
        1
    );
    let purged = insights_worker::purge(&p.c.db.conn, Utc::now() + Duration::days(31))
        .await
        .unwrap();
    assert_eq!(purged, 1);
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_request_logs").await,
        0
    );
}

#[tokio::test]
async fn with_insights_off_every_route_is_404() {
    let Some(p) = portal(false).await else {
        return;
    };
    let (token, org, env) = p.sign_up(EMAIL, "Acme").await;
    for path in [
        format!("/v1/organizations/{org}/onboarding"),
        format!("/v1/organizations/{org}/overview"),
        format!("/v1/organizations/{org}/usage/series"),
        format!("/v1/organizations/{org}/alert-rules"),
        format!("/v1/organizations/{org}/alerts"),
        format!("/v1/environments/{env}/request-logs"),
        format!("/v1/environments/{env}/error-groups"),
        format!("/v1/environments/{env}/webhooks/health"),
        "/v1/partner-account/notifications".to_string(),
    ] {
        let r = p.get(&token, &path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
    let r = p
        .ingest(vec![rec(
            "req_x",
            &env,
            200,
            1,
            1,
            "listUsers",
            "/v1/users",
            None,
        )])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
