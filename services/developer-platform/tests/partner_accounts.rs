//! ADR 0075 — CF Meet Partner Portal accounts through the REAL router (CI: real
//! PostgreSQL): email-code sign-in and sign-up, starter provisioning, partner sessions on
//! console routes, refresh rotation and reuse, sign-out, the security log, invitation
//! emails / pending invitations / resend, moving CF Meet members, and the flag off.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::http::{HeaderMap, Method, StatusCode};
use cf_notification_client::{
    seal::{generate_keypair, open, OpeningKey},
    Envelope, SealingKey,
};
use common::*;
use developer_platform::{
    notification_publications::{IngestResult, NotificationEventSink, PublishFailure},
    partner::{emails, PartnerAccounts},
};
use serde_json::{json, Value};
use uuid::Uuid;

const EMAIL: &str = "ada@acme.example.com";
const HQ_STAFF: (&str, &str) = ("x-cf-operator", "hq:staff-0001");
const HQ_APPROVER: (&str, &str) = ("x-cf-approver", "hq:staff-0002");
const HQ_APPROVAL: (&str, &str) = ("x-cf-approval-ref", "appr-1");
const HQ_DIGEST: (&str, &str) = (
    "x-cf-intent-digest",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
);

/// An admin bridge command from HQ (two people when `two_person`).
async fn hq(c: &Control, path: &str, body: Value, two_person: bool) -> Response {
    let key = Uuid::new_v4().to_string();
    let mut headers = vec![HQ_STAFF, ("idempotency-key", key.as_str())];
    if two_person {
        headers.extend([HQ_APPROVER, HQ_APPROVAL, HQ_DIGEST]);
    }
    c.bridge_send(Method::POST, path, &headers, Some(body))
        .await
}

struct Keys {
    sealing: SealingKey,
    opening: OpeningKey,
}

fn keys() -> Keys {
    let (public, private) = generate_keypair("notif-hpke-2026-12").unwrap();
    Keys {
        sealing: SealingKey::parse(&public).unwrap(),
        opening: OpeningKey::from_bytes("notif-hpke-2026-12", &private).unwrap(),
    }
}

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
    keys: Keys,
    sink: Arc<Sink>,
}

impl Portal {
    async fn new() -> Option<Self> {
        let keys = keys();
        let sealing = keys.sealing.clone();
        let c = Control::with_state(move |s| {
            s.with_partner(PartnerAccounts {
                pepper: Arc::new(vec![7u8; 32]),
                sealing_key: Some(sealing),
            })
        })
        .await?;
        Some(Self {
            c,
            keys,
            sink: Arc::new(Sink::default()),
        })
    }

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

    async fn anon_with(
        &self,
        method: Method,
        path: &str,
        headers: HeaderMap,
        body: Option<Value>,
    ) -> Response {
        self.c.raw(method, path.to_string(), headers, body).await
    }

    /// Relays the outbox and returns the newest relayed envelope of `event_type`, opened.
    async fn relay(
        &self,
        event_type: &str,
    ) -> Option<(Value, cf_notification_client::seal::SealedPlaintext)> {
        emails::relay_due(&self.c.db.conn, self.sink.as_ref(), chrono::Utc::now())
            .await
            .unwrap();
        let seen = self.sink.seen.lock().unwrap();
        let v = seen
            .iter()
            .rev()
            .find(|e| e["eventType"] == event_type)?
            .clone();
        let env: Envelope = serde_json::from_value(v.clone()).unwrap();
        let plain = open(
            &self.keys.opening,
            &env.producer,
            &env.event_id,
            &env.event_type,
            env.sealed.as_ref().unwrap(),
        )
        .unwrap();
        Some((v, plain))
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
        let (env, plain) = self
            .relay(emails::SIGN_IN_CODE)
            .await
            .expect("a code email");
        assert_eq!(env["data"]["challengeId"], challenge.as_str());
        assert_eq!(plain.address.as_deref(), Some(email));
        (challenge, plain.code.clone().unwrap())
    }

    /// Signs a new partner up; returns (sign-up answer).
    async fn sign_up(&self, email: &str, company: &str) -> Value {
        let (challenge, code) = self.code_for(email).await;
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/email-codes/verify",
                Some(json!({ "challengeId": challenge, "code": code })),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        assert_eq!(r.json["outcome"], "PROFILE_REQUIRED");
        assert_eq!(r.json["email"], email);
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/sign-up",
                Some(json!({
                    "signUpToken": r.json["signUpToken"], "displayName": "Ada Lovelace",
                    "companyName": company, "country": "ng", "website": "https://acme.example.com",
                    "acceptTerms": true,
                })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
        assert_eq!(r.headers["cache-control"], "no-store");
        r.json
    }

    async fn sign_in(&self, email: &str) -> Value {
        let (challenge, code) = self.code_for(email).await;
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/email-codes/verify",
                Some(json!({ "challengeId": challenge, "code": code })),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        assert_eq!(r.json["outcome"], "SIGNED_IN");
        r.json
    }
}

fn token(v: &Value) -> String {
    v["session"]["accessToken"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_partner_signs_up_with_an_email_code_and_gets_a_ready_sandbox() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let up = p.sign_up(EMAIL, "Acme Health").await;
    assert_eq!(up["account"]["email"], EMAIL);
    assert_eq!(up["account"]["country"], "NG");
    assert_eq!(up["account"]["status"], "ACTIVE");
    let access = token(&up);
    assert!(access.starts_with("cfps_"));
    assert!(up["session"]["refreshToken"]
        .as_str()
        .unwrap()
        .starts_with("cfpr_"));
    // Starter provisioning: workspace, project, SANDBOX environment and a key shown once.
    let starter = &up["starter"];
    assert_eq!(starter["status"], "READY", "{starter}");
    assert!(starter["credential"]["secret"]
        .as_str()
        .unwrap()
        .starts_with("cfmk_"));
    // The welcome email went out, address sealed.
    let (welcome, plain) = p.relay(emails::WELCOME).await.expect("welcome email");
    assert_eq!(plain.address.as_deref(), Some(EMAIL));
    assert!(!welcome.to_string().contains(EMAIL));
    // The partner session works on the console: account, workspaces, members.
    let me =
        p.c.req(As::User(&access), Method::GET, "/v1/partner-account", None)
            .await;
    assert_eq!(me.status, StatusCode::OK, "{:?}", me.json);
    assert_eq!(me.json["displayName"], "Ada Lovelace");
    let orgs =
        p.c.req(As::User(&access), Method::GET, "/v1/organizations", None)
            .await;
    assert_eq!(orgs.status, StatusCode::OK, "{:?}", orgs.json);
    let org = starter["organizationId"].as_str().unwrap();
    assert!(orgs.json.to_string().contains(org));
    let members =
        p.c.req(
            As::User(&access),
            Method::GET,
            &format!("/v1/organizations/{org}/members"),
            None,
        )
        .await;
    assert_eq!(members.status, StatusCode::OK);
    let m = &members.json["items"][0];
    assert_eq!(m["identityKind"], "PARTNER");
    assert_eq!(m["email"], EMAIL);
    assert_eq!(m["displayName"], "Ada Lovelace");
    assert_eq!(m["role"], "OWNER");
    // Nothing readable is stored about the code or the tokens.
    assert_eq!(
        p.c.count(&format!(
            "SELECT count(*) FROM devplat_partner_sessions WHERE access_digest LIKE '{}%'",
            &access[..10]
        ))
        .await,
        0
    );
}

#[tokio::test]
async fn sign_in_is_the_same_flow_and_codes_are_single_use_and_limited() {
    let Some(p) = Portal::new().await else {
        return;
    };
    p.sign_up(EMAIL, "Acme").await;
    // Wrong codes: 401 then 410 once the attempts run out.
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/email-codes",
            Some(json!({ "email": EMAIL })),
        )
        .await;
    let challenge = r.json["challengeId"].as_str().unwrap().to_string();
    // The resend window (30 s) makes this a decoy: it can never verify.
    for i in 0..5 {
        let r = p
            .anon(
                Method::POST,
                "/v1/partner-auth/email-codes/verify",
                Some(json!({ "challengeId": challenge, "code": "000000" })),
            )
            .await;
        let want = if i < 4 {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::GONE
        };
        assert_eq!(r.status, want, "attempt {i}: {:?}", r.json);
    }
    // Unknown challenge, malformed code.
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/email-codes/verify",
            Some(json!({ "challengeId": Uuid::new_v4(), "code": "123456" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::GONE);
    assert_eq!(r.json["error"]["code"], "CODE_EXPIRED");
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/email-codes/verify",
            Some(json!({ "challengeId": challenge, "code": "12ab" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Invalid email.
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/email-codes",
            Some(json!({ "email": "nope" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_known_email_signs_in_and_a_used_code_cannot_be_reused() {
    let Some(p) = Portal::new().await else {
        return;
    };
    p.sign_up(EMAIL, "Acme").await;
    p.c.count("WITH u AS (UPDATE devplat_partner_challenges SET created_at = created_at - interval '1 minute' RETURNING 1) SELECT count(*) FROM u")
        .await;
    let (challenge, code) = p.code_for(EMAIL).await;
    let body = json!({ "challengeId": challenge, "code": code });
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/email-codes/verify",
            Some(body.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["outcome"], "SIGNED_IN");
    let again = p
        .anon(
            Method::POST,
            "/v1/partner-auth/email-codes/verify",
            Some(body),
        )
        .await;
    assert_eq!(again.status, StatusCode::GONE);
}

#[tokio::test]
async fn refresh_rotates_reuse_ends_the_session_and_sign_out_ends_it_too() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let up = p.sign_up(EMAIL, "Acme").await;
    let first_refresh = up["session"]["refreshToken"].as_str().unwrap().to_string();
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/refresh",
            Some(json!({ "refreshToken": first_refresh })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let rotated = r.json["session"]["refreshToken"]
        .as_str()
        .unwrap()
        .to_string();
    let access = r.json["session"]["accessToken"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rotated, first_refresh);
    // The old access token no longer works; the new one does.
    let old =
        p.c.req(
            As::User(&token(&up)),
            Method::GET,
            "/v1/partner-account",
            None,
        )
        .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let ok =
        p.c.req(As::User(&access), Method::GET, "/v1/partner-account", None)
            .await;
    assert_eq!(ok.status, StatusCode::OK);
    // Reusing the superseded refresh token ends the session.
    let reuse = p
        .anon(
            Method::POST,
            "/v1/partner-auth/refresh",
            Some(json!({ "refreshToken": first_refresh })),
        )
        .await;
    assert_eq!(reuse.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reuse.json["error"]["code"], "SESSION_EXPIRED");
    let dead =
        p.c.req(As::User(&access), Method::GET, "/v1/partner-account", None)
            .await;
    assert_eq!(dead.status, StatusCode::UNAUTHORIZED);
    let dead = p
        .anon(
            Method::POST,
            "/v1/partner-auth/refresh",
            Some(json!({ "refreshToken": rotated })),
        )
        .await;
    assert_eq!(dead.status, StatusCode::UNAUTHORIZED);

    // Sign-out.
    p.c.count("WITH u AS (UPDATE devplat_partner_challenges SET created_at = created_at - interval '1 minute' RETURNING 1) SELECT count(*) FROM u")
        .await;
    let signed = p.sign_in(EMAIL).await;
    let access = token(&signed);
    let mut h = HeaderMap::new();
    h.insert("authorization", format!("Bearer {access}").parse().unwrap());
    let out = p
        .anon_with(Method::POST, "/v1/partner-auth/sign-out", h, None)
        .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    let gone =
        p.c.req(As::User(&access), Method::GET, "/v1/partner-account", None)
            .await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    // The security log saw it all.
    p.c.count("WITH u AS (UPDATE devplat_partner_challenges SET created_at = created_at - interval '1 minute' RETURNING 1) SELECT count(*) FROM u")
        .await;
    let fresh = token(&p.sign_in(EMAIL).await);
    let log =
        p.c.req(
            As::User(&fresh),
            Method::GET,
            "/v1/partner-account/security-events",
            None,
        )
        .await;
    assert_eq!(log.status, StatusCode::OK);
    let types: Vec<&str> = log.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    for t in ["SIGNED_UP", "SIGNED_IN", "SIGNED_OUT", "SESSION_REVOKED"] {
        assert!(types.contains(&t), "{t} in {types:?}");
    }
}

#[tokio::test]
async fn sessions_can_be_listed_and_ended_and_the_profile_updated() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let up = p.sign_up(EMAIL, "Acme").await;
    p.c.count("WITH u AS (UPDATE devplat_partner_challenges SET created_at = created_at - interval '1 minute' RETURNING 1) SELECT count(*) FROM u")
        .await;
    let second = token(&p.sign_in(EMAIL).await);
    let first = token(&up);
    let list =
        p.c.req(
            As::User(&second),
            Method::GET,
            "/v1/partner-account/sessions",
            None,
        )
        .await;
    assert_eq!(list.json["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        list.json["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["current"] == true)
            .count(),
        1
    );
    let r =
        p.c.req(
            As::User(&second),
            Method::POST,
            "/v1/partner-account/sessions/revoke-others",
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let dead =
        p.c.req(As::User(&first), Method::GET, "/v1/partner-account", None)
            .await;
    assert_eq!(dead.status, StatusCode::UNAUTHORIZED);
    let r =
        p.c.req(
            As::User(&second),
            Method::PATCH,
            "/v1/partner-account",
            Some(json!({ "displayName": "Ada L.", "weeklyDigest": false, "website": null })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["displayName"], "Ada L.");
    assert_eq!(r.json["weeklyDigest"], false);
    assert_eq!(r.json["website"], Value::Null);
    assert_eq!(r.json["version"], 2);
}

#[tokio::test]
async fn invitations_are_emailed_listed_accepted_by_id_and_resent() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let owner = p.sign_up(EMAIL, "Acme").await;
    let org = owner["starter"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();
    let owner_token = token(&owner);
    let invitee = "grace@acme.example.com";
    let r =
        p.c.req(
            As::User(&owner_token),
            Method::POST,
            &format!("/v1/organizations/{org}/invitations"),
            Some(json!({ "email": invitee, "role": "DEVELOPER" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
    assert_eq!(r.json["emailDelivery"], "QUEUED");
    let invitation = r.json["id"].as_str().unwrap().to_string();
    let (env, plain) = p.relay(emails::INVITATION).await.expect("invitation email");
    assert_eq!(env["data"]["role"], "DEVELOPER");
    assert_eq!(plain.address.as_deref(), Some(invitee));
    assert!(plain.token.clone().unwrap().starts_with("cfinv_"));
    // Resend replaces it with a new invitation (new token, emailed, not returned).
    let r =
        p.c.req(
            As::User(&owner_token),
            Method::POST,
            &format!("/v1/organizations/{org}/invitations/{invitation}/resend"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert!(r.json.get("token").is_none());
    let resent = r.json["id"].as_str().unwrap().to_string();
    assert_ne!(resent, invitation);
    // The invitee signs up and sees one pending invitation, accepted by id.
    let guest = p.sign_up(invitee, "Grace Co").await;
    let guest_token = token(&guest);
    let pending =
        p.c.req(
            As::User(&guest_token),
            Method::GET,
            "/v1/partner-account/invitations",
            None,
        )
        .await;
    assert_eq!(pending.status, StatusCode::OK);
    let list = pending.json["items"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0]["id"], resent.as_str());
    assert_eq!(list[0]["organizationName"], "Acme");
    let r =
        p.c.req(
            As::User(&guest_token),
            Method::POST,
            &format!("/v1/partner-account/invitations/{resent}/accept"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["role"], "DEVELOPER");
    assert_eq!(r.json["identityKind"], "PARTNER");
    // The old one is no longer acceptable.
    let r =
        p.c.req(
            As::User(&guest_token),
            Method::POST,
            &format!("/v1/partner-account/invitations/{invitation}/accept"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_cf_meet_member_moves_to_the_partner_account_with_the_same_email() {
    let Some(p) = Portal::new().await else {
        return;
    };
    // A legacy CF Meet session creates a workspace (recording its verified email).
    let (legacy, _user) = p.c.sessions.sign_in(EMAIL);
    let r =
        p.c.req(
            As::User(&legacy),
            Method::POST,
            "/v1/organizations",
            Some(json!({ "displayName": "Old Workspace" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
    let org = r.json["id"].as_str().unwrap().to_string();
    // The same person signs up as a partner: the membership moves, no starter workspace.
    let up = p.sign_up(EMAIL, "Acme").await;
    assert_eq!(up["starter"], Value::Null);
    let access = token(&up);
    let members =
        p.c.req(
            As::User(&access),
            Method::GET,
            &format!("/v1/organizations/{org}/members"),
            None,
        )
        .await;
    assert_eq!(members.status, StatusCode::OK, "{:?}", members.json);
    let m = &members.json["items"][0];
    assert_eq!(m["joinedVia"], "MIGRATED");
    assert_eq!(m["identityKind"], "PARTNER");
    assert_eq!(m["role"], "OWNER");
    // The CF Meet session no longer has access.
    let old =
        p.c.req(
            As::User(&legacy),
            Method::GET,
            &format!("/v1/organizations/{org}"),
            None,
        )
        .await;
    assert_eq!(old.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn with_partner_accounts_off_the_routes_are_404_and_cfps_is_refused() {
    let Some(c) = Control::new().await else {
        return;
    };
    let r = c
        .raw(
            Method::POST,
            "/v1/partner-auth/email-codes".into(),
            HeaderMap::new(),
            Some(json!({ "email": EMAIL })),
        )
        .await;
    // Exactly like an unknown route (no anonymous route is registered).
    let unknown = c
        .raw(
            Method::POST,
            "/v1/no-such-route".into(),
            HeaderMap::new(),
            Some(json!({})),
        )
        .await;
    assert_eq!(r.status, unknown.status);
    assert!(!r.status.is_success());
    let fake = format!("cfps_{}", "A".repeat(43));
    let r = c
        .req(As::User(&fake), Method::GET, "/v1/organizations", None)
        .await;
    assert_ne!(r.status, StatusCode::OK);
}

impl Portal {
    /// A portal whose go-live decisions come only from HQ.
    async fn hq_only() -> Option<Self> {
        let keys = keys();
        let sealing = keys.sealing.clone();
        let c = Control::with_state(move |s| {
            s.with_flags(developer_platform::config::FeatureFlags {
                gateway_api: true,
                production_access_workflow: true,
                hq_decisions_only: true,
                ..Default::default()
            })
            .with_partner(PartnerAccounts {
                pepper: Arc::new(vec![7u8; 32]),
                sealing_key: Some(sealing),
            })
        })
        .await?;
        Some(Self {
            c,
            keys,
            sink: Arc::new(Sink::default()),
        })
    }
}

#[tokio::test]
async fn go_live_runs_through_hq_with_an_information_request_loop() {
    let Some(p) = Portal::hq_only().await else {
        return;
    };
    let up = p.sign_up(EMAIL, "Acme").await;
    let access = token(&up);
    let project = up["starter"]["projectId"].as_str().unwrap().to_string();
    // Prechecks are a recommendation.
    let pre =
        p.c.req(
            As::User(&access),
            Method::GET,
            &format!("/v1/projects/{project}/production-access/prechecks"),
            None,
        )
        .await;
    assert_eq!(pre.status, StatusCode::OK, "{:?}", pre.json);
    assert_eq!(pre.json["checks"].as_array().unwrap().len(), 5);
    // An application without the data processing agreement is refused.
    let path = format!("/v1/projects/{project}/production-access-requests");
    let bad = p
        .c
        .req(
            As::User(&access),
            Method::POST,
            &path,
            Some(json!({ "capabilities": ["PLATFORM_CONTROL"], "legalEntityName": "Acme Ltd",
                         "registeredAddress": "1 Main St", "country": "NG", "useCase": "Video visits" })),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let r = p
        .c
        .req(
            As::User(&access),
            Method::POST,
            &path,
            Some(json!({ "capabilities": ["PLATFORM_CONTROL"], "legalEntityName": "Acme Ltd",
                         "registeredAddress": "1 Main St, Lagos", "country": "ng",
                         "website": "https://acme.example.com", "useCase": "Telehealth video visits",
                         "expectedMonthlyActiveUsers": 5000, "dataProcessingAgreementAccepted": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
    let request = r.json["id"].as_str().unwrap().to_string();
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_go_live_submissions")
            .await,
        1
    );
    // The operator console can no longer decide (HQ only)...
    let approve =
        p.c.operator(
            Method::POST,
            &format!("/internal/v1/operator/production-access-requests/{request}/approve"),
            Some(json!({})),
        )
        .await;
    assert_eq!(
        approve.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        approve.json
    );
    // ...but HQ's information request reaches the partner.
    // The operator console cannot ask; HQ can, through the admin bridge.
    let path_info =
        format!("/internal/v1/operator/production-access-requests/{request}/request-info");
    let console =
        p.c.operator(
            Method::POST,
            &path_info,
            Some(json!({ "note": "Please describe how patient data is stored." })),
        )
        .await;
    assert_eq!(console.status, StatusCode::FORBIDDEN, "{:?}", console.json);
    let info = hq(
        &p.c,
        &path_info,
        json!({ "note": "Please describe how patient data is stored.", "expectedVersion": 1 }),
        false,
    )
    .await;
    assert_eq!(info.status, StatusCode::OK, "{:?}", info.json);
    let (decided, _) = p
        .relay(emails::GO_LIVE_DECIDED)
        .await
        .expect("decision email");
    assert_eq!(decided["data"]["decision"], "NEEDS_INFO");
    // The HQ queue shows it as a claimed case; filtered on the server.
    let cases =
        p.c.operator(
            Method::GET,
            "/internal/v1/operator/verification/cases?state=CLAIMED&kind=PARTNER_GO_LIVE",
            None,
        )
        .await;
    assert_eq!(cases.status, StatusCode::OK, "{:?}", cases.json);
    assert_eq!(cases.json["items"].as_array().unwrap().len(), 1);
    let open =
        p.c.operator(
            Method::GET,
            "/internal/v1/operator/verification/cases?state=OPEN",
            None,
        )
        .await;
    assert_eq!(open.json["items"].as_array().unwrap().len(), 0);
    // The partner answers; the timeline shows both messages, never a staff identity.
    let answer =
        p.c.req(
            As::User(&access),
            Method::POST,
            &format!("/v1/production-access-requests/{request}/respond"),
            Some(json!({ "message": "Encrypted at rest in our EU region." })),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.json);
    let timeline =
        p.c.req(
            As::User(&access),
            Method::GET,
            &format!("/v1/production-access-requests/{request}/timeline"),
            None,
        )
        .await;
    assert_eq!(timeline.status, StatusCode::OK);
    let text = timeline.json.to_string();
    assert!(
        text.contains("patient data") && text.contains("EU region"),
        "{text}"
    );
    assert!(!text.contains("ops.tester"), "no staff identity: {text}");
    let states: Vec<String> = timeline.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["state"].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        states,
        ["PRODUCTION_REQUESTED", "NEEDS_INFO", "UNDER_REVIEW"]
    );
}

#[tokio::test]
async fn hq_finds_suspends_restores_and_signs_out_partner_accounts() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let up = p.sign_up(EMAIL, "Acme Health").await;
    let access = token(&up);
    let id = up["account"]["id"].as_str().unwrap().to_string();
    // Search by company and by exact email; the address is masked.
    let found =
        p.c.operator(
            Method::GET,
            "/internal/v1/operator/partner-accounts?q=acme",
            None,
        )
        .await;
    assert_eq!(found.status, StatusCode::OK, "{:?}", found.json);
    let item = &found.json["items"][0];
    assert_eq!(item["accountId"], id.as_str());
    assert_eq!(item["emailMasked"], "a***@a***.com");
    assert!(!found.json.to_string().contains(EMAIL));
    let by_email =
        p.c.operator(
            Method::GET,
            &format!("/internal/v1/operator/partner-accounts?q={EMAIL}"),
            None,
        )
        .await;
    assert_eq!(by_email.json["items"].as_array().unwrap().len(), 1);
    let one =
        p.c.operator(
            Method::GET,
            &format!("/internal/v1/operator/partner-accounts/{id}"),
            None,
        )
        .await;
    assert_eq!(one.status, StatusCode::OK, "{:?}", one.json);
    assert_eq!(one.json["companyName"], "Acme Health");
    assert_eq!(one.json["workspaces"], 1);
    let signups =
        p.c.operator(Method::GET, "/internal/v1/operator/partner-sign-ups", None)
            .await;
    assert_eq!(signups.json["items"].as_array().unwrap().len(), 1);
    // Suspension ends every session at once.
    let state_path = format!("/internal/v1/operator/partner-accounts/{id}/state");
    let console =
        p.c.operator(
            Method::POST,
            &state_path,
            Some(json!({ "state": "SUSPENDED", "reasonCode": "POLICY_VIOLATION" })),
        )
        .await;
    assert_eq!(
        console.status,
        StatusCode::FORBIDDEN,
        "HQ only: {:?}",
        console.json
    );
    let one_person = hq(
        &p.c,
        &state_path,
        json!({ "state": "SUSPENDED", "reasonCode": "POLICY_VIOLATION", "expectedVersion": 1 }),
        false,
    )
    .await;
    assert_eq!(
        one_person.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "two people: {:?}",
        one_person.json
    );
    let r = hq(
        &p.c,
        &state_path,
        json!({ "state": "SUSPENDED", "reasonCode": "POLICY_VIOLATION", "expectedVersion": 1 }),
        true,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["status"], "SUSPENDED");
    let dead =
        p.c.req(As::User(&access), Method::GET, "/v1/partner-account", None)
            .await;
    assert_eq!(dead.status, StatusCode::UNAUTHORIZED);
    // A suspended account cannot sign in.
    p.c.count("WITH u AS (UPDATE devplat_partner_challenges SET created_at = created_at - interval '1 minute' RETURNING 1) SELECT count(*) FROM u")
        .await;
    let (challenge, code) = p.code_for(EMAIL).await;
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/email-codes/verify",
            Some(json!({ "challengeId": challenge, "code": code })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json["error"]["code"], "ACCOUNT_SUSPENDED");
    // Restored, then signed out by HQ.
    let r = hq(
        &p.c,
        &state_path,
        json!({ "state": "ACTIVE", "reasonCode": "APPEAL_ACCEPTED", "expectedVersion": 2 }),
        true,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    p.c.count("WITH u AS (UPDATE devplat_partner_challenges SET created_at = created_at - interval '1 minute' RETURNING 1) SELECT count(*) FROM u")
        .await;
    let fresh = token(&p.sign_in(EMAIL).await);
    let r = hq(
        &p.c,
        &format!("/internal/v1/operator/partner-accounts/{id}/sign-out"),
        json!({}),
        false,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["resource"]["sessionsEnded"], 1);
    let dead =
        p.c.req(As::User(&fresh), Method::GET, "/v1/partner-account", None)
            .await;
    assert_eq!(dead.status, StatusCode::UNAUTHORIZED);
    let events =
        p.c.operator(
            Method::GET,
            &format!("/internal/v1/operator/partner-accounts/{id}/security-events"),
            None,
        )
        .await;
    let types = events.json.to_string();
    for t in ["SUSPENDED", "RESTORED", "SIGNED_OUT_BY_HQ"] {
        assert!(types.contains(t), "{t}: {types}");
    }
}
