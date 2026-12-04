//! ADR 0075 P6 — Partner Portal support tickets, platform status and changelog through the
//! REAL router (CI: real PostgreSQL): tickets opened, listed and read by members, messages
//! both ways, internal notes hidden, close, the staff state machine, reply emails and
//! portal notifications, admin bridge idempotency / version conflicts / operation records,
//! `partner.ticket.changed.v1`, anonymous status and changelog, permissions, flags off.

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
    bridge_events::BridgeEvents,
    notification_publications::{IngestResult, NotificationEventSink, PublishFailure},
    partner::{emails, PartnerAccounts},
    support_desk::SupportDesk,
};
use serde_json::{json, Value};
use uuid::Uuid;

const EMAIL: &str = "ada@support.example.com";
const OPERATOR: (&str, &str) = ("x-cf-operator", "hq:staff-0001");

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

struct Desk {
    c: Control,
    opening: OpeningKey,
    sink: Arc<Sink>,
}

impl Desk {
    async fn with(desk: SupportDesk) -> Option<Self> {
        let (public, private) = generate_keypair("notif-hpke-2026-12").unwrap();
        let sealing = SealingKey::parse(&public).unwrap();
        let c = Control::with_state(move |s| {
            s.with_partner(PartnerAccounts {
                pepper: Arc::new(vec![7u8; 32]),
                sealing_key: Some(sealing),
            })
            .with_support_desk(desk)
            .with_bridge_events(BridgeEvents::ON)
        })
        .await?;
        Some(Self {
            c,
            opening: OpeningKey::from_bytes("notif-hpke-2026-12", &private).unwrap(),
            sink: Arc::new(Sink::default()),
        })
    }

    async fn new() -> Option<Self> {
        Self::with(SupportDesk::ALL).await
    }

    async fn anon(&self, method: Method, path: &str, body: Option<Value>) -> Response {
        self.c
            .raw(method, path.to_string(), HeaderMap::new(), body)
            .await
    }

    /// Relays the email outbox; every relayed envelope of `event_type`, opened.
    async fn relayed(&self, event_type: &str) -> Vec<(Value, Option<String>)> {
        emails::relay_due(&self.c.db.conn, self.sink.as_ref(), chrono::Utc::now())
            .await
            .unwrap();
        let seen = self.sink.seen.lock().unwrap();
        seen.iter()
            .filter(|e| e["eventType"] == event_type)
            .map(|v| {
                let env: Envelope = serde_json::from_value(v.clone()).unwrap();
                let plain = open(
                    &self.opening,
                    &env.producer,
                    &env.event_id,
                    &env.event_type,
                    env.sealed.as_ref().unwrap(),
                )
                .unwrap();
                (v.clone(), plain.address.clone())
            })
            .collect()
    }

    /// Signs a partner up: `(access token, workspace id, account id)`.
    async fn partner(&self, email: &str) -> (String, Uuid, Uuid) {
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/email-codes",
                Some(json!({ "email": email })),
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.json);
        let challenge = r.json["challengeId"].as_str().unwrap().to_string();
        let (_, code) = self
            .relayed(emails::SIGN_IN_CODE)
            .await
            .into_iter()
            .rev()
            .find(|(e, _)| e["data"]["challengeId"] == challenge.as_str())
            .map(|(e, _)| {
                let env: Envelope = serde_json::from_value(e).unwrap();
                let plain = open(
                    &self.opening,
                    &env.producer,
                    &env.event_id,
                    &env.event_type,
                    env.sealed.as_ref().unwrap(),
                )
                .unwrap();
                ((), plain.code.clone().unwrap())
            })
            .expect("a code email");
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/email-codes/verify",
                Some(json!({ "challengeId": challenge, "code": code })),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/sign-up",
                Some(json!({
                    "signUpToken": r.json["signUpToken"], "displayName": "Ada Lovelace",
                    "companyName": "Acme Health", "acceptTerms": true,
                })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
        (
            r.json["session"]["accessToken"]
                .as_str()
                .unwrap()
                .to_string(),
            Uuid::parse_str(r.json["starter"]["organizationId"].as_str().unwrap()).unwrap(),
            Uuid::parse_str(r.json["account"]["id"].as_str().unwrap()).unwrap(),
        )
    }

    /// A CF Meet (legacy) member of `org` with `role`: its session token.
    async fn member(&self, org: Uuid, email: &str, role: &str) -> String {
        let (token, user) = self.c.sessions.sign_in(email);
        let n = self
            .c
            .count(&format!(
                "WITH m AS (INSERT INTO devplat_workspace_members (id, tenant_id, user_id, role, status, joined_via, \
                   created_at, updated_at) VALUES ('{}', '{org}', '{user}', '{role}', 'ACTIVE', 'OPERATOR', now(), now()) \
                   RETURNING 1) SELECT count(*) FROM m",
                Uuid::new_v4()
            ))
            .await;
        assert_eq!(n, 1);
        token
    }

    async fn open_ticket(&self, token: &str, org: Uuid, subject: &str) -> Value {
        let r = self
            .c
            .req(
                As::User(token),
                Method::POST,
                &format!("/v1/organizations/{org}/support-tickets"),
                Some(json!({
                    "subject": subject, "category": "TECHNICAL", "priority": "HIGH",
                    "body": "Webhooks stopped arriving at 09:00 UTC.", "requestId": "req_01HXYZ",
                })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        r.json
    }

    /// An admin bridge command with a fresh key.
    async fn cmd(&self, path: &str, body: Value) -> Response {
        self.bridge(path, &Uuid::new_v4().to_string(), body).await
    }

    /// A ticket as HQ reads it (operator console read).
    async fn ticket(&self, ticket: Uuid) -> Value {
        let r = self
            .c
            .operator(
                Method::GET,
                &format!("/internal/v1/operator/support-tickets/{ticket}"),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json);
        r.json
    }

    async fn bridge(&self, path: &str, key: &str, body: Value) -> Response {
        self.c
            .bridge_send(
                Method::POST,
                path,
                &[OPERATOR, ("idempotency-key", key)],
                Some(body),
            )
            .await
    }
}

fn id(v: &Value) -> Uuid {
    Uuid::parse_str(v["id"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn a_partner_opens_a_ticket_and_hq_replies_through_the_bridge() {
    let Some(d) = Desk::new().await else {
        return;
    };
    let (token, org, account) = d.partner(EMAIL).await;
    let t = d.open_ticket(&token, org, "Webhooks are late").await;
    let ticket = id(&t);
    assert_eq!(t["state"], "OPEN");
    assert!(t["number"].as_str().unwrap().starts_with("CFM-"));
    assert_eq!(t["organizationId"], json!(org));
    assert_eq!(t["requestId"], "req_01HXYZ");
    assert_eq!(t["version"], 1);
    assert_eq!(t["messages"].as_array().unwrap().len(), 1);
    assert_eq!(t["messages"][0]["authorKind"], "PARTNER");
    assert_eq!(t["messages"][0]["authorName"], "Ada Lovelace");

    // Listed and read by the member.
    let l =
        d.c.req(
            As::User(&token),
            Method::GET,
            &format!("/v1/organizations/{org}/support-tickets"),
            None,
        )
        .await;
    assert_eq!(l.status, StatusCode::OK, "{}", l.json);
    assert_eq!(l.json["items"].as_array().unwrap().len(), 1);
    assert!(l.json["nextCursor"].is_null());
    let l =
        d.c.req(
            As::User(&token),
            Method::GET,
            &format!("/v1/organizations/{org}/support-tickets?state=CLOSED"),
            None,
        )
        .await;
    assert_eq!(l.json["items"].as_array().unwrap().len(), 0);

    // HQ: list / read through the bridge.
    let q =
        d.c.bridge(
            "/internal/v1/operator/support-tickets?state=OPEN&priority=HIGH",
            &[OPERATOR],
        )
        .await;
    assert_eq!(q.status, StatusCode::OK, "{}", q.json);
    assert_eq!(q.json["items"][0]["id"], json!(ticket));
    let reply_path = format!("/internal/v1/operator/support-tickets/{ticket}/reply");

    // No key / no version / a stale version: refused, nothing done.
    let r =
        d.c.bridge_send(
            Method::POST,
            &reply_path,
            &[OPERATOR],
            Some(json!({ "body": "Looking", "expectedVersion": 1 })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    let key = Uuid::new_v4().to_string();
    let r = d
        .bridge(&reply_path, &key, json!({ "body": "Looking" }))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    let r = d
        .bridge(
            &reply_path,
            &key,
            json!({ "body": "Looking", "expectedVersion": 9 }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
    // A body operation_id must be the key.
    let r = d
        .bridge(
            &reply_path,
            &key,
            json!({ "body": "Looking", "expected_version": 1, "operation_id": Uuid::new_v4() }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    assert_eq!(
        d.c.count("SELECT count(*) FROM devplat_admin_operations")
            .await,
        0
    );

    // Applied once (snake case accepted), replayed with the same answer.
    let body = json!({ "body": "We are on it.", "expected_version": 1, "operation_id": key });
    let r = d.bridge(&reply_path, &key, body.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["status"], "WAITING_ON_PARTNER");
    assert_eq!(r.json["version"], "2");
    assert_eq!(r.json["resource"]["ticketId"], json!(ticket));
    assert!(
        !r.json.to_string().contains("We are on it"),
        "no text in the answer"
    );
    let again = d.bridge(&reply_path, &key, body).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.json);
    assert_eq!(again.json["status"], "WAITING_ON_PARTNER");
    assert_eq!(again.json["version"], "2");
    assert_eq!(
        d.c.count(&format!(
            "SELECT count(*) FROM devplat_support_messages WHERE ticket_id = '{ticket}' AND author_kind = 'STAFF'"
        ))
        .await,
        1,
        "never applied twice"
    );
    // The key on another command is a conflict.
    let r = d
        .bridge(
            &format!("/internal/v1/operator/support-tickets/{ticket}/state"),
            &key,
            json!({ "state": "RESOLVED", "reasonCode": "FIXED", "expectedVersion": 2 }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
    // The settlement record matches the answer.
    let rec =
        d.c.bridge(
            &format!("/internal/v1/operator/operations/{key}"),
            &[OPERATOR],
        )
        .await;
    assert_eq!(rec.status, StatusCode::OK, "{}", rec.json);
    assert_eq!(rec.json["source_status"], "WAITING_ON_PARTNER");
    assert_eq!(rec.json["source_version"], "2");

    // The opener got an email (address sealed) and a portal notification.
    let mails = d.relayed(emails::TICKET_REPLIED).await;
    assert_eq!(mails.len(), 1);
    let (env, address) = &mails[0];
    assert_eq!(address.as_deref(), Some(EMAIL));
    assert_eq!(env["data"]["ticketId"], ticket.to_string());
    assert!(env["data"]["messageId"].is_string());
    assert!(!env.to_string().contains(EMAIL));
    assert_eq!(
        d.c.count(&format!(
            "SELECT count(*) FROM devplat_portal_notifications WHERE account_id = '{account}' \
             AND kind = 'TICKET_REPLIED' AND link = '/support/{ticket}'"
        ))
        .await,
        1
    );

    // An internal note: state unchanged, never shown to the partner, no email.
    let note = d
        .bridge(
            &reply_path,
            &Uuid::new_v4().to_string(),
            json!({ "body": "Customer misconfigured the endpoint", "internalNote": true, "expectedVersion": 2 }),
        )
        .await;
    assert_eq!(note.status, StatusCode::OK, "{}", note.json);
    assert_eq!(note.json["status"], "WAITING_ON_PARTNER");
    assert_eq!(note.json["version"], "3");
    let seen =
        d.c.req(
            As::User(&token),
            Method::GET,
            &format!("/v1/support-tickets/{ticket}"),
            None,
        )
        .await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.json);
    let msgs = seen.json["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[1]["authorKind"], "STAFF");
    assert_eq!(msgs[1]["authorName"], "CF Meet Support");
    assert!(!seen.json.to_string().contains("misconfigured"));
    assert!(!seen.json.to_string().contains("hq:staff"));
    assert_eq!(d.relayed(emails::TICKET_REPLIED).await.len(), 1);
    // HQ sees the note.
    let full =
        d.c.bridge(
            &format!("/internal/v1/operator/support-tickets/{ticket}"),
            &[OPERATOR],
        )
        .await;
    assert_eq!(full.json["messages"].as_array().unwrap().len(), 3);
    assert_eq!(full.json["messages"][2]["internalNote"], true);
    assert_eq!(full.json["messages"][2]["authorRef"], "hq:staff-0001");

    // The partner answers: waiting on CF Meet; then closes; a closed ticket takes no message.
    let m =
        d.c.req(
            As::User(&token),
            Method::POST,
            &format!("/v1/support-tickets/{ticket}/messages"),
            Some(json!({ "body": "Thanks, fixed the URL." })),
        )
        .await;
    assert_eq!(m.status, StatusCode::CREATED, "{}", m.json);
    assert_eq!(m.json["state"], "WAITING_ON_CF_MEET");
    let cl =
        d.c.req(
            As::User(&token),
            Method::POST,
            &format!("/v1/support-tickets/{ticket}/close"),
            None,
        )
        .await;
    assert_eq!(cl.status, StatusCode::OK, "{}", cl.json);
    assert_eq!(cl.json["state"], "CLOSED");
    assert!(cl.json["closedAt"].is_string());
    let cl2 =
        d.c.req(
            As::User(&token),
            Method::POST,
            &format!("/v1/support-tickets/{ticket}/close"),
            None,
        )
        .await;
    assert_eq!(cl2.status, StatusCode::OK);
    assert_eq!(
        cl2.json["version"], cl.json["version"],
        "closing twice changes nothing"
    );
    let m =
        d.c.req(
            As::User(&token),
            Method::POST,
            &format!("/v1/support-tickets/{ticket}/messages"),
            Some(json!({ "body": "One more thing" })),
        )
        .await;
    assert_eq!(m.status, StatusCode::CONFLICT, "{}", m.json);
    assert_eq!(m.json["error"]["code"], "INVALID_STATE");

    // Owner events: one per version, declared fields, no text.
    let events = d
        .c
        .count(&format!(
            "SELECT count(*) FROM devplat_bridge_events WHERE event_type = 'partner.ticket.changed.v1' \
             AND subject_kind = 'support_ticket' AND subject_id = '{ticket}'"
        ))
        .await;
    assert_eq!(events, 5);
    assert_eq!(
        d.c.count(&format!(
            "SELECT count(*) FROM devplat_bridge_events WHERE subject_id = '{ticket}' \
             AND fields->>'tenant_id' = '{org}' AND fields->>'priority' = 'HIGH' \
             AND fields->>'category' = 'TECHNICAL' AND fields ? 'version' AND NOT fields ? 'subject'"
        ))
        .await,
        5
    );
}

#[tokio::test]
async fn roles_members_and_validation_are_enforced() {
    let Some(d) = Desk::new().await else {
        return;
    };
    let (owner, org, _) = d.partner(EMAIL).await;
    let analyst = d
        .member(org, "analyst@support.example.com", "ANALYST")
        .await;
    let billing = d
        .member(org, "billing@support.example.com", "BILLING")
        .await;
    let t = d.open_ticket(&owner, org, "Question").await;
    let ticket = id(&t);
    let base = format!("/v1/organizations/{org}/support-tickets");
    // ANALYST reads, never writes.
    let r = d.c.req(As::User(&analyst), Method::GET, &base, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r =
        d.c.req(
            As::User(&analyst),
            Method::GET,
            &format!("/v1/support-tickets/{ticket}"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["messages"][0]["authorName"], "Ada Lovelace");
    let r =
        d.c.req(
            As::User(&analyst),
            Method::POST,
            &base,
            Some(json!({ "subject": "x", "category": "OTHER", "priority": "LOW", "body": "y" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let r =
        d.c.req(
            As::User(&analyst),
            Method::POST,
            &format!("/v1/support-tickets/{ticket}/messages"),
            Some(json!({ "body": "hi" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r =
        d.c.req(
            As::User(&analyst),
            Method::POST,
            &format!("/v1/support-tickets/{ticket}/close"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // BILLING (a CF Meet member) opens one; a staff reply emails nobody (legacy opener).
    let b = d.open_ticket(&billing, org, "Plan question").await;
    assert_eq!(b["openedBy"]["kind"], "CFMEET");
    assert_eq!(b["messages"][0]["authorName"], "Workspace member");
    let reply = format!("/internal/v1/operator/support-tickets/{}/reply", id(&b));
    // HQ commands go through the admin bridge only: the operator console is refused.
    let r =
        d.c.operator(Method::POST, &reply, Some(json!({ "body": "Answered." })))
            .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    assert_eq!(r.json["error"]["code"], "INTERNAL_PERMISSION_DENIED");
    let r = d
        .cmd(&reply, json!({ "body": "Answered.", "expectedVersion": 1 }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["status"], "WAITING_ON_PARTNER");
    // Operator-console reads stay open.
    let full =
        d.c.operator(
            Method::GET,
            &format!("/internal/v1/operator/support-tickets/{}", id(&b)),
            None,
        )
        .await;
    assert_eq!(full.status, StatusCode::OK, "{}", full.json);
    assert_eq!(full.json["messages"][1]["authorRef"], "hq:staff-0001");
    assert!(d.relayed(emails::TICKET_REPLIED).await.is_empty());
    assert_eq!(
        d.c.count("SELECT count(*) FROM devplat_portal_notifications")
            .await,
        0
    );
    // A stranger (another partner's workspace) gets 404 for both the list and the ticket.
    let (other, other_org, _) = d.partner("eve@other.example.com").await;
    let r = d.c.req(As::User(&other), Method::GET, &base, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r =
        d.c.req(
            As::User(&other),
            Method::GET,
            &format!("/v1/support-tickets/{ticket}"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r =
        d.c.req(
            As::User(&other),
            Method::GET,
            &format!("/v1/support-tickets/{}", Uuid::new_v4()),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Validation: category, priority, empty subject, a long body, a project of another workspace.
    for bad in [
        json!({ "subject": "x", "category": "SALES", "priority": "LOW", "body": "y" }),
        json!({ "subject": "x", "category": "OTHER", "priority": "P1", "body": "y" }),
        json!({ "subject": "  ", "category": "OTHER", "priority": "LOW", "body": "y" }),
        json!({ "subject": "x", "category": "OTHER", "priority": "LOW", "body": "y".repeat(10_001) }),
        json!({ "subject": "x", "category": "OTHER", "priority": "LOW", "body": "y", "projectId": other_org }),
        json!({ "subject": "x", "category": "OTHER", "priority": "LOW", "body": "y", "extra": 1 }),
    ] {
        let r =
            d.c.req(As::User(&owner), Method::POST, &base, Some(bad.clone()))
                .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.json);
    }
    // Idempotency-Key: a replay returns the same ticket.
    let body =
        json!({ "subject": "Once", "category": "ACCOUNT", "priority": "NORMAL", "body": "z" });
    let one =
        d.c.req_with(
            As::User(&owner),
            Method::POST,
            &base,
            Some(body.clone()),
            &[("idempotency-key", "k-1")],
        )
        .await;
    let two =
        d.c.req_with(
            As::User(&owner),
            Method::POST,
            &base,
            Some(body),
            &[("idempotency-key", "k-1")],
        )
        .await;
    assert_eq!(one.status, StatusCode::CREATED);
    assert_eq!(two.json["id"], one.json["id"]);
    assert_eq!(two.headers["idempotent-replayed"], "true");
}

#[tokio::test]
async fn staff_move_tickets_through_the_state_machine() {
    let Some(d) = Desk::new().await else {
        return;
    };
    let (token, org, _) = d.partner(EMAIL).await;
    let ticket = id(&d.open_ticket(&token, org, "States").await);
    let path = format!("/internal/v1/operator/support-tickets/{ticket}/state");
    let mv = |state: &str, reason: &str, v: i64| json!({ "state": state, "reasonCode": reason, "expectedVersion": v });
    // The operator console is refused for state changes.
    let r =
        d.c.operator(
            Method::POST,
            &path,
            Some(json!({ "state": "RESOLVED", "reasonCode": "FIXED" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let r = d.cmd(&path, mv("RESOLVED", "FIXED", 1)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["status"], "RESOLVED");
    assert_eq!(r.json["version"], "2");
    let seen = d.ticket(ticket).await;
    assert!(seen["resolvedAt"].is_string());
    // Same state, unknown state, bad reason, stale version.
    assert_eq!(
        d.cmd(&path, mv("RESOLVED", "FIXED", 2)).await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        d.cmd(&path, mv("DONE", "FIXED", 2)).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        d.cmd(&path, mv("OPEN", "fixed", 2)).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        d.cmd(&path, mv("OPEN", "REOPEN", 1)).await.status,
        StatusCode::CONFLICT
    );
    // A partner message reopens a resolved ticket.
    let m =
        d.c.req(
            As::User(&token),
            Method::POST,
            &format!("/v1/support-tickets/{ticket}/messages"),
            Some(json!({ "body": "Still broken" })),
        )
        .await;
    assert_eq!(m.json["state"], "WAITING_ON_CF_MEET");
    assert!(m.json["resolvedAt"].is_null());
    let v = m.json["version"].as_i64().unwrap();
    // Closed: no reply, only a reopen.
    let r = d.cmd(&path, mv("CLOSED", "DUPLICATE", v)).await;
    assert_eq!(r.json["status"], "CLOSED", "{}", r.json);
    let v = v + 1;
    let r = d
        .cmd(
            &format!("/internal/v1/operator/support-tickets/{ticket}/reply"),
            json!({ "body": "late", "expectedVersion": v }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.json["error"]["code"], "INVALID_STATE");
    assert_eq!(
        d.cmd(&path, mv("RESOLVED", "FIXED", v)).await.status,
        StatusCode::CONFLICT
    );
    let key = Uuid::new_v4().to_string();
    let r = d
        .bridge(
            &path,
            &key,
            json!({ "state": "OPEN", "reason_code": "REOPENED", "expected_version": v }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["status"], "OPEN");
    assert_eq!(r.json["version"], (v + 1).to_string());
    assert!(d.ticket(ticket).await["closedAt"].is_null());
    let rec =
        d.c.bridge(
            &format!("/internal/v1/operator/operations/{key}"),
            &[OPERATOR],
        )
        .await;
    assert_eq!(rec.json["source_status"], "OPEN");
    // Without the operator header the operator console's reads are refused.
    let r =
        d.c.internal(
            &d.c.operator,
            Method::GET,
            "/internal/v1/operator/support-tickets",
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    // The audit trail names the HQ staff member.
    assert_eq!(
        d.c.count(
            "SELECT count(*) FROM devplat_operator_audit WHERE action = 'support_ticket.state_changed'              AND operator = 'hq:staff-0001'"
        )
        .await,
        3
    );
}

#[tokio::test]
async fn status_and_changelog_are_public_and_written_by_hq() {
    let Some(d) = Desk::new().await else {
        return;
    };
    let r = d.anon(Method::GET, "/v1/platform-status", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.headers["cache-control"], "public, max-age=60");
    assert_eq!(r.json, json!({ "status": "OPERATIONAL", "incidents": [] }));

    // HQ records a degradation (the key becomes the id; a replay creates nothing).
    let key = Uuid::new_v4().to_string();
    let body = json!({ "title": "Webhook delays", "impact": "DEGRADED", "components": ["webhooks", "api"] });
    let r = d
        .bridge(
            "/internal/v1/operator/platform-incidents",
            &key,
            body.clone(),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["status"], "INVESTIGATING");
    assert_eq!(r.json["version"], "1");
    assert_eq!(r.json["resource"]["incidentId"], key.as_str());
    let again = d
        .bridge("/internal/v1/operator/platform-incidents", &key, body)
        .await;
    assert_eq!(again.json, r.json);
    assert_eq!(
        d.c.count("SELECT count(*) FROM devplat_platform_incidents")
            .await,
        1
    );
    // No expectedVersion on a new incident.
    let r = d
        .bridge(
            "/internal/v1/operator/platform-incidents",
            &Uuid::new_v4().to_string(),
            json!({ "title": "x", "impact": "OUTAGE", "expectedVersion": 1 }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // An outage: the operator console is refused, the bridge records it.
    let outage = json!({ "title": "API outage", "impact": "OUTAGE", "components": ["api"], "reference": "INC-42" });
    let r =
        d.c.operator(
            Method::POST,
            "/internal/v1/operator/platform-incidents",
            Some(outage.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let o = d
        .cmd("/internal/v1/operator/platform-incidents", outage)
        .await;
    assert_eq!(o.status, StatusCode::OK, "{}", o.json);
    let outage_id = o.json["resource"]["incidentId"]
        .as_str()
        .unwrap()
        .to_string();
    let s = d.anon(Method::GET, "/v1/platform-status", None).await;
    assert_eq!(s.json["status"], "OUTAGE");
    assert_eq!(s.json["incidents"].as_array().unwrap().len(), 2);
    assert!(
        s.json["incidents"][0].get("reference").is_none(),
        "internal fields stay internal"
    );
    // Resolve the outage (version checked), then the degradation.
    let path = format!("/internal/v1/operator/platform-incidents/{outage_id}");
    let r =
        d.c.operator(Method::POST, &path, Some(json!({ "status": "RESOLVED" })))
            .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let stale = d
        .bridge(
            &path,
            &Uuid::new_v4().to_string(),
            json!({ "status": "RESOLVED", "expectedVersion": 7 }),
        )
        .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    let k = Uuid::new_v4().to_string();
    let done = d
        .bridge(
            &path,
            &k,
            json!({ "status": "RESOLVED", "expectedVersion": 1 }),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.json);
    assert_eq!(done.json["status"], "RESOLVED");
    assert_eq!(done.json["version"], "2");
    let rec =
        d.c.bridge(
            &format!("/internal/v1/operator/operations/{k}"),
            &[OPERATOR],
        )
        .await;
    assert_eq!(rec.json["source_status"], "RESOLVED");
    let final_ = d
        .bridge(
            &path,
            &Uuid::new_v4().to_string(),
            json!({ "title": "x", "expectedVersion": 2 }),
        )
        .await;
    assert_eq!(
        final_.status,
        StatusCode::CONFLICT,
        "a resolved incident is final"
    );
    let s = d.anon(Method::GET, "/v1/platform-status", None).await;
    assert_eq!(s.json["status"], "DEGRADED");
    let r = d
        .cmd(
            &format!("/internal/v1/operator/platform-incidents/{key}"),
            json!({ "status": "RESOLVED", "expectedVersion": 1 }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let s = d.anon(Method::GET, "/v1/platform-status", None).await;
    assert_eq!(s.json["status"], "OPERATIONAL");
    assert_eq!(
        s.json["incidents"].as_array().unwrap().len(),
        2,
        "recently resolved stay listed"
    );

    // Changelog: published through the bridge only (unversioned); paged.
    let r =
        d.c.operator(
            Method::POST,
            "/internal/v1/operator/changelog",
            Some(json!({ "kind": "FIX", "title": "x", "body": "y" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let k = Uuid::new_v4().to_string();
    let entry = json!({ "kind": "FEATURE", "title": "Support tickets", "body": "Open tickets from the portal." });
    let r = d
        .bridge("/internal/v1/operator/changelog", &k, entry.clone())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["status"], "PUBLISHED");
    assert!(r.json["version"].is_null());
    assert_eq!(
        d.bridge("/internal/v1/operator/changelog", &k, entry)
            .await
            .json,
        r.json
    );
    let rec =
        d.c.bridge(
            &format!("/internal/v1/operator/operations/{k}"),
            &[OPERATOR],
        )
        .await;
    assert_eq!(rec.json["source_status"], "PUBLISHED");
    assert!(rec.json["source_version"].is_null());
    for i in 0..21 {
        let at = chrono::Utc::now() - chrono::Duration::hours(i + 1);
        let r = d
            .cmd(
                "/internal/v1/operator/changelog",
                json!({ "kind": "FIX", "title": format!("Fix {i}"), "body": "Fixed.", "publishedAt": at }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    }
    // A scheduled entry is not listed yet; a bad kind is refused.
    let future = chrono::Utc::now() + chrono::Duration::days(1);
    let r = d
        .cmd(
            "/internal/v1/operator/changelog",
            json!({ "kind": "CHANGE", "title": "Later", "body": "Soon.", "publishedAt": future }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = d
        .cmd(
            "/internal/v1/operator/changelog",
            json!({ "kind": "NEWS", "title": "x", "body": "y" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let p1 = d.anon(Method::GET, "/v1/changelog", None).await;
    assert_eq!(p1.status, StatusCode::OK, "{}", p1.json);
    assert_eq!(p1.headers["cache-control"], "public, max-age=60");
    assert_eq!(p1.json["items"].as_array().unwrap().len(), 20);
    assert_eq!(p1.json["items"][0]["title"], "Support tickets");
    let cursor = p1.json["nextCursor"].as_str().unwrap();
    let p2 = d
        .anon(Method::GET, &format!("/v1/changelog?cursor={cursor}"), None)
        .await;
    assert_eq!(p2.json["items"].as_array().unwrap().len(), 2);
    assert!(p2.json["nextCursor"].is_null());
    assert!(!p2.json.to_string().contains("Later"));
    let bad = d
        .anon(Method::GET, "/v1/changelog?cursor=%25%25", None)
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn with_the_flags_off_every_route_is_404() {
    let Some(d) = Desk::with(SupportDesk::default()).await else {
        return;
    };
    let (token, org, _) = d.partner(EMAIL).await;
    for (m, p) in [
        (
            Method::GET,
            format!("/v1/organizations/{org}/support-tickets"),
        ),
        (
            Method::POST,
            format!("/v1/organizations/{org}/support-tickets"),
        ),
        (
            Method::GET,
            format!("/v1/support-tickets/{}", Uuid::new_v4()),
        ),
    ] {
        let r = d.c.req(As::User(&token), m, &p, Some(json!({}))).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{p}");
    }
    // Off, the anonymous reads are not registered: they answer exactly like an unknown
    // anonymous `/v1` path (refused by the gateway-caller layer).
    let unknown = d
        .anon(Method::GET, "/v1/no-such-public-route", None)
        .await
        .status;
    assert_ne!(unknown, StatusCode::OK);
    for p in ["/v1/platform-status", "/v1/changelog"] {
        assert_eq!(d.anon(Method::GET, p, None).await.status, unknown, "{p}");
    }
    for (m, p) in [
        (
            Method::GET,
            "/internal/v1/operator/support-tickets".to_string(),
        ),
        (
            Method::POST,
            "/internal/v1/operator/platform-incidents".to_string(),
        ),
        (Method::POST, "/internal/v1/operator/changelog".to_string()),
    ] {
        let r = d.c.operator(m, &p, Some(json!({}))).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{p}");
    }
    // Tickets on, status off: only the tickets answer.
    let Some(d) = Desk::with(SupportDesk {
        tickets: true,
        platform_status: false,
    })
    .await
    else {
        return;
    };
    assert_eq!(
        d.anon(Method::GET, "/v1/platform-status", None)
            .await
            .status,
        unknown
    );
    let r =
        d.c.operator(Method::GET, "/internal/v1/operator/support-tickets", None)
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
}
