//! Every owner command row (`contract::owner_commands`) through the real chain against a
//! fake owner: the owner path and camelCase body derived from the row, the strict
//! translation of the owner's `{status, version, resource}` answer, and the refusals
//! (unknown field, version rules, unknown status or resource field).

mod common;

use std::sync::{Arc, Mutex};

use admin_bridge::contract::catalog::catalog;
use admin_bridge::contract::model::{Owner, ParamFormat, Risk};
use admin_bridge::contract::owner_commands::{
    In, Out, OutField, OwnerCommand, Place, Reason, COMMANDS,
};
use admin_bridge::owners::{CommandCall, CommandOutcome, OwnerError, OwnerPort};
use admin_bridge::wire;
use async_trait::async_trait;
use chrono::{Duration, Utc};
use common::*;
use serde_json::{json, Map, Value};
use uuid::Uuid;

const ID: &str = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b";

#[derive(Default)]
struct FakeOwner {
    sent: Mutex<Vec<(Owner, String, Value)>>,
    answer: Mutex<Option<Value>>,
}

#[async_trait]
impl OwnerPort for FakeOwner {
    async fn read(
        &self,
        _: Owner,
        _: &str,
        _: &[(&str, String)],
        _: &str,
    ) -> Result<Value, OwnerError> {
        Err(OwnerError::Unavailable)
    }
    async fn command(&self, owner: Owner, call: CommandCall<'_>) -> CommandOutcome {
        self.sent
            .lock()
            .unwrap()
            .push((owner, call.path.to_string(), call.body.clone()));
        CommandOutcome::Applied(self.answer.lock().unwrap().clone().expect("answer"))
    }
}

fn sample_in(kind: In) -> Value {
    match kind {
        In::Enum(values) => json!(values[0]),
        In::Bool => json!(true),
        In::Int(min, _) | In::NullableInt(min, _) => json!(min),
        In::Uuid | In::NullableUuid => json!(ID),
        In::Code => json!("ABUSE"),
        In::Str(min, _) | In::NullableStr(min, _) | In::Text(min, _) => {
            json!("x".repeat(min.max(3)))
        }
        In::UuidList(_) => json!([ID]),
        In::Object => json!({"section": {"enabled": true}}),
        In::EnumList(values, _) => json!([values[0]]),
        In::Time => json!("2026-12-01T10:00:00Z"),
        In::Date => json!("2026-11-01"),
        In::NullableObject => json!({"participants": 50}),
        In::StrList(_, _) => json!(["messaging.send"]),
    }
}

fn sample_out(fields: &[OutField]) -> Value {
    let mut m = Map::new();
    for f in fields {
        let v = match f.kind {
            Out::Str => json!("id-1"),
            Out::Code => json!("ACTIVE"),
            Out::Uuid => json!(ID),
            Out::Int => json!(3),
            Out::Bool => json!(false),
            Out::Time => json!("2026-11-20T10:00:00Z"),
            Out::Text => json!("a reason"),
            Out::StrList => json!(["sharing"]),
            Out::Obj(inner) => sample_out(inner),
            Out::ObjList(inner) => json!([sample_out(inner)]),
            Out::UuidGroups => json!([[ID, ID]]),
            Out::EmailMasked => json!("a***@e***.com"),
        };
        m.insert(f.owner.into(), v);
    }
    Value::Object(m)
}

fn status_of(row: &OwnerCommand) -> &'static str {
    row.statuses.first().copied().unwrap_or("READY")
}

fn approval(capability: &str, sub: &str) -> Value {
    let now = Utc::now();
    json!({
        "approval_id": Uuid::new_v4().to_string(),
        "capability": capability,
        "requester_ref": sub,
        "approver_ref": "staff-9999",
        "intent_digest": wire::sha256_hex(b"intent"),
        "decided_at": (now - Duration::minutes(1)).format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "expires_at": (now + Duration::hours(11)).format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    })
}

/// A valid HQ call for the row, and the owner body the bridge must send.
fn hq_call(row: &OwnerCommand, sub: &str) -> (Call, Value, String) {
    let cap = catalog().into_iter().find(|c| c.id == row.id).unwrap();
    let mut path = cap.path.to_string();
    let mut owner_path = row.owner_path().to_string();
    for p in &cap.path_params {
        // A parameter the owner receives in its body is a UUID.
        let to_body = row.body.iter().any(|f| f.place == Place::Param(p.name));
        let v = match p.format {
            ParamFormat::Uuid => ID.to_string(),
            _ if to_body => ID.to_string(),
            _ => "p-1".to_string(),
        };
        path = path.replace(&format!("{{{}}}", p.name), &v);
        owner_path = owner_path.replace(&format!("{{{}}}", p.name), &v);
    }
    let key = Uuid::new_v4().to_string();
    let mut body = json!({"operation_id": key});
    let mut owner = Map::new();
    if let Some(min) = row.version {
        body["expected_version"] = json!(min.max(1));
        owner.insert("expectedVersion".into(), json!(min.max(1)));
    }
    if row.reason != Reason::Ledger {
        body["reason_code"] = json!("POLICY_REVIEW");
        owner.insert("reasonCode".into(), json!("POLICY_REVIEW"));
    }
    for f in row.body {
        if let Place::Fixed(value) = f.place {
            owner.insert(f.owner.into(), json!(value));
            continue;
        }
        if f.place == Place::Tenant {
            owner.insert(f.owner.into(), json!(TENANT_ID));
            continue;
        }
        if let Place::Param(_) = f.place {
            owner.insert(f.owner.into(), json!(ID));
            continue;
        }
        let v = sample_in(f.kind);
        body[f.hq] = v.clone();
        match f.place {
            Place::Path => {
                owner_path = owner_path.replace(&format!("{{{}}}", f.hq), v.as_str().unwrap())
            }
            _ => {
                owner.insert(f.owner.into(), v);
            }
        }
    }
    // The Platform Access tenant id scope: owners keyed by tenant receive it.
    let query = format!(
        "market=GLOBAL&organization=cfmeet&zone=production&tenant={TENANT_ID}&purpose={}",
        cap.purposes[0].as_str()
    );
    let mut c = call(&path, &query, row.id, &[cap.roles[0].as_str()]);
    c.tenant_scopes = vec![TENANT_ID];
    c.method = "POST";
    c.sub = sub.into();
    c.body = serde_json::to_vec(&body).unwrap();
    c.idempotency_key = Some(key);
    if cap.risk >= Risk::R3 {
        c.approval = Some(approval(row.id, sub));
    }
    (c, Value::Object(owner), owner_path)
}

#[tokio::test]
async fn owner_commands_follow_their_rows() {
    let owner = Arc::new(FakeOwner::default());
    let h = start(Options {
        owners: Some(owner.clone()),
        switches_all_on: true,
        ..Default::default()
    })
    .await;
    for (n, row) in COMMANDS.iter().enumerate() {
        let sub = format!("staff-{n:04}");
        let mut resource = sample_out(row.resource);
        resource["leaked_email"] = json!("someone@example.com");
        let version = row.version.map(|_| json!("4")).unwrap_or(Value::Null);
        *owner.answer.lock().unwrap() =
            Some(json!({"status": status_of(row), "version": version, "resource": resource}));
        let (c, owner_body, owner_path) = hq_call(row, &sub);
        let (status, v) = send(&h, &c).await;
        assert_eq!(status, 200, "{}: {v}", row.id);
        assert_eq!(
            v["result"]["operation"]["status"], "SUCCEEDED",
            "{}",
            row.id
        );
        assert_eq!(
            v["result"]["operation"]["source_status"],
            status_of(row),
            "{}",
            row.id
        );
        assert!(
            v["result"]["resource"].get("leaked_email").is_none(),
            "{}: closed resource",
            row.id
        );
        for f in row.resource {
            assert!(
                v["result"]["resource"].get(f.hq).is_some(),
                "{}: {}",
                row.id,
                f.hq
            );
        }
        let sent = owner.sent.lock().unwrap().last().cloned().unwrap();
        assert_eq!(sent.0, row.owner, "{}", row.id);
        assert_eq!(sent.1, owner_path, "{}", row.id);
        assert_eq!(sent.2, owner_body, "{}", row.id);
    }
}

#[tokio::test]
async fn owner_command_bodies_and_answers_are_strict() {
    let owner = Arc::new(FakeOwner::default());
    let h = start(Options {
        owners: Some(owner.clone()),
        switches_all_on: true,
        ..Default::default()
    })
    .await;
    let versioned = COMMANDS.iter().find(|r| r.version == Some(1)).unwrap();
    let unversioned = COMMANDS.iter().find(|r| r.version.is_none()).unwrap();
    let before = owner.sent.lock().unwrap().len();

    // An unknown field; a versioned command without its version; an unversioned one with one.
    let (mut c, _, _) = hq_call(versioned, "staff-1001");
    let mut body: Value = serde_json::from_slice(&c.body).unwrap();
    body["force"] = json!(true);
    c.body = serde_json::to_vec(&body).unwrap();
    assert_eq!(code(&send(&h, &c).await.1), "COMMAND_BODY_INVALID");
    let (mut c, _, _) = hq_call(versioned, "staff-1002");
    let mut body: Value = serde_json::from_slice(&c.body).unwrap();
    body.as_object_mut().unwrap().remove("expected_version");
    c.body = serde_json::to_vec(&body).unwrap();
    assert_eq!(code(&send(&h, &c).await.1), "COMMAND_BODY_INVALID");
    let (mut c, _, _) = hq_call(unversioned, "staff-1003");
    let mut body: Value = serde_json::from_slice(&c.body).unwrap();
    body["expected_version"] = json!(1);
    c.body = serde_json::to_vec(&body).unwrap();
    assert_eq!(code(&send(&h, &c).await.1), "COMMAND_BODY_INVALID");
    assert_eq!(
        owner.sent.lock().unwrap().len(),
        before,
        "nothing reached the owner"
    );

    // An answer outside the row (unknown status) leaves the outcome unknown.
    *owner.answer.lock().unwrap() = Some(
        json!({"status": "EXPLODED", "version": "2", "resource": sample_out(versioned.resource)}),
    );
    let (c, _, _) = hq_call(versioned, "staff-1004");
    assert_eq!(code(&send(&h, &c).await.1), "UNKNOWN_OUTCOME");
    // A resource missing a field too.
    let mut partial = sample_out(versioned.resource);
    partial
        .as_object_mut()
        .unwrap()
        .remove(versioned.resource[0].owner);
    *owner.answer.lock().unwrap() =
        Some(json!({"status": status_of(versioned), "version": "2", "resource": partial}));
    // (Another version: the unknown operation above still holds its slot.)
    let (mut c, _, _) = hq_call(versioned, "staff-1005");
    let mut body: Value = serde_json::from_slice(&c.body).unwrap();
    body["expected_version"] = json!(7);
    c.body = serde_json::to_vec(&body).unwrap();
    assert_eq!(code(&send(&h, &c).await.1), "UNKNOWN_OUTCOME");
}

#[tokio::test]
async fn reason_codes_follow_the_row() {
    let owner = Arc::new(FakeOwner::default());
    let h = start(Options {
        owners: Some(owner.clone()),
        switches_all_on: true,
        ..Default::default()
    })
    .await;
    // Kept in the bridge's record only: the owner's body has no reason field.
    let ledger = COMMANDS
        .iter()
        .find(|r| r.reason == Reason::Ledger)
        .unwrap();
    *owner.answer.lock().unwrap() = Some(json!({
        "status": status_of(ledger),
        "version": ledger.version.map(|_| json!("4")).unwrap_or(Value::Null),
        "resource": sample_out(ledger.resource),
    }));
    let (mut c, owner_body, _) = hq_call(ledger, "staff-2001");
    let mut body: Value = serde_json::from_slice(&c.body).unwrap();
    body["reason_code"] = json!("POLICY_REVIEW");
    c.body = serde_json::to_vec(&body).unwrap();
    let (status, v) = send(&h, &c).await;
    assert_eq!(status, 200, "{}: {v}", ledger.id);
    let sent = owner.sent.lock().unwrap().last().cloned().unwrap();
    assert_eq!(sent.2, owner_body, "{}", ledger.id);
    assert!(sent.2.get("reasonCode").is_none());
    // Required: refused without one, before the owner is called.
    if let Some(required) = COMMANDS.iter().find(|r| r.reason == Reason::Required) {
        let before = owner.sent.lock().unwrap().len();
        let (mut c, _, _) = hq_call(required, "staff-2002");
        let mut body: Value = serde_json::from_slice(&c.body).unwrap();
        body.as_object_mut().unwrap().remove("reason_code");
        c.body = serde_json::to_vec(&body).unwrap();
        assert_eq!(code(&send(&h, &c).await.1), "COMMAND_BODY_INVALID");
        assert_eq!(owner.sent.lock().unwrap().len(), before);
    }
}

#[tokio::test]
async fn tenant_fields_come_from_the_scope_only() {
    let owner = Arc::new(FakeOwner::default());
    let h = start(Options {
        owners: Some(owner.clone()),
        switches_all_on: true,
        ..Default::default()
    })
    .await;
    let row = COMMANDS
        .iter()
        .find(|r| r.body.iter().any(|f| f.place == Place::Tenant))
        .unwrap();
    let before = owner.sent.lock().unwrap().len();
    // HQ never names the tenant in the body.
    let (mut c, _, _) = hq_call(row, "staff-3001");
    let mut body: Value = serde_json::from_slice(&c.body).unwrap();
    body["tenantId"] = json!(ID);
    c.body = serde_json::to_vec(&body).unwrap();
    assert_eq!(code(&send(&h, &c).await.1), "COMMAND_BODY_INVALID");
    // A tenant scope that is not a Platform Access tenant id names nothing.
    let (mut c, _, _) = hq_call(row, "staff-3002");
    c.uri = c.uri.replace(TENANT_ID, TENANT);
    c.tenant_scopes = vec![TENANT];
    assert_eq!(code(&send(&h, &c).await.1), "RESOURCE_NOT_FOUND");
    assert_eq!(owner.sent.lock().unwrap().len(), before, "{}", row.id);
}

#[test]
fn every_row_is_a_served_command_with_its_schemas() {
    let caps = catalog();
    let names = admin_bridge::contract::schemas::components();
    for row in COMMANDS {
        let cap = caps.iter().find(|c| c.id == row.id).unwrap();
        assert!(cap.served, "{}", row.id);
        assert_eq!(cap.body, Some(row.body_schema), "{}", row.id);
        assert!(
            names.contains_key(row.body_schema) && names.contains_key(row.result_schema),
            "{}",
            row.id
        );
        // Path placeholders are bridge parameters or path fields of the row.
        let mut path = row.owner_path().to_string();
        for p in &cap.path_params {
            path = path.replace(&format!("{{{}}}", p.name), "v");
        }
        for f in row.body.iter().filter(|f| f.place == Place::Path) {
            path = path.replace(&format!("{{{}}}", f.hq), "v");
        }
        assert!(
            !path.contains('{'),
            "{}: unresolved placeholder in {}",
            row.id,
            row.source
        );
    }
}

#[tokio::test]
async fn owner_delivered_results_are_references_only() {
    let owner = Arc::new(FakeOwner::default());
    let h = start(Options {
        owners: Some(owner.clone()),
        switches_all_on: true,
        ..Default::default()
    })
    .await;
    let row = COMMANDS
        .iter()
        .find(|r| r.id == "partners.workspace.register-first-party")
        .unwrap();
    let mut resource = sample_out(row.resource);
    resource["token"] = json!("cfinv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    resource["claimLink"] = json!("https://console.example/claim#t");
    *owner.answer.lock().unwrap() =
        Some(json!({"status": "INVITED", "version": "1", "resource": resource}));
    let (mut c, _, _) = hq_call(row, "staff-4001");
    let mut body: Value = serde_json::from_slice(&c.body).unwrap();
    body["owner_email"] = json!("ada.owner@example.com");
    c.body = serde_json::to_vec(&body).unwrap();
    let (status, v) = send(&h, &c).await;
    assert_eq!(status, 200, "{v}");
    let text = v.to_string();
    assert!(!text.contains("cfinv_") && !text.contains("claim#") && !text.contains("ada.owner"));
    assert_eq!(v["result"]["resource"]["recipient_masked"], "a***@e***.com");
    // The address goes to the owner only: never into the ledger target.
    let sent = owner.sent.lock().unwrap().last().cloned().unwrap();
    assert_eq!(sent.2["ownerEmail"], "ada.owner@example.com");
    let key = body["operation_id"].as_str().unwrap();
    let op = h
        .store
        .operations()
        .into_iter()
        .find(|o| o.idempotency_key.to_string() == key)
        .unwrap();
    assert!(!op.target.contains("ada.owner"), "{}", op.target);

    // A "masked" value that is the address is outside the contract: never relayed.
    let mut leaked = sample_out(row.resource);
    leaked["recipientMasked"] = json!("ada.owner@example.com");
    *owner.answer.lock().unwrap() =
        Some(json!({"status": "INVITED", "version": "1", "resource": leaked}));
    let (c, _, _) = hq_call(row, "staff-4002");
    let (_, v) = send(&h, &c).await;
    assert_eq!(code(&v), "UNKNOWN_OUTCOME");
    assert!(!v.to_string().contains("ada.owner"));
}
