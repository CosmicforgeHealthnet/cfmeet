//! Owner events the bridge accepts (design §11). One adapter per (source service,
//! export type): the bridge quarantines an event whose producer does not match an adapter
//! (`crate::events`), and HQ rejects one whose source does not match its adapter.

use serde_json::{json, Value};

use super::model::{Owner, Privacy};

pub const EXPORT_SCHEMA: &str = "cosmicforge.product-admin-event.v1";
pub const MAX_EVENT_BYTES: u32 = 16_384;

pub struct Adapter {
    pub source: Owner,
    pub export_type: &'static str,
    pub entity_type: &'static str,
    pub classification: Privacy,
    /// The declared fields HQ maps from each feed item: (field, feed member, type).
    pub fields: &'static [Field],
}

/// One declared field: its name, the `hq.events.feed` item member it is read from, and
/// its JSON type (`format` / `pattern` where the member is narrower).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub name: &'static str,
    pub source: &'static str,
    pub kind: FieldKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// A lowercase UUID.
    Uuid,
    /// An opaque id (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`).
    Opaque,
    /// An UPPER_SNAKE state.
    State,
    /// A row version (integer ≥ 1).
    Version,
    /// An RFC 3339 UTC time.
    Time,
}

impl FieldKind {
    fn schema(self) -> Value {
        match self {
            FieldKind::Uuid => json!({"type": "string", "format": "uuid"}),
            FieldKind::Opaque => {
                json!({"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"})
            }
            FieldKind::State => {
                json!({"type": "string", "pattern": "^[A-Z][A-Z0-9_]{0,63}$"})
            }
            FieldKind::Version => json!({"type": "integer", "minimum": 1}),
            FieldKind::Time => json!({"type": "string", "format": "date-time"}),
        }
    }
}

const fn f(name: &'static str, source: &'static str, kind: FieldKind) -> Field {
    Field { name, source, kind }
}

/// The fields every event carries besides its subject id: state, version and time.
macro_rules! fields {
    ($id:literal, $kind:expr) => {
        &[
            f($id, "subject.id", $kind),
            f("state", "state", FieldKind::State),
            f("version", "version", FieldKind::Version),
            f("occurred_at", "occurred_at", FieldKind::Time),
        ]
    };
}

const CASE: &[Field] = fields!("case_id", FieldKind::Opaque);
const REPORT: &[Field] = fields!("report_id", FieldKind::Opaque);
const WORKSPACE: &[Field] = fields!("workspace_id", FieldKind::Uuid);
const APP: &[Field] = fields!("app_id", FieldKind::Uuid);
const INCIDENT: &[Field] = fields!("incident_id", FieldKind::Opaque);
const PRICE_VERSION: &[Field] = fields!("price_version_id", FieldKind::Uuid);
const ACCOUNT: &[Field] = fields!("account_id", FieldKind::Uuid);
const TICKET: &[Field] = fields!("ticket_id", FieldKind::Uuid);

const fn a(
    source: Owner,
    export_type: &'static str,
    entity_type: &'static str,
    classification: Privacy,
) -> Adapter {
    let fields: &'static [Field] = match entity_type.as_bytes() {
        b"verification_case" => CASE,
        b"abuse_report" => REPORT,
        b"partner_workspace" => WORKSPACE,
        b"app" => APP,
        b"incident" => INCIDENT,
        b"price_version" => PRICE_VERSION,
        b"partner_account" => ACCOUNT,
        b"support_ticket" => TICKET,
        _ => panic!("an adapter declares its fields"),
    };
    Adapter {
        source,
        export_type,
        entity_type,
        classification,
        fields,
    }
}

pub const ADAPTERS: &[Adapter] = &[
    a(
        Owner::DeveloperPlatform,
        "verification.case.changed.v1",
        "verification_case",
        Privacy::OperationsMinimized,
    ),
    a(
        Owner::Messaging,
        "abuse.report.changed.v1",
        "abuse_report",
        Privacy::SafetyEvidence,
    ),
    a(
        Owner::Calling,
        "abuse.report.changed.v1",
        "abuse_report",
        Privacy::SafetyEvidence,
    ),
    a(
        Owner::Communications,
        "abuse.report.changed.v1",
        "abuse_report",
        Privacy::SafetyEvidence,
    ),
    a(
        Owner::MeetingService,
        "abuse.report.changed.v1",
        "abuse_report",
        Privacy::SafetyEvidence,
    ),
    a(
        Owner::DeveloperPlatform,
        "partner.workspace.changed.v1",
        "partner_workspace",
        Privacy::OperationsMinimized,
    ),
    a(
        Owner::DeveloperPlatform,
        "app.review.changed.v1",
        "app",
        Privacy::OperationsMinimized,
    ),
    a(
        Owner::Messaging,
        "incident.changed.v1",
        "incident",
        Privacy::OperationsMinimized,
    ),
    a(
        Owner::Calling,
        "incident.changed.v1",
        "incident",
        Privacy::OperationsMinimized,
    ),
    a(
        Owner::MeetingService,
        "incident.changed.v1",
        "incident",
        Privacy::OperationsMinimized,
    ),
    a(
        Owner::DeveloperPlatform,
        "incident.changed.v1",
        "incident",
        Privacy::OperationsMinimized,
    ),
    a(
        Owner::DeveloperPlatform,
        "pricing.version.changed.v1",
        "price_version",
        Privacy::FinancialSensitive,
    ),
    // ADR 0075 (Partner Portal).
    a(
        Owner::DeveloperPlatform,
        "partner.account.changed.v1",
        "partner_account",
        Privacy::OperationsMinimized,
    ),
    a(
        Owner::DeveloperPlatform,
        "partner.ticket.changed.v1",
        "support_ticket",
        Privacy::OperationsMinimized,
    ),
];

pub fn adapters_document() -> Value {
    json!({
        "contract": "cfmeet.admin-events.v1",
        "export_schema": EXPORT_SCHEMA,
        "max_event_bytes": MAX_EVENT_BYTES,
        "status": "ACTIVE (A7): the source service posts {event_id, type, subject {kind, id}, state, version, occurred_at} to the bridge's private event listener (POST /internal/v1/hq-bridge/events, cf-service+jwt with hq-bridge-events.publish); the producer is the authenticated service; an event of a type its source does not publish here is quarantined; ids, states, versions and times only. fields: what HQ maps from each hq.events.feed item (source: the item member)",
        "exportable_classifications": ["INTERNAL", "OPERATIONS_MINIMIZED", "FINANCIAL_SENSITIVE", "SAFETY_EVIDENCE"],
        "adapters": ADAPTERS.iter().map(|a| json!({
            "source_service": a.source.as_str(),
            "export_type": a.export_type,
            "entity_type": a.entity_type,
            "classification": a.classification.as_str(),
            "fields": a.fields.iter().map(|f| {
                let mut s = f.kind.schema();
                s["source"] = json!(f.source);
                (f.name.to_string(), s)
            }).collect::<serde_json::Map<String, Value>>()
        })).collect::<Vec<_>>()
    })
}
