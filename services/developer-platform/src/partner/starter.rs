//! Sign-up provisioning (ADR 0075, automation 1): a new partner gets a workspace named
//! after the company, a project, a SANDBOX environment, a service account and a SANDBOX
//! key (its secret returned once, in the sign-up answer), through the same control
//! operations the console uses, acting as the new partner. Best effort: the account is
//! already committed; whatever fails leaves `status: PARTIAL` and the partner finishes
//! in the portal.

use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    control::{credentials, organizations, projects, service_accounts, Caller, Principal},
    domain::context::{current_context, RequestContext},
    session::HumanUser,
    state::AppState,
};

fn id_of(v: &Value) -> Option<Uuid> {
    v.get("id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
}

/// Provisions the starter resources; never fails the sign-up.
pub async fn provision(state: &AppState, human: &HumanUser, company: &str) -> Value {
    let caller = Caller {
        principal: Principal::Human(human.clone()),
        request: current_context().unwrap_or_else(RequestContext::generate),
    };
    let mut out = json!({
        "organizationId": null, "projectId": null, "environmentId": null,
        "credential": null, "status": "PARTIAL",
    });
    let workspace_name: String = company.chars().take(120).collect();
    let Ok((_, org)) = organizations::create(
        state,
        &caller,
        organizations::CreateOrganization {
            display_name: workspace_name,
            support_email: None,
        },
    )
    .await
    else {
        tracing::warn!("partner sign-up: starter workspace not created");
        return out;
    };
    let Some(org_id) = id_of(&org) else {
        return out;
    };
    out["organizationId"] = json!(org_id);
    let Ok((_, project)) = projects::create(
        state,
        &caller,
        org_id,
        projects::CreateProject {
            display_name: "My first project".into(),
            description: None,
            support_email: None,
            labels: None,
        },
    )
    .await
    else {
        return out;
    };
    let Some(project_id) = id_of(&project) else {
        return out;
    };
    out["projectId"] = json!(project_id);
    let Ok((_, env)) = projects::create_environment(
        state,
        &caller,
        project_id,
        projects::CreateEnvironment {
            kind: "SANDBOX".into(),
            display_name: Some("Sandbox".into()),
        },
    )
    .await
    else {
        return out;
    };
    let Some(env_id) = id_of(&env) else {
        return out;
    };
    out["environmentId"] = json!(env_id);
    let Ok((_, sa)) = service_accounts::create(
        state,
        &caller,
        env_id,
        service_accounts::CreateServiceAccount {
            name: "backend".into(),
            description: Some("Created at sign-up".into()),
        },
    )
    .await
    else {
        return out;
    };
    let Some(sa_id) = id_of(&sa) else {
        return out;
    };
    let Ok((_, credential)) = credentials::create(
        state,
        &caller,
        env_id,
        sa_id,
        credentials::CreateCredential {
            scopes: vec![],
            label: Some("Starter sandbox key".into()),
            expires_at: None,
        },
    )
    .await
    else {
        return out;
    };
    out["credential"] = credential;
    out["status"] = json!("READY");
    out
}
