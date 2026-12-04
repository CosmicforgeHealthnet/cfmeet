//! Default-deny routing: the route table refuses non-customer upstreams, internal /
//! administrative / callback patterns and foreign upstream paths at construction, and
//! the generated catalogue is in parity with the contracts (every public operation
//! resolves to exactly one route; nothing non-public resolves at all).

mod common;

use api_gateway::{
    catalogue,
    routing::{
        AuthMode, Lookup, Protocol, RouteError, RouteTable, RoutingControls, CUSTOMER_UPSTREAMS,
    },
};
use axum::http::Method;
use cf_service_auth::services;
use common::*;
use serde_json::Value;

fn one(pattern: &str, upstream: &str, upstream_path: &str) -> Result<RouteTable, RouteError> {
    let mut r = route(
        "x",
        "calling",
        Method::GET,
        pattern,
        upstream,
        &[AuthMode::PlatformCredential],
        None,
    );
    r.upstream_path = upstream_path.into();
    RouteTable::new(vec![r], true)
}

#[test]
fn construction_refuses_every_non_customer_surface() {
    for upstream in [
        services::PLATFORM_ACCESS,
        services::TELEPHONY,
        services::PRIVACY_RELAY,
        services::OPERATOR_CONSOLE,
        services::API_GATEWAY,
    ] {
        assert!(
            matches!(
                one("/v1/x", upstream, "/v1/x"),
                Err(RouteError::ForbiddenUpstream(..))
            ),
            "{upstream}"
        );
    }
    for pattern in [
        "/internal/v1/x",
        "/v1/admin/x",
        "/v1/x/admin",
        "/v1/operator/x",
        "/v1/provider-callbacks/x",
        "/v1/x/callbacks",
        "/v1/metrics",
        "/v2/x",
        "/v1/",
        "/v1/x/",
        "/v1/../x",
        "/v1/X",
    ] {
        assert!(
            matches!(
                one(pattern, services::CALLING, pattern),
                Err(RouteError::ForbiddenPattern(_))
            ),
            "{pattern}"
        );
    }
    // An upstream path must be the public pattern itself (receivers authorize their own
    // public routes) — only the Developer Platform has /internal/v1 gateway routes.
    assert!(matches!(
        one("/v1/x", services::CALLING, "/internal/v1/x"),
        Err(RouteError::ForbiddenUpstreamPath(_))
    ));
    assert!(matches!(
        one("/v1/x", services::CALLING, "/v1/y"),
        Err(RouteError::ForbiddenUpstreamPath(_))
    ));
    assert!(matches!(
        one(
            "/v1/x",
            services::DEVELOPER_PLATFORM,
            "/internal/v1/admin/x"
        ),
        Err(RouteError::ForbiddenUpstreamPath(_))
    ));
    assert!(one(
        "/v1/x",
        services::DEVELOPER_PLATFORM,
        "/internal/v1/gateway/x"
    )
    .is_ok());
    assert!(one(
        "/api/v2/x/{id}",
        services::MEETING_SERVICE,
        "/api/v2/x/{id}"
    )
    .is_ok());
    // Duplicates, missing auth and disabled WebSockets.
    let r = route(
        "a",
        "calling",
        Method::GET,
        "/v1/a",
        services::CALLING,
        &[AuthMode::PlatformCredential],
        None,
    );
    assert!(matches!(
        RouteTable::new(vec![r.clone(), r.clone()], true),
        Err(RouteError::Duplicate(_))
    ));
    let mut no_auth = r.clone();
    no_auth.auth.clear();
    assert!(matches!(
        RouteTable::new(vec![no_auth], true),
        Err(RouteError::InvalidAuth(_))
    ));
    let mut ws = r;
    ws.protocol = Protocol::WebSocket;
    assert!(matches!(
        RouteTable::new(vec![ws], false),
        Err(RouteError::WebSocketsDisabled(_))
    ));
    assert_eq!(CUSTOMER_UPSTREAMS.len(), 6);
}

#[test]
fn lookups_bind_safe_parameters_and_prefer_literals() {
    let t = RouteTable::new(test_routes(), true).unwrap();
    match t.lookup(&Method::GET, "/v1/test/items/history") {
        Lookup::Matched(m) => assert_eq!(m.definition.id, "calling.history"),
        other => panic!("{other:?}"),
    }
    match t.lookup(&Method::GET, "/v1/test/items/abc-123") {
        Lookup::Matched(m) => assert_eq!(m.upstream_path, "/v1/test/items/abc-123"),
        other => panic!("{other:?}"),
    }
    match t.lookup(&Method::GET, "/v1/developer-platform/context") {
        Lookup::Matched(m) => assert_eq!(m.upstream_path, "/internal/v1/gateway/context"),
        other => panic!("{other:?}"),
    }
    for bad in [
        "/v1/test/items/a%2Fb",
        "/v1/test/items/..",
        "/v1/test/items/%2e%2e",
        "/v1/test/items/a%00",
        "/v1/test/items/a b",
    ] {
        assert!(
            matches!(t.lookup(&Method::GET, bad), Lookup::NoRoute),
            "{bad}"
        );
    }
    assert!(
        matches!(t.lookup(&Method::DELETE, "/v1/test/items"), Lookup::MethodNotAllowed(ref m) if m == &[Method::POST])
    );
    assert!(matches!(
        t.lookup(&Method::GET, "/internal/v1/gateway/context"),
        Lookup::NoRoute
    ));
    assert!(matches!(
        t.lookup(&Method::GET, "/v1/test"),
        Lookup::NoRoute
    ));
}

#[test]
fn the_generated_catalogue_is_in_parity_with_the_contracts() {
    let manifest: Value = serde_json::from_str(catalogue::MANIFEST).unwrap();
    // ADR 0075: with the Partner Portal accounts family on, every public operation routes.
    let controls = RoutingControls {
        partner_accounts: true,
        ..RoutingControls::default()
    };
    let table = catalogue::table_for(true, true, &controls).unwrap();
    // Every classified operation of the source contracts has exactly one class, and
    // only PUBLIC_CUSTOMER operations are routable.
    let mut public = 0;
    for e in catalogue::catalogue() {
        let m = Method::from_bytes(e.method.as_bytes()).unwrap();
        let sample = e
            .path
            .split('/')
            .map(|s| if s.starts_with('{') { "abc" } else { s })
            .collect::<Vec<_>>()
            .join("/");
        let routed = matches!(table.lookup(&m, &sample), Lookup::Matched(ref r) if r.definition.pattern == e.path);
        match e.class.as_str() {
            "PUBLIC_CUSTOMER" => {
                public += 1;
                assert!(
                    routed,
                    "public operation not routable: {} {}",
                    e.method, e.path
                );
            }
            "INTERNAL_SERVICE"
            | "OPERATOR_ADMIN"
            | "PROVIDER_CALLBACK"
            | "PUBLIC_INFRASTRUCTURE"
            | "EXCLUDED" => {
                assert!(
                    !routed,
                    "{} operation routable: {} {}",
                    e.class, e.method, e.path
                );
            }
            other => panic!("unknown class {other}"),
        }
    }
    // The partner /v1/meetings aliases are the only routes without a catalogue row of
    // their own: each serves a PUBLIC_CUSTOMER /api/v2 operation (`aliasOf`).
    let routes = manifest["routes"].as_array().unwrap();
    let aliases = routes.iter().filter(|r| r.get("aliasOf").is_some()).count();
    assert_eq!(public + aliases, table.len());
    assert_eq!(public + aliases, routes.len());
    // Platform Access, Telephony and internal / admin / provider paths never appear.
    for r in table.definitions() {
        assert!(
            CUSTOMER_UPSTREAMS.contains(&r.upstream.as_str()),
            "{}",
            r.id
        );
        assert!(
            !r.pattern.contains("/internal")
                && !r.pattern.contains("admin")
                && !r.pattern.contains("provider"),
            "{}",
            r.pattern
        );
    }
    // The approved families are all present.
    for (domain, sample) in [
        ("meetings", "/api/v2/meeting-spaces"),
        ("meetings", "/v1/meetings/meeting-spaces"),
        ("calling", "/v1/calls"),
        ("privacy-relay", "/v1/privacy-relay/contexts"),
        ("messaging", "/v1/conversations"),
        ("numbering", "/v1/numbers/search"),
        ("sms", "/v1/sms/messages"),
        ("developer-platform", "/v1/organizations"),
    ] {
        assert!(
            table
                .definitions()
                .any(|d| d.domain == domain && d.pattern == sample),
            "{domain} {sample}"
        );
    }
    // Contact Vault operations stay private; numbering administration is never public.
    assert!(!table.definitions().any(|d| d.pattern.contains("/contacts")));
    // The CF Meet app's own Communications Hub is first-party direct ingress only
    // (FIRST_PARTY_COMMUNICATIONS_HUB, ADR 0061): never a partner route.
    assert!(!table
        .definitions()
        .any(|d| d.domain == "communications" || d.pattern.starts_with("/api/v2/communications")));
    assert!(!table
        .definitions()
        .any(|d| d.pattern.starts_with("/v1/admin")));
    // The three approved realtime channels are WebSocket routes.
    let ws: Vec<_> = table
        .definitions()
        .filter(|d| d.protocol == Protocol::WebSocket)
        .map(|d| d.pattern.as_str())
        .collect();
    assert_eq!(ws.len(), 3, "{ws:?}");
    for p in [
        "/api/v2/conferences/{id}/realtime",
        "/v1/calling/signaling",
        "/v1/realtime",
    ] {
        assert!(ws.contains(&p), "{p}");
    }
    // WebSockets off: REST routing still works, realtime routes are absent.
    let rest = catalogue::table_for(true, false, &controls).unwrap();
    assert_eq!(rest.len(), table.len() - 3);
}

#[test]
fn meetings_platform_routes_take_platform_credentials_with_meetings_scopes() {
    let table = catalogue::table_for(true, true, &RoutingControls::default()).unwrap();
    let find = |m: Method, p: &str| {
        table
            .definitions()
            .find(|d| d.method == m && d.pattern == p)
            .unwrap_or_else(|| panic!("{m} {p}"))
            .clone()
    };
    for (m, p, scope) in [
        (Method::POST, "/api/v2/instant-meetings", "meetings.write"),
        (Method::GET, "/api/v2/meeting-spaces", "meetings.read"),
        (Method::POST, "/api/v2/meeting-spaces", "meetings.write"),
        (
            Method::POST,
            "/api/v2/conferences/{id}/end",
            "meetings.write",
        ),
        (
            Method::GET,
            "/api/v2/conferences/{id}/participants",
            "meetings.read",
        ),
    ] {
        let d = find(m.clone(), p);
        assert!(d.auth.contains(&AuthMode::PlatformCredential), "{m} {p}");
        assert!(d.auth.contains(&AuthMode::MeetingSession), "{m} {p}");
        assert_eq!(d.required_scope.as_deref(), Some(scope), "{m} {p}");
        assert_eq!(d.upstream, services::MEETING_SERVICE);
    }
    // Human / participant-only meeting operations never take a platform credential.
    for (m, p) in [
        (Method::POST, "/api/v2/conferences/{id}/join"),
        (Method::POST, "/api/v2/conferences/{id}/media-credential"),
        (Method::GET, "/api/v2/conferences/{id}/recordings"),
    ] {
        let d = find(m.clone(), p);
        assert!(!d.auth.contains(&AuthMode::PlatformCredential), "{m} {p}");
        assert!(d.required_scope.is_none(), "{m} {p}");
        let alias = format!("/v1/meetings{}", &p["/api/v2".len()..]);
        assert!(
            !table.definitions().any(|d| d.pattern == alias),
            "{alias} must not exist"
        );
    }
}

/// Partner servers reach the machine meeting operations at `/v1/meetings/...` (the edge
/// keeps first-party `/api/v2` direct): every platform-credential `/api/v2` meetings
/// route has exactly one machine-credential alias (PLATFORM_CREDENTIAL, plus
/// OAUTH_ACCESS_TOKEN when the operation takes it) forwarded to the same upstream path,
/// and nothing else is aliased.
#[test]
fn the_partner_meetings_family_aliases_every_machine_operation_and_nothing_else() {
    let table = catalogue::table_for(true, true, &RoutingControls::default()).unwrap();
    let machine: Vec<_> = table
        .definitions()
        .filter(|d| d.domain == "meetings" && d.pattern.starts_with("/api/v2/"))
        .filter(|d| d.auth.contains(&AuthMode::PlatformCredential))
        .collect();
    assert_eq!(machine.len(), 21);
    let aliases: Vec<_> = table
        .definitions()
        .filter(|d| d.pattern.starts_with("/v1/meetings/"))
        .collect();
    assert_eq!(aliases.len(), machine.len());
    for m in &machine {
        let pattern = format!("/v1/meetings{}", &m.pattern["/api/v2".len()..]);
        let a = aliases
            .iter()
            .find(|a| a.method == m.method && a.pattern == pattern)
            .unwrap_or_else(|| panic!("{} {pattern} missing", m.method));
        // PLATFORM_CREDENTIAL, plus OAUTH_ACCESS_TOKEN when the machine operation takes it
        // (ADR 0064).
        let mut expected = vec![AuthMode::PlatformCredential];
        if m.auth.contains(&AuthMode::OauthAccessToken) {
            expected.push(AuthMode::OauthAccessToken);
        }
        assert_eq!(a.auth, expected, "{}", a.id);
        assert_eq!(a.upstream, services::MEETING_SERVICE);
        assert_eq!(a.upstream_path, m.pattern);
        assert_eq!(a.required_scope, m.required_scope);
        assert_eq!(
            a.id,
            format!("meetings.platform.{}", &m.id["meetings.".len()..])
        );
        let sample = a
            .pattern
            .replace("{id}", "c-1")
            .replace("{participantId}", "p-2")
            .replace("{invitationId}", "i-3");
        match table.lookup(&a.method, &sample) {
            Lookup::Matched(r) => {
                assert_eq!(r.definition.id, a.id);
                assert_eq!(
                    r.upstream_path,
                    m.pattern
                        .replace("{id}", "c-1")
                        .replace("{participantId}", "p-2")
                        .replace("{invitationId}", "i-3")
                );
            }
            other => panic!("{sample}: {other:?}"),
        }
    }
    // Disabling the meetings family removes the aliases with it.
    let mut c = RoutingControls::default();
    c.disabled_domains.insert("meetings".into());
    let off = catalogue::table_for(true, true, &c).unwrap();
    assert!(!off
        .definitions()
        .any(|d| d.pattern.starts_with("/v1/meetings/")));
}
