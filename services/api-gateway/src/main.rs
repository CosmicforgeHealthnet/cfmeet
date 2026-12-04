//! API Gateway entrypoint (composition root).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use api_gateway::{
    catalogue,
    config::{service_auth::ServiceAuthSettings, ApiGatewayConfig, LogFormat},
    http,
    identity::PlatformAccessAuthority,
    origins::{OriginIndex, PlatformAccessOriginFeed},
    quota::{DeveloperPlatformQuotas, QuotaEngine},
    request_logs::{DeveloperPlatformRequestLogs, RequestLogBuffer},
    state::AppState,
    user_tokens::{PlatformAccessUserTokenKeys, UserTokenVerifier},
};
use tracing_subscriber::EnvFilter;

/// Resolves on SIGTERM (container stop) or Ctrl-C: in-flight requests drain.
async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = interrupt => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received: draining");
}

fn fatal(what: &str, err: impl std::fmt::Display) -> ! {
    eprintln!("api-gateway: {what}: {err}");
    std::process::exit(2);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    let config = ApiGatewayConfig::from_env().unwrap_or_else(|e| fatal("configuration error", e));
    let settings = ServiceAuthSettings::from_env()
        .unwrap_or_else(|e| fatal("service authentication configuration error", e));
    config
        .quotas
        .validate_for(settings.runtime_environment)
        .unwrap_or_else(|e| fatal("configuration error", e));
    let check_only = std::env::args().any(|a| a == "--check-config");
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("api_gateway=info,warn"));
    match (check_only, config.log_format) {
        (true, _) => {}
        (false, LogFormat::Json) => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init(),
        (false, LogFormat::Pretty) => tracing_subscriber::fmt().with_env_filter(filter).init(),
    }
    let service_auth = settings
        .load(Arc::new(cf_service_auth::SystemClock))
        .unwrap_or_else(|e| fatal("service authentication configuration error", e));
    let routes = catalogue::table_for(
        config.flags.public_routing,
        config.flags.websockets,
        &config.controls,
    )
    .unwrap_or_else(|e| fatal("route catalogue error", e));
    if check_only {
        // Part VI §21 deployment preflight: configuration, key file and route catalogue
        // are valid in THIS environment; nothing is connected or served.
        println!(
            "{}",
            serde_json::json!({
                "service": "api-gateway",
                "configuration": "valid",
                "runtimeEnvironment": service_auth.signer().runtime_environment().as_str(),
                "routes": routes.len(),
                "controls": {
                    "API_GATEWAY_PUBLIC_ROUTING_ENABLED": config.flags.public_routing,
                    "API_GATEWAY_WEBSOCKETS_ENABLED": config.flags.websockets,
                    "API_GATEWAY_USER_TOKENS_ENABLED": config.flags.user_tokens,
                    "API_GATEWAY_ENVIRONMENT_ORIGINS_ENABLED": config.flags.environment_origins,
                    "API_GATEWAY_OAUTH_ENABLED": config.flags.oauth,
                    "API_GATEWAY_CENTRAL_WEBHOOKS_ENABLED": config.controls.central_webhooks,
                    "API_GATEWAY_CENTRAL_USAGE_ENABLED": config.controls.central_usage,
                    "API_GATEWAY_PARTNER_ACCOUNTS_ENABLED": config.controls.partner_accounts,
                    "API_GATEWAY_REQUEST_LOGS_ENABLED": config.flags.request_logs,
                    "API_GATEWAY_DISABLED_DOMAINS": config.controls.disabled_domains.iter().collect::<Vec<_>>(),
                },
                "quotaStoreConfigured": config.quotas.configured(),
                "quotaStoreTimeoutMs": config.quotas.redis_timeout.as_millis() as u64,
                "tokenRateLimitPerMinute": config.token_rate_limit_per_minute,
                "partnerAuthRateLimitPerMinute": config.partner_auth_rate_limit_per_minute,
                "clientAddress": config.client_address.header.as_ref().map(|h| h.as_str()).unwrap_or("peer"),
                "partnerPortalOrigins": config.partner_portal_origins,
            })
        );
        return Ok(());
    }
    tracing::info!(
        service = %service_auth.signer().issuer(),
        runtime_environment = %service_auth.signer().runtime_environment(),
        public_routing = config.flags.public_routing,
        websockets = config.flags.websockets,
        user_tokens = config.flags.user_tokens,
        environment_origins = config.flags.environment_origins,
        oauth = config.flags.oauth,
        partner_accounts = config.controls.partner_accounts,
        request_logs = config.flags.request_logs,
        routes = routes.len(),
        quotas = config.quotas.configured(),
        token_rate_limit_per_minute = config.token_rate_limit_per_minute,
        "api gateway configuration loaded"
    );
    if !config.flags.public_routing {
        tracing::warn!(
            "API_GATEWAY_PUBLIC_ROUTING_ENABLED is off: every customer path is NOT_FOUND"
        );
    }
    let authority = Arc::new(
        PlatformAccessAuthority::new(service_auth.client())
            .with_health_probe(service_auth.authority_base()),
    );
    // Platform request quotas: shared Redis counters when configured (per-instance
    // otherwise), limits and durable daily accounting from the Developer Platform.
    let mut engine = QuotaEngine::new(
        None,
        config.quotas.key_prefix.clone(),
        Arc::new(DeveloperPlatformQuotas::new(service_auth.client())),
    );
    if let Some(url) = config.quotas.redis_url() {
        let client = redis::Client::open(url)
            .unwrap_or_else(|_| fatal("configuration error", "API_GATEWAY_REDIS_URL"));
        engine = engine.with_store(client, config.quotas.redis_timeout);
    }
    let quota = Arc::new(engine);
    if config.quotas.configured() && !quota.connect_store().await {
        tracing::warn!(
            "quota store unreachable at startup: per-instance counters until it recovers"
        );
    }
    tokio::spawn(quota.clone().run_store_reconnector());
    tokio::spawn(quota.clone().run_flusher(config.quota_flush_interval));
    // ADR 0062 (flags default off): user-token signing keys and partner-website origins
    // from Platform Access, refreshed in the background (first fetch before serving).
    let user_tokens = if config.flags.user_tokens {
        let verifier = Arc::new(UserTokenVerifier::new(Arc::new(
            PlatformAccessUserTokenKeys::new(service_auth.client()),
        )));
        if !verifier.refresh().await {
            tracing::warn!("user-token signing keys unavailable at startup: user tokens are refused until they load");
        }
        tokio::spawn(verifier.clone().run_refresher());
        Some(verifier)
    } else {
        None
    };
    let origins = if config.flags.environment_origins {
        let index = Arc::new(OriginIndex::new(Arc::new(PlatformAccessOriginFeed::new(
            service_auth.client(),
        ))));
        if let Err(e) = index.sync().await {
            tracing::warn!(error = %e, "environment origins unavailable at startup: partner websites are refused until they load");
        }
        tokio::spawn(index.clone().run_poller());
        Some(index)
    } else {
        None
    };
    // ADR 0075 (flag default off): request-log batches to the Developer Platform.
    let request_logs = config.flags.request_logs.then(|| {
        let buffer = Arc::new(RequestLogBuffer::new(
            Arc::new(DeveloperPlatformRequestLogs::new(service_auth.client())),
            config.request_log_buffer,
        ));
        tokio::spawn(buffer.clone().run_flusher(Duration::from_secs(5)));
        buffer
    });
    if config.controls.partner_accounts && config.client_address.header.is_none() {
        tracing::warn!("API_GATEWAY_CLIENT_IP_HEADER is unset: the partner sign-in ceiling counts per TCP peer (behind a proxy every client shares its bucket)");
    }
    let mut state = AppState::new(authority, service_auth, routes)
        .with_flags(config.flags)
        .with_controls(config.controls.clone())
        .with_quotas(config.quotas.clone())
        .with_quota_engine(quota)
        .with_token_rate_limit(config.token_rate_limit_per_minute)
        .with_upstream_timeout(config.upstream_timeout)
        .with_max_body_bytes(config.max_body_bytes)
        .with_header_limits(config.max_header_bytes, config.max_headers)
        .with_ws_max_message_bytes(config.ws_max_message_bytes)
        .with_cors_allowed_origins(config.cors_allowed_origins.clone())
        .with_partner_portal_origins(config.partner_portal_origins.clone())
        .with_partner_auth_rate_limit(config.partner_auth_rate_limit_per_minute)
        .with_client_address_policy(config.client_address.clone());
    if let Some(buffer) = request_logs {
        state = state.with_request_logs(buffer);
    }
    if let Some(verifier) = user_tokens {
        state = state.with_user_token_verifier(verifier);
    }
    if let Some(index) = origins {
        state = state.with_origin_index(index);
    }
    let listener = tokio::net::TcpListener::bind(config.bind_address).await?;
    tracing::info!(address = %config.bind_address, "api gateway listening");
    // The TCP peer address is available to the ingress (client address of anonymous
    // Partner Portal sign-in requests when no trusted proxy header is configured).
    axum::serve(
        listener,
        http::app(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}
