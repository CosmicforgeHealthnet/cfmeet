//! Internal service authentication of Messaging (Part B §11 protocol).
//!
//! | Variable | Required | Meaning |
//! |---|---|---|
//! | `CF_SERVICE_ID` | no | if set, must be `cfmeet.messaging` |
//! | `CF_RUNTIME_ENVIRONMENT` | yes | `local`, `test`, `staging` or `production` |
//! | `CF_SERVICE_AUTH_KEY_ID` | yes | `kid` of Messaging's signing key |
//! | `CF_SERVICE_AUTH_PRIVATE_KEY_FILE` | yes | PKCS#8 PEM Ed25519 private key FILE |
//! | `CF_SERVICE_TRUST_BUNDLE_FILE` | yes | Messaging's trust bundle (receiver-authoritative) |
//! | `CF_SERVICE_TOKEN_TTL_SECONDS` | no | 10–300 (default 120) |
//! | `CF_INTERNAL_HTTP_TIMEOUT_MS` | no | outbound timeout (100–30000, default 5000) |
//! | `CF_PLATFORM_ACCESS_BASE_URL` | yes (server) | Platform Access, the identity authority |
//! | `CF_SMS_GATEWAY_BASE_URL` | no | SMS Gateway (SMS Bridge transport); unset: bridges are refused |
//! | `CF_CALLING_BASE_URL` | no | Calling's platform-event ingress (customer webhooks); unset: relayed events wait PENDING |
//! | `CF_DEVELOPER_PLATFORM_BASE_URL` | with `MESSAGING_PUBLIC_EVENTS_DESTINATION` `developer-platform` / `both` | the Developer Platform's central event ingestion (`developer-event.publish`, Part VI §53) |
//! | `CF_NOTIFICATIONS_BASE_URL` | no | the Notification Service's I1 (`notifications-event.publish`, roadmap N7): the relay of `messaging_notification_publications` runs only when set; unset: nothing is sent |
//! | `CF_ORGANIZATIONS_BASE_URL` | no | the Organizations Service's membership resolution (`organization.read`, ADR 0071): ORGANIZATION events are available only when set; unset: creating one is refused (422) |
//! | `CF_ADMIN_BRIDGE_BASE_URL` | no | the HQ admin bridge's private event listener (`hq-bridge-events.publish`, ADR 0068 A7): owner events (`abuse.report.changed.v1`, `incident.changed.v1`) are stored and relayed only when set; unset: nothing is stored or sent |
//!
//! Inbound, every `/internal/v1` route requires a service token whose issuer Messaging's
//! own trust bundle grants the route's permission. The internal operations (Part V H) are
//! `messaging-application.delegate`, `messaging-meeting.sync` and
//! `messaging-organization.govern` (Meeting Service only),
//! `messaging-context-authority.apply` (Privacy Relay only) and
//! `messaging-sms-bridge.deliver` (SMS Gateway only); the service-auth REGISTRY refuses a
//! bundle granting any of them to another issuer. Outbound, Messaging calls Platform Access
//! (credential verification, principal resolution, identity context, the identity change
//! feed). There is no network-location trust, no inline key and no default key.

use std::{fmt, path::PathBuf, sync::Arc, time::Duration};

use cf_service_auth::{
    client::{InternalServiceClient, InternalTargets},
    services, KeyId, RuntimeEnvironment, ServiceId, ServiceSigningKey, ServiceTokenSigner,
    ServiceTokenVerifier, SharedClock, TokenTtl, TrustPolicy,
};

use super::ConfigError;

pub fn messaging_service_id() -> ServiceId {
    ServiceId::parse(services::MESSAGING).expect("canonical identity")
}

fn invalid(var: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::invalid(var, reason.into())
}

/// Messaging's signer, verifier and outbound client.
#[derive(Clone)]
pub struct ServiceAuthRuntime {
    signer: Arc<ServiceTokenSigner>,
    verifier: Arc<ServiceTokenVerifier>,
    client: Arc<InternalServiceClient>,
}

impl fmt::Debug for ServiceAuthRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceAuthRuntime")
            .field("issuer", self.signer.issuer())
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("signer identity {0} is not cfmeet.messaging")]
    WrongSignerIdentity(ServiceId),
    #[error("trust bundle receiver {0} is not cfmeet.messaging")]
    WrongReceiver(ServiceId),
    #[error("signer and verifier run in different runtime environments")]
    EnvironmentMismatch,
}

impl ServiceAuthRuntime {
    pub fn new(
        signer: Arc<ServiceTokenSigner>,
        verifier: Arc<ServiceTokenVerifier>,
        client: Arc<InternalServiceClient>,
    ) -> Result<Self, RuntimeError> {
        let me = messaging_service_id();
        if signer.issuer() != &me {
            return Err(RuntimeError::WrongSignerIdentity(signer.issuer().clone()));
        }
        if verifier.receiver() != &me {
            return Err(RuntimeError::WrongReceiver(verifier.receiver().clone()));
        }
        if signer.runtime_environment() != verifier.runtime_environment() {
            return Err(RuntimeError::EnvironmentMismatch);
        }
        Ok(Self {
            signer,
            verifier,
            client,
        })
    }

    pub fn signer(&self) -> &ServiceTokenSigner {
        &self.signer
    }

    /// The signer, shared (adapters that sign their own non-JSON internal requests).
    pub fn shared_signer(&self) -> Arc<ServiceTokenSigner> {
        self.signer.clone()
    }

    pub fn verifier(&self) -> &ServiceTokenVerifier {
        &self.verifier
    }

    pub fn client(&self) -> Arc<InternalServiceClient> {
        self.client.clone()
    }
}

/// Base-URL variables of the services Messaging calls.
const TARGETS: &[(&str, &str)] = &[
    ("CF_COMMUNICATIONS_BASE_URL", services::COMMUNICATIONS),
    ("CF_PLATFORM_ACCESS_BASE_URL", services::PLATFORM_ACCESS),
    // Part V H SMS Bridge: carrier transport (sms-bridge.submit).
    ("CF_SMS_GATEWAY_BASE_URL", services::SMS_GATEWAY),
    // Part V I: customer webhooks through Calling's platform-event ingress
    // (platform-event.publish).
    ("CF_CALLING_BASE_URL", services::CALLING),
    // Part VI §53: the Developer Platform's central event ingestion
    // (developer-event.publish).
    (
        "CF_DEVELOPER_PLATFORM_BASE_URL",
        services::DEVELOPER_PLATFORM,
    ),
    // Notification Service N7: I1 (`notifications-event.publish`) for the publication
    // relay; unset: the relay does not run and nothing is sent.
    ("CF_NOTIFICATIONS_BASE_URL", services::NOTIFICATIONS),
    // ADR 0068 A7: the admin bridge's event listener (`hq-bridge-events.publish`); unset:
    // owner events are neither stored nor sent.
    ("CF_ADMIN_BRIDGE_BASE_URL", services::ADMIN_BRIDGE),
    // ADR 0071 (organization events): the Organizations Service's membership resolution
    // (`organization.read`); unset: ORGANIZATION events are refused (422).
    ("CF_ORGANIZATIONS_BASE_URL", services::ORGANIZATIONS),
];

#[derive(Debug, Clone)]
pub struct ServiceAuthSettings {
    pub runtime_environment: RuntimeEnvironment,
    pub key_id: KeyId,
    pub private_key_file: PathBuf,
    pub trust_bundle_file: PathBuf,
    pub token_ttl: TokenTtl,
    pub http_timeout: Duration,
    pub targets: Vec<(ServiceId, String)>,
}

impl ServiceAuthSettings {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(&|k: &str| std::env::var(k).ok())
    }

    pub fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let value = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let required = |k: &'static str| value(k).ok_or(ConfigError::Missing { var: k });
        if value("CF_SERVICE_AUTH_PRIVATE_KEY").is_some() {
            return Err(invalid(
                "CF_SERVICE_AUTH_PRIVATE_KEY",
                "inline private keys are not accepted; mount the key as a secret file and set CF_SERVICE_AUTH_PRIVATE_KEY_FILE",
            ));
        }
        if let Some(id) = value("CF_SERVICE_ID") {
            if id != services::MESSAGING {
                return Err(invalid("CF_SERVICE_ID", "must be cfmeet.messaging"));
            }
        }
        let runtime_environment = RuntimeEnvironment::parse(&required("CF_RUNTIME_ENVIRONMENT")?)
            .map_err(|e| invalid("CF_RUNTIME_ENVIRONMENT", e.to_string()))?;
        let key_id = KeyId::parse(&required("CF_SERVICE_AUTH_KEY_ID")?)
            .map_err(|e| invalid("CF_SERVICE_AUTH_KEY_ID", e.to_string()))?;
        let private_key_file = PathBuf::from(required("CF_SERVICE_AUTH_PRIVATE_KEY_FILE")?);
        let trust_bundle_file = PathBuf::from(required("CF_SERVICE_TRUST_BUNDLE_FILE")?);
        let token_ttl = match value("CF_SERVICE_TOKEN_TTL_SECONDS") {
            None => TokenTtl::default(),
            Some(v) => v
                .parse::<u64>()
                .ok()
                .and_then(|s| TokenTtl::seconds(s).ok())
                .ok_or_else(|| {
                    invalid(
                        "CF_SERVICE_TOKEN_TTL_SECONDS",
                        "must be an integer between 10 and 300",
                    )
                })?,
        };
        let http_timeout = match value("CF_INTERNAL_HTTP_TIMEOUT_MS") {
            None => Duration::from_millis(5_000),
            Some(v) => v
                .parse::<u64>()
                .ok()
                .filter(|ms| (100..=30_000).contains(ms))
                .map(Duration::from_millis)
                .ok_or_else(|| {
                    invalid(
                        "CF_INTERNAL_HTTP_TIMEOUT_MS",
                        "must be an integer between 100 and 30000",
                    )
                })?,
        };
        let targets = TARGETS
            .iter()
            .filter_map(|(var, service)| {
                value(var).map(|url| (ServiceId::parse(service).expect("canonical"), url))
            })
            .collect();
        Ok(Self {
            runtime_environment,
            key_id,
            private_key_file,
            trust_bundle_file,
            token_ttl,
            http_timeout,
            targets,
        })
    }

    /// Whether Platform Access (required by the server) is configured.
    pub fn has_platform_access(&self) -> bool {
        self.targets
            .iter()
            .any(|(s, _)| s.as_str() == services::PLATFORM_ACCESS)
    }

    /// Loads the key and trust bundle and builds signer, verifier and client; fails closed
    /// on anything malformed.
    pub fn load(&self, clock: SharedClock) -> Result<ServiceAuthRuntime, ConfigError> {
        self.load_with_replay_guard(clock, None)
    }

    /// [`Self::load`] with a shared service-token replay guard (SEC-012) replacing the
    /// process-local default. Ignored when the guard is disabled
    /// (`SERVICE_AUTH_REPLAY_GUARD=off`).
    pub fn load_with_replay_guard(
        &self,
        clock: SharedClock,
        replay_guard: Option<Arc<dyn cf_service_auth::ReplayGuard>>,
    ) -> Result<ServiceAuthRuntime, ConfigError> {
        let me = messaging_service_id();
        let key =
            ServiceSigningKey::from_pkcs8_pem_file(self.key_id.clone(), &self.private_key_file)
                .map_err(|e| invalid("CF_SERVICE_AUTH_PRIVATE_KEY_FILE", e.to_string()))?;
        let policy = TrustPolicy::from_file(&self.trust_bundle_file, &me, self.runtime_environment)
            .map_err(|e| invalid("CF_SERVICE_TRUST_BUNDLE_FILE", e.to_string()))?;
        let signer = Arc::new(ServiceTokenSigner::new(
            me,
            self.runtime_environment,
            key,
            self.token_ttl,
            clock.clone(),
        ));
        let mut verifier = ServiceTokenVerifier::new(policy, clock);
        if let Some(guard) = replay_guard.filter(|_| verifier.has_replay_guard()) {
            verifier = verifier.with_replay_guard(guard);
        }
        let verifier = Arc::new(verifier);
        let mut targets = InternalTargets::new(self.runtime_environment);
        for (service, url) in &self.targets {
            targets
                .insert(service.clone(), url)
                .map_err(|e| invalid("CF_*_BASE_URL", e.to_string()))?;
        }
        let client = Arc::new(
            InternalServiceClient::new(signer.clone(), targets, self.http_timeout)
                .map_err(|e| invalid("CF_INTERNAL_HTTP_TIMEOUT_MS", e.to_string()))?,
        );
        ServiceAuthRuntime::new(signer, verifier, client)
            .map_err(|e| invalid("CF_SERVICE_ID", e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    const BASE: &[(&str, &str)] = &[
        ("CF_RUNTIME_ENVIRONMENT", "staging"),
        ("CF_SERVICE_AUTH_KEY_ID", "messaging-staging-1"),
        (
            "CF_SERVICE_AUTH_PRIVATE_KEY_FILE",
            "/run/secrets/messaging.pem",
        ),
        ("CF_SERVICE_TRUST_BUNDLE_FILE", "/etc/cfmeet/trust.json"),
    ];

    #[test]
    fn every_identity_input_is_required_and_inline_keys_or_foreign_ids_are_refused() {
        let settings = ServiceAuthSettings::from_lookup(&lookup(BASE)).unwrap();
        assert!(!settings.has_platform_access());
        for missing in BASE.iter().map(|(k, _)| *k) {
            let pairs: Vec<_> = BASE
                .iter()
                .filter(|(k, _)| *k != missing)
                .copied()
                .collect();
            assert!(
                ServiceAuthSettings::from_lookup(&lookup(&pairs)).is_err(),
                "{missing}"
            );
        }
        for (var, value) in [
            ("CF_SERVICE_ID", "cfmeet.calling"),
            ("CF_SERVICE_AUTH_PRIVATE_KEY", "inline"),
            ("CF_SERVICE_TOKEN_TTL_SECONDS", "301"),
            ("CF_INTERNAL_HTTP_TIMEOUT_MS", "5"),
        ] {
            let mut pairs = BASE.to_vec();
            pairs.push((var, value));
            assert!(
                ServiceAuthSettings::from_lookup(&lookup(&pairs)).is_err(),
                "{var}"
            );
        }
        let mut with_pa = BASE.to_vec();
        with_pa.push((
            "CF_PLATFORM_ACCESS_BASE_URL",
            "https://platform-access.internal",
        ));
        assert!(ServiceAuthSettings::from_lookup(&lookup(&with_pa))
            .unwrap()
            .has_platform_access());
    }
}
