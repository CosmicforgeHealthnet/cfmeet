//! ADR 0075 P5 — enterprise sign-in and security through the REAL router (CI: real
//! PostgreSQL): authenticator-app enrollment, MFA at sign-in (TOTP, recovery codes, step
//! replay, attempts), OIDC single sign-on against a mock identity provider on 127.0.0.1
//! (discovery, token endpoint, ID-token claim failures), domain verification by HTTPS file,
//! the workspace security policy (require MFA / SSO, address ranges, owner exemption) and
//! the flag off.

mod common;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};

use async_trait::async_trait;
use axum::{
    extract::Path,
    http::{HeaderMap, Method, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cf_notification_client::{
    seal::{generate_keypair, open, OpeningKey},
    Envelope, SealingKey,
};
use common::*;
use developer_platform::{
    notification_publications::{IngestResult, NotificationEventSink, PublishFailure},
    partner::{
        emails,
        mfa::{base32_decode, step_of, totp_at},
        sso, PartnerAccounts,
    },
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

// ---------------------------------------------------------------- mock identity provider

#[derive(Default)]
struct Idp {
    /// code → ID-token claims the token endpoint answers.
    codes: HashMap<String, Value>,
    /// code → the form the token endpoint received.
    received: HashMap<String, HashMap<String, String>>,
    /// domain → verification file content.
    files: HashMap<String, String>,
}

fn idp() -> &'static Mutex<Idp> {
    static IDP: OnceLock<Mutex<Idp>> = OnceLock::new();
    IDP.get_or_init(|| Mutex::new(Idp::default()))
}

fn decode_form(body: &str) -> HashMap<String, String> {
    fn dec(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'+' => out.push(b' '),
                b'%' if i + 2 < b.len() => {
                    out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                    i += 2;
                }
                c => out.push(c),
            }
            i += 1;
        }
        String::from_utf8(out).unwrap()
    }
    body.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (dec(k), dec(v)))
        .collect()
}

/// The mock IdP's port (one server for the whole test binary, on its own thread).
fn idp_port() -> u16 {
    static PORT: OnceLock<u16> = OnceLock::new();
    *PORT.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let app = Router::new()
                    .route(
                        "/t/:name/.well-known/openid-configuration",
                        get(move |Path(name): Path<String>| async move {
                            if name.starts_with("missing") {
                                return StatusCode::NOT_FOUND.into_response();
                            }
                            let base = format!("http://127.0.0.1:{port}/t/{name}");
                            axum::Json(json!({
                                "issuer": base,
                                "authorization_endpoint": format!("{base}/authorize"),
                                "token_endpoint": format!("{base}/token"),
                            }))
                            .into_response()
                        }),
                    )
                    .route(
                        "/t/:name/token",
                        post(|body: String| async move {
                            let form = decode_form(&body);
                            let code = form.get("code").cloned().unwrap_or_default();
                            let mut idp = idp().lock().unwrap();
                            idp.received.insert(code.clone(), form);
                            match idp.codes.remove(&code) {
                                Some(claims) => axum::Json(json!({
                                    "access_token": "at", "token_type": "Bearer",
                                    "id_token": id_token(&claims),
                                }))
                                .into_response(),
                                None => (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(json!({ "error": "invalid_grant" })),
                                )
                                    .into_response(),
                            }
                        }),
                    )
                    .route(
                        "/files/:domain/.well-known/cfmeet-partner-verification.txt",
                        get(|Path(domain): Path<String>| async move {
                            match idp().lock().unwrap().files.get(&domain) {
                                Some(c) => c.clone().into_response(),
                                None => StatusCode::NOT_FOUND.into_response(),
                            }
                        }),
                    );
                tx.send(port).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        let port = rx.recv().unwrap();
        sso::allow_insecure_loopback_for_tests(&format!("http://127.0.0.1:{port}/files"));
        port
    })
}

fn id_token(claims: &Value) -> String {
    format!(
        "{}.{}.not-checked",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

fn query_param(url: &str, key: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    decode_form(q)
        .remove(key)
        .unwrap_or_else(|| panic!("{key} in {url}"))
}

// ---------------------------------------------------------------- portal harness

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
    /// A fresh email domain of this test.
    domain: String,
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
            domain: format!(
                "p{}.example.com",
                &Uuid::new_v4().simple().to_string()[..12]
            ),
        })
    }

    fn email(&self, local: &str) -> String {
        format!("{local}@{}", self.domain)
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

    async fn code_for(&self, email: &str) -> (String, String) {
        // Clear the 30 s resend window of earlier codes.
        self.c
            .count("WITH u AS (UPDATE devplat_partner_challenges SET created_at = created_at - interval '1 minute' RETURNING 1) SELECT count(*) FROM u")
            .await;
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/email-codes",
                Some(json!({ "email": email })),
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.json);
        let challenge = r.json["challengeId"].as_str().unwrap().to_string();
        emails::relay_due(&self.c.db.conn, self.sink.as_ref(), chrono::Utc::now())
            .await
            .unwrap();
        let seen = self.sink.seen.lock().unwrap();
        let v = seen
            .iter()
            .rev()
            .find(|e| {
                e["eventType"] == emails::SIGN_IN_CODE
                    && e["data"]["challengeId"] == challenge.as_str()
            })
            .expect("a code email")
            .clone();
        let env: Envelope = serde_json::from_value(v).unwrap();
        let plain = open(
            &self.keys.opening,
            &env.producer,
            &env.event_id,
            &env.event_type,
            env.sealed.as_ref().unwrap(),
        )
        .unwrap();
        (challenge, plain.code.clone().unwrap())
    }

    async fn verify(&self, email: &str) -> Response {
        let (challenge, code) = self.code_for(email).await;
        self.anon(
            Method::POST,
            "/v1/partner-auth/email-codes/verify",
            Some(json!({ "challengeId": challenge, "code": code })),
        )
        .await
    }

    async fn complete_sign_up(&self, sign_up_token: &Value) -> Value {
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/sign-up",
                Some(json!({
                    "signUpToken": sign_up_token, "displayName": "Ada Lovelace",
                    "companyName": "Acme", "acceptTerms": true,
                })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
        r.json
    }

    /// Signs a partner up; (access token, starter organization id).
    async fn sign_up(&self, email: &str) -> (String, String) {
        let r = self.verify(email).await;
        assert_eq!(r.json["outcome"], "PROFILE_REQUIRED", "{:?}", r.json);
        let up = self.complete_sign_up(&r.json["signUpToken"]).await;
        (
            token(&up),
            up["starter"]["organizationId"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    }

    async fn get(&self, access: &str, path: &str) -> Response {
        self.c.req(As::User(access), Method::GET, path, None).await
    }

    async fn send(&self, access: &str, method: Method, path: &str, body: Value) -> Response {
        self.c.req(As::User(access), method, path, Some(body)).await
    }

    /// Enrolls and confirms TOTP; (secret, recovery codes, confirmed step).
    async fn enable_totp(&self, access: &str) -> (Vec<u8>, Vec<String>, i64) {
        let r = self
            .send(
                access,
                Method::POST,
                "/v1/partner-account/mfa/totp",
                json!({}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        let secret = base32_decode(r.json["secret"].as_str().unwrap()).unwrap();
        let step = step_of(chrono::Utc::now());
        let r = self
            .send(
                access,
                Method::POST,
                "/v1/partner-account/mfa/totp/confirm",
                json!({ "code": totp_at(&secret, step) }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        let codes = r.json["recoveryCodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        (secret, codes, step)
    }

    async fn mfa_verify(&self, mfa_token: &Value, code: &str) -> Response {
        self.anon(
            Method::POST,
            "/v1/partner-auth/mfa/verify",
            Some(json!({ "mfaToken": mfa_token, "code": code })),
        )
        .await
    }

    /// An SSO connection to the mock IdP (issuer `…/t/{name}`) with this test's domain
    /// verified.
    async fn connect_sso(&self, access: &str, org: &str) -> String {
        let name = format!("idp{}", &Uuid::new_v4().simple().to_string()[..10]);
        let issuer = format!("http://127.0.0.1:{}/t/{name}", idp_port());
        let r = self
            .send(
                access,
                Method::PUT,
                &format!("/v1/organizations/{org}/sso"),
                json!({ "issuer": issuer, "clientId": "cid", "clientSecret": "shh-very-secret", "enabled": true }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        let r = self
            .send(
                access,
                Method::POST,
                &format!("/v1/organizations/{org}/sso/domains"),
                json!({ "domain": self.domain }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.json);
        let content = r.json["verification"]["content"]
            .as_str()
            .unwrap()
            .to_string();
        idp()
            .lock()
            .unwrap()
            .files
            .insert(self.domain.clone(), format!("{content}\n"));
        let r = self
            .send(
                access,
                Method::POST,
                &format!("/v1/organizations/{org}/sso/domains/{}/verify", self.domain),
                json!({}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        assert_eq!(r.json["status"], "VERIFIED");
        issuer
    }

    /// Starts SSO for `email`; (state, nonce, code challenge).
    async fn sso_start(&self, email: &str) -> (String, String, String) {
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/sso/start",
                Some(json!({ "email": email })),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
        let url = r.json["authorizationUrl"].as_str().unwrap();
        assert_eq!(query_param(url, "code_challenge_method"), "S256");
        assert_eq!(query_param(url, "client_id"), "cid");
        assert_eq!(
            query_param(url, "redirect_uri"),
            "https://console.cfmeet.com/sso/callback"
        );
        (
            query_param(url, "state"),
            query_param(url, "nonce"),
            query_param(url, "code_challenge"),
        )
    }

    /// A full SSO round trip with `claims` adjusted by `tweak`.
    async fn sso_round_trip(
        &self,
        issuer: &str,
        email: &str,
        tweak: impl FnOnce(&mut Value),
    ) -> (Response, String) {
        let (state, nonce, challenge) = self.sso_start(email).await;
        let code = format!("code-{}", Uuid::new_v4().simple());
        let mut claims = json!({
            "iss": issuer, "aud": "cid", "sub": "u-1",
            "exp": chrono::Utc::now().timestamp() + 300, "iat": chrono::Utc::now().timestamp(),
            "nonce": nonce, "email": email, "email_verified": true,
        });
        tweak(&mut claims);
        idp().lock().unwrap().codes.insert(code.clone(), claims);
        let r = self
            .anon(
                Method::POST,
                "/v1/partner-auth/sso/complete",
                Some(json!({ "state": state, "code": code })),
            )
            .await;
        // The token endpoint got the client secret and the PKCE verifier.
        if let Some(form) = idp().lock().unwrap().received.get(&code) {
            assert_eq!(form["client_secret"], "shh-very-secret");
            assert_eq!(form["grant_type"], "authorization_code");
            assert_eq!(
                URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes())),
                challenge
            );
        }
        (r, state)
    }
}

/// A change to the ID-token claims of a round trip.
type Tweak = Box<dyn FnOnce(&mut Value)>;

fn token(v: &Value) -> String {
    v["session"]["accessToken"].as_str().unwrap().to_string()
}

// ---------------------------------------------------------------- MFA

#[tokio::test]
async fn totp_is_enrolled_confirmed_and_turned_off() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let email = p.email("ada");
    let (access, _) = p.sign_up(&email).await;
    let r = p.get(&access, "/v1/partner-account/mfa").await;
    assert_eq!(
        r.json,
        json!({ "totpEnabled": false, "recoveryCodesRemaining": 0 })
    );
    let r = p
        .send(
            &access,
            Method::POST,
            "/v1/partner-account/mfa/totp",
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    let url = r.json["otpauthUrl"].as_str().unwrap();
    let want = format!(
        "otpauth://totp/CF%20Meet%20Partner%20Portal:{}?secret={}&issuer=CF%20Meet%20Partner%20Portal",
        email.replace('@', "%40"),
        r.json["secret"].as_str().unwrap()
    );
    assert!(url.starts_with(&want), "{url}");
    // A new enrollment replaces the pending one: the old secret no longer confirms.
    let old = base32_decode(r.json["secret"].as_str().unwrap()).unwrap();
    let r = p
        .send(
            &access,
            Method::POST,
            "/v1/partner-account/mfa/totp",
            json!({}),
        )
        .await;
    let secret = base32_decode(r.json["secret"].as_str().unwrap()).unwrap();
    assert_ne!(old, secret);
    let now = step_of(chrono::Utc::now());
    if totp_at(&old, now) != totp_at(&secret, now) {
        let r = p
            .send(
                &access,
                Method::POST,
                "/v1/partner-account/mfa/totp/confirm",
                json!({ "code": totp_at(&old, now) }),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.json);
        assert_eq!(r.json["error"]["code"], "CODE_INVALID");
    }
    let r = p
        .send(
            &access,
            Method::POST,
            "/v1/partner-account/mfa/totp/confirm",
            json!({ "code": totp_at(&secret, now) }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let codes = r.json["recoveryCodes"].as_array().unwrap();
    assert_eq!(codes.len(), 10);
    for c in codes {
        let c = c.as_str().unwrap();
        assert_eq!(c.len(), 9);
        assert_eq!(&c[4..5], "-");
    }
    // Nothing readable is stored.
    let first = codes[0].as_str().unwrap().replace('-', "");
    assert_eq!(
        p.c.count(&format!(
            "SELECT count(*) FROM devplat_partner_recovery_codes WHERE code_digest LIKE '%{first}%'"
        ))
        .await,
        0
    );
    let r = p.get(&access, "/v1/partner-account/mfa").await;
    assert_eq!(
        r.json,
        json!({ "totpEnabled": true, "recoveryCodesRemaining": 10 })
    );
    // While confirmed, no new enrollment.
    let r = p
        .send(
            &access,
            Method::POST,
            "/v1/partner-account/mfa/totp",
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    // Turning it off needs a valid code.
    let r = p
        .send(
            &access,
            Method::DELETE,
            "/v1/partner-account/mfa/totp",
            json!({ "code": "zzzz-zzzz" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = p
        .send(
            &access,
            Method::DELETE,
            "/v1/partner-account/mfa/totp",
            json!({ "code": codes[3] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.json);
    let r = p.get(&access, "/v1/partner-account/mfa").await;
    assert_eq!(r.json["totpEnabled"], false);
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_security_events WHERE event_type IN ('MFA_ENABLED', 'MFA_DISABLED')")
            .await,
        2
    );
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_recovery_codes")
            .await,
        0
    );
}

#[tokio::test]
async fn sign_in_with_totp_needs_the_second_step() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let email = p.email("ada");
    let (access, _) = p.sign_up(&email).await;
    let (secret, recovery, step) = p.enable_totp(&access).await;
    let sessions =
        p.c.count("SELECT count(*) FROM devplat_partner_sessions")
            .await;
    // The email code alone no longer signs in.
    let r = p.verify(&email).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["outcome"], "MFA_REQUIRED");
    assert!(r.json.get("session").is_none());
    let mfa = r.json["mfaToken"].clone();
    assert!(mfa.as_str().unwrap().starts_with("cfpmf_"));
    assert!(r.json["mfaTokenExpiresAt"].is_string());
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_sessions")
            .await,
        sessions
    );
    // The code of the step already used at confirmation is refused (no replay).
    let r = p.mfa_verify(&mfa, &totp_at(&secret, step)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.json);
    assert_eq!(r.json["error"]["code"], "CODE_INVALID");
    // The next step is accepted.
    let r = p.mfa_verify(&mfa, &totp_at(&secret, step + 1)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["outcome"], "SIGNED_IN");
    let fresh = token(&r.json);
    assert_eq!(
        p.get(&fresh, "/v1/partner-account").await.status,
        StatusCode::OK
    );
    // The token is single use.
    let r = p.mfa_verify(&mfa, &totp_at(&secret, step + 1)).await;
    assert_eq!(r.status, StatusCode::GONE);
    // Five wrong answers spend the token.
    let r = p.verify(&email).await;
    let mfa = r.json["mfaToken"].clone();
    for i in 0..5 {
        let r = p.mfa_verify(&mfa, "zzzz-zzzz").await;
        let want = if i < 4 {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::GONE
        };
        assert_eq!(r.status, want, "attempt {i}: {:?}", r.json);
    }
    let r = p.mfa_verify(&mfa, &recovery[0]).await;
    assert_eq!(r.status, StatusCode::GONE);
    // A recovery code signs in once.
    let r = p.verify(&email).await;
    let r = p
        .mfa_verify(&r.json["mfaToken"], &recovery[0].to_uppercase())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["outcome"], "SIGNED_IN");
    let r = p.get(&access, "/v1/partner-account/mfa").await;
    assert_eq!(r.json["recoveryCodesRemaining"], 9);
    let r = p.verify(&email).await;
    let r = p.mfa_verify(&r.json["mfaToken"], &recovery[0]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Malformed tokens.
    let r = p.mfa_verify(&json!("cfpmf_nope"), "123456").await;
    assert_eq!(r.status, StatusCode::GONE);
}

// ---------------------------------------------------------------- SSO

#[tokio::test]
async fn sso_signs_in_existing_and_new_partners_through_the_identity_provider() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let email = p.email("ada");
    let (access, org) = p.sign_up(&email).await;
    // Not configured yet.
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/sso/start",
            Some(json!({ "email": email })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json["error"]["code"], "SSO_NOT_CONFIGURED");
    let r = p
        .get(&access, &format!("/v1/organizations/{org}/sso"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["configured"], false);
    assert_eq!(
        r.json["redirectUri"],
        "https://console.cfmeet.com/sso/callback"
    );
    // The issuer is validated: https only, and its discovery document must answer.
    let r = p
        .send(
            &access,
            Method::PUT,
            &format!("/v1/organizations/{org}/sso"),
            json!({ "issuer": "http://idp.example.com", "clientId": "cid", "clientSecret": "s", "enabled": true }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = p
        .send(
            &access,
            Method::PUT,
            &format!("/v1/organizations/{org}/sso"),
            json!({ "issuer": format!("http://127.0.0.1:{}/t/missing1", idp_port()), "clientId": "cid",
                    "clientSecret": "s", "enabled": true }),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.json);
    assert_eq!(r.json["error"]["code"], "SSO_DISCOVERY_FAILED");
    // A domain is verified only once its file holds the token.
    let r = p
        .send(
            &access,
            Method::POST,
            &format!("/v1/organizations/{org}/sso/domains"),
            json!({ "domain": "other.example.org" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.json["status"], "PENDING");
    assert_eq!(
        r.json["verification"]["url"],
        "https://other.example.org/.well-known/cfmeet-partner-verification.txt"
    );
    let r = p
        .send(
            &access,
            Method::POST,
            &format!("/v1/organizations/{org}/sso/domains/other.example.org/verify"),
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(r.json["error"]["code"], "DOMAIN_VERIFICATION_FAILED");
    let r =
        p.c.req(
            As::User(&access),
            Method::DELETE,
            &format!("/v1/organizations/{org}/sso/domains/other.example.org"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    let issuer = p.connect_sso(&access, &org).await;
    let r = p
        .get(&access, &format!("/v1/organizations/{org}/sso"))
        .await;
    assert_eq!(r.json["configured"], true);
    assert_eq!(r.json["clientSecretSet"], true);
    assert_eq!(r.json["issuer"], issuer.as_str());
    assert!(!r.json.to_string().contains("shh-very-secret"));
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_sso_connections WHERE position('shh' in encode(client_secret_ct, 'escape')) > 0")
            .await,
        0
    );
    let r = p
        .get(&access, &format!("/v1/organizations/{org}/sso/domains"))
        .await;
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);

    // The existing partner signs in with SSO.
    let (r, state) = p.sso_round_trip(&issuer, &email, |_| {}).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["outcome"], "SIGNED_IN");
    let sso_access = token(&r.json);
    assert_eq!(
        p.get(&sso_access, "/v1/partner-account").await.status,
        StatusCode::OK
    );
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_sessions WHERE auth_method = 'SSO'")
            .await,
        1
    );
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_security_events WHERE event_type = 'SSO_SIGNED_IN'").await,
        1
    );
    // The state is single use.
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/sso/complete",
            Some(json!({ "state": state, "code": "x" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json["error"]["code"], "SSO_FAILED");

    // A new person of the domain signs up after SSO; the session is an SSO one.
    let bob = p.email("bob");
    let (r, _) = p.sso_round_trip(&issuer, &bob, |_| {}).await;
    assert_eq!(r.json["outcome"], "PROFILE_REQUIRED", "{:?}", r.json);
    assert_eq!(r.json["email"], bob.as_str());
    p.complete_sign_up(&r.json["signUpToken"]).await;
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_sessions WHERE auth_method = 'SSO'")
            .await,
        2
    );

    // With TOTP, SSO also asks for the second step.
    let (secret, _, step) = p.enable_totp(&sso_access).await;
    let (r, _) = p.sso_round_trip(&issuer, &email, |_| {}).await;
    assert_eq!(r.json["outcome"], "MFA_REQUIRED", "{:?}", r.json);
    let r = p
        .mfa_verify(&r.json["mfaToken"], &totp_at(&secret, step + 1))
        .await;
    assert_eq!(r.json["outcome"], "SIGNED_IN", "{:?}", r.json);
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_sessions WHERE auth_method = 'SSO'")
            .await,
        3
    );
}

#[tokio::test]
async fn sso_refuses_bad_id_tokens() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let email = p.email("ada");
    let (access, org) = p.sign_up(&email).await;
    let issuer = p.connect_sso(&access, &org).await;
    let other = format!("{}x", issuer);
    let cases: Vec<(&str, Tweak)> = vec![
        (
            "nonce",
            Box::new(|c: &mut Value| c["nonce"] = json!("another")),
        ),
        (
            "aud",
            Box::new(|c: &mut Value| c["aud"] = json!(["someone-else"])),
        ),
        (
            "iss",
            Box::new(move |c: &mut Value| c["iss"] = json!(other)),
        ),
        (
            "email_verified",
            Box::new(|c: &mut Value| c["email_verified"] = json!(false)),
        ),
        (
            "exp",
            Box::new(|c: &mut Value| c["exp"] = json!(chrono::Utc::now().timestamp() - 5)),
        ),
        (
            "email domain",
            Box::new(|c: &mut Value| c["email"] = json!("ada@elsewhere.example.net")),
        ),
        (
            "no email",
            Box::new(|c: &mut Value| c["email"] = Value::Null),
        ),
    ];
    for (what, tweak) in cases {
        let (r, _) = p.sso_round_trip(&issuer, &email, tweak).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{what}: {:?}", r.json);
        assert_eq!(r.json["error"]["code"], "SSO_FAILED", "{what}");
    }
    // An unknown code (the IdP refuses it).
    let (state, _, _) = p.sso_start(&email).await;
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/sso/complete",
            Some(json!({ "state": state, "code": "unknown" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        p.c.count("SELECT count(*) FROM devplat_partner_sessions WHERE auth_method = 'SSO'")
            .await,
        0
    );
    // A disabled connection: no SSO.
    let r = p
        .send(
            &access,
            Method::PUT,
            &format!("/v1/organizations/{org}/sso"),
            json!({ "issuer": issuer, "clientId": "cid", "enabled": false }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["version"], 2);
    let r = p
        .anon(
            Method::POST,
            "/v1/partner-auth/sso/start",
            Some(json!({ "email": email })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_verified_domain_belongs_to_one_workspace() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let (access, org) = p.sign_up(&p.email("ada")).await;
    p.connect_sso(&access, &org).await;
    // Another partner's workspace cannot verify the same domain.
    let (other, other_org) = p.sign_up("eve@elsewhere.example.net").await;
    let r = p
        .send(
            &other,
            Method::POST,
            &format!("/v1/organizations/{other_org}/sso/domains"),
            json!({ "domain": p.domain }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.json);
    assert_eq!(r.json["error"]["code"], "DOMAIN_CLAIMED");
    // And cannot see or change the first workspace's settings.
    let r = p.get(&other, &format!("/v1/organizations/{org}/sso")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = p
        .get(&other, &format!("/v1/organizations/{org}/security-policy"))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------- policy

#[tokio::test]
async fn require_mfa_blocks_members_without_totp_but_never_the_owners_policy_routes() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let (access, org) = p.sign_up(&p.email("ada")).await;
    let members = format!("/v1/organizations/{org}/members");
    let policy = format!("/v1/organizations/{org}/security-policy");
    let r = p.get(&access, &policy).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.json,
        json!({ "requireSso": false, "requireMfa": false, "allowedIpRanges": [], "version": 0, "updatedAt": null })
    );
    // Validation.
    let many: Vec<String> = (0..21).map(|i| format!("10.0.{i}.0/24")).collect();
    for bad in [json!(many), json!(["10.0.0.0/33"]), json!(["nope"])] {
        let r = p
            .send(
                &access,
                Method::PUT,
                &policy,
                json!({ "requireSso": false, "requireMfa": false, "allowedIpRanges": bad }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let r = p
        .send(
            &access,
            Method::PUT,
            &policy,
            json!({ "requireSso": false, "requireMfa": true, "version": 0 }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(r.json["version"], 1);
    let r = p
        .send(
            &access,
            Method::PUT,
            &policy,
            json!({ "requireSso": false, "requireMfa": true, "version": 0 }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    // The owner without TOTP: console access to the workspace is refused …
    let r = p.get(&access, &members).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json);
    assert_eq!(r.json["error"]["code"], "MFA_SETUP_REQUIRED");
    // … but the policy and SSO settings and the account's own MFA stay reachable.
    assert_eq!(p.get(&access, &policy).await.status, StatusCode::OK);
    assert_eq!(
        p.get(&access, &format!("/v1/organizations/{org}/sso"))
            .await
            .status,
        StatusCode::OK
    );
    p.enable_totp(&access).await;
    assert_eq!(p.get(&access, &members).await.status, StatusCode::OK);
    // Address ranges: requests from elsewhere (or without a forwarded address) are refused.
    let r = p
        .send(
            &access,
            Method::PUT,
            &policy,
            json!({ "requireSso": false, "requireMfa": false, "allowedIpRanges": ["203.0.113.7/24", "2001:db8::/32"] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    assert_eq!(
        r.json["allowedIpRanges"],
        json!(["203.0.113.0/24", "2001:db8::/32"])
    );
    let r =
        p.c.req_with(
            As::User(&access),
            Method::GET,
            &members,
            None,
            &[("x-forwarded-for", "198.51.100.1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json);
    assert_eq!(r.json["error"]["code"], "IP_NOT_ALLOWED");
    assert_eq!(
        p.get(&access, &members).await.json["error"]["code"],
        "IP_NOT_ALLOWED"
    );
    // The owner can always read and lift the policy.
    assert_eq!(p.get(&access, &policy).await.status, StatusCode::OK);
    let r = p
        .send(
            &access,
            Method::PUT,
            &policy,
            json!({ "requireSso": false, "requireMfa": false, "allowedIpRanges": [] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(p.get(&access, &members).await.status, StatusCode::OK);
}

#[tokio::test]
async fn require_sso_refuses_email_sessions_of_the_claimed_domain() {
    let Some(p) = Portal::new().await else {
        return;
    };
    let email = p.email("ada");
    let (access, org) = p.sign_up(&email).await;
    let issuer = p.connect_sso(&access, &org).await;
    let members = format!("/v1/organizations/{org}/members");
    let policy = format!("/v1/organizations/{org}/security-policy");
    let r = p
        .send(
            &access,
            Method::PUT,
            &policy,
            json!({ "requireSso": true, "requireMfa": false }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json);
    let r = p.get(&access, &members).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json);
    assert_eq!(r.json["error"]["code"], "SSO_REQUIRED");
    assert_eq!(p.get(&access, &policy).await.status, StatusCode::OK);
    // An SSO session of the same person is let through.
    let (r, _) = p.sso_round_trip(&issuer, &email, |_| {}).await;
    let sso_access = token(&r.json);
    assert_eq!(p.get(&sso_access, &members).await.status, StatusCode::OK);
    // Refresh keeps the sign-in method.
    let refreshed = p
        .anon(
            Method::POST,
            "/v1/partner-auth/refresh",
            Some(json!({ "refreshToken": r.json["session"]["refreshToken"] })),
        )
        .await;
    assert_eq!(
        p.get(&token(&refreshed.json), &members).await.status,
        StatusCode::OK
    );
    // With the connection disabled, SSO cannot be required (no lock-out).
    let r = p
        .send(
            &access,
            Method::PUT,
            &format!("/v1/organizations/{org}/sso"),
            json!({ "issuer": issuer, "clientId": "cid", "enabled": false }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(p.get(&access, &members).await.status, StatusCode::OK);
    // `enforce` on the connection works like requireSso.
    p.send(
        &access,
        Method::PUT,
        &policy,
        json!({ "requireSso": false, "requireMfa": false }),
    )
    .await;
    let r = p
        .send(
            &access,
            Method::PUT,
            &format!("/v1/organizations/{org}/sso"),
            json!({ "issuer": issuer, "clientId": "cid", "enabled": true, "enforce": true }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        p.get(&access, &members).await.json["error"]["code"],
        "SSO_REQUIRED"
    );
}

#[tokio::test]
async fn with_partner_accounts_off_the_security_routes_do_not_exist() {
    let Some(c) = Control::new().await else {
        return;
    };
    let unknown = c
        .raw(
            Method::POST,
            "/v1/no-such-route".into(),
            HeaderMap::new(),
            Some(json!({})),
        )
        .await;
    for path in [
        "/v1/partner-auth/mfa/verify",
        "/v1/partner-auth/sso/start",
        "/v1/partner-auth/sso/complete",
    ] {
        let r = c
            .raw(Method::POST, path.into(), HeaderMap::new(), Some(json!({})))
            .await;
        assert_eq!(r.status, unknown.status, "{path}");
    }
    let (legacy, _) = c.sessions.sign_in("dev@legacy.example.com");
    let r = c
        .req(
            As::User(&legacy),
            Method::GET,
            &format!("/v1/organizations/{}/security-policy", Uuid::new_v4()),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = c
        .req(
            As::User(&legacy),
            Method::GET,
            "/v1/partner-account/mfa",
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
