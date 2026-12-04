//! Two-step sign-in with an authenticator app (ADR 0075 P5, contract §8).
//!
//! * TOTP per RFC 6238: HMAC-SHA-1, 30-second steps, 6 digits, one step of clock drift
//!   either way; a time step is never accepted twice (`last_used_step`).
//! * The 20-byte secret is stored encrypted under the partner pepper: XOR with the keystream
//!   HMAC-SHA-256(pepper, "totp" ‖ account id ‖ enrollment id) ([`xor_seal`]). Every
//!   enrollment has a fresh id, so a keystream is never reused.
//! * 10 one-time recovery codes (`xxxx-xxxx`) are shown once at confirmation; only their
//!   keyed digests are stored.
//! * A signed-in partner with confirmed TOTP gets a `cfpmf_` token instead of a session
//!   ([`super::auth::finish_sign_in`]) and completes with `POST /v1/partner-auth/mfa/verify`.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sea_orm::{ConnectionTrait, DatabaseTransaction, TransactionTrait};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use uuid::Uuid;

use super::{
    account::partner,
    auth::record_security_event,
    tokens::{keyed_hex, normalize_code},
    PartnerAccounts,
};
use crate::{
    control::{stmt, Caller},
    http::error::{ApiError, ErrorCode},
    state::AppState,
};

/// The second-step token after a verified first factor of an account with TOTP.
pub const MFA_PREFIX: &str = "cfpmf_";
pub const ISSUER: &str = "CF Meet Partner Portal";
pub const STEP_SECONDS: i64 = 30;
pub const DIGITS: u32 = 6;
pub const SECRET_BYTES: usize = 20;
pub const RECOVERY_CODES: usize = 10;
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

type HmacSha1 = Hmac<sha1::Sha1>;
type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------- primitives

/// XOR `data` with the keystream HMAC-SHA-256(pepper, label ‖ parts ‖ block counter): the
/// same call encrypts and decrypts. Safe only because every `(label, parts)` is used for
/// one plaintext (callers bind a fresh id).
pub(crate) fn xor_seal(pepper: &[u8], label: &str, parts: &[&[u8]], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (block, chunk) in data.chunks(32).enumerate() {
        let mut m = HmacSha256::new_from_slice(pepper).expect("HMAC accepts any key length");
        m.update(b"cfmeet.partner/v1/seal\n");
        m.update(label.as_bytes());
        for p in parts {
            m.update(&(p.len() as u32).to_be_bytes());
            m.update(p);
        }
        m.update(&(block as u32).to_be_bytes());
        let ks = m.finalize().into_bytes();
        out.extend(chunk.iter().zip(ks.iter()).map(|(d, k)| d ^ k));
    }
    out
}

fn seal_secret(pepper: &[u8], account: Uuid, enrollment: Uuid, data: &[u8]) -> Vec<u8> {
    xor_seal(
        pepper,
        "totp",
        &[account.as_bytes(), enrollment.as_bytes()],
        data,
    )
}

const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(BASE32[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// RFC 4648 base32 (case-insensitive, padding and spaces ignored).
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !matches!(c, '=' | ' ')) {
        let v = BASE32
            .iter()
            .position(|&b| b as char == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buffer >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// RFC 4226 HOTP value (6 digits).
pub fn hotp(secret: &[u8], counter: u64) -> u32 {
    let mut m = HmacSha1::new_from_slice(secret).expect("HMAC accepts any key length");
    m.update(&counter.to_be_bytes());
    let h = m.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24)
        | ((h[off + 1] as u32) << 16)
        | ((h[off + 2] as u32) << 8)
        | h[off + 3] as u32;
    bin % 10u32.pow(DIGITS)
}

pub fn step_of(t: DateTime<Utc>) -> i64 {
    t.timestamp().div_euclid(STEP_SECONDS)
}

/// The TOTP code of `step` (as typed: six digits).
pub fn totp_at(secret: &[u8], step: i64) -> String {
    format!("{:06}", hotp(secret, step.max(0) as u64))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The time step `code` matches (±1 step around `now`), never one at or before `last_used`.
pub fn matching_step(
    secret: &[u8],
    code: &str,
    now: DateTime<Utc>,
    last_used: Option<i64>,
) -> Option<i64> {
    let current = step_of(now);
    let mut found = None;
    for step in [current - 1, current, current + 1] {
        if last_used.is_some_and(|l| step <= l) {
            continue;
        }
        if ct_eq(totp_at(secret, step).as_bytes(), code.as_bytes()) && found.is_none() {
            found = Some(step);
        }
    }
    found
}

fn new_recovery_code() -> String {
    let mut rng = rand::rngs::OsRng;
    let mut s = String::with_capacity(9);
    for i in 0..8 {
        if i == 4 {
            s.push('-');
        }
        s.push(RECOVERY_ALPHABET[rng.gen_range(0..RECOVERY_ALPHABET.len())] as char);
    }
    s
}

/// A recovery code as typed: 8 characters of the alphabet (dash, spaces, case ignored).
pub fn normalize_recovery(raw: &str) -> Option<String> {
    let s: String = raw
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (s.len() == 8 && s.bytes().all(|b| RECOVERY_ALPHABET.contains(&b))).then_some(s)
}

fn recovery_digest(pepper: &[u8], account: Uuid, normalized: &str) -> String {
    keyed_hex(pepper, "recovery", &[&account.to_string(), normalized])
}

/// `otpauth://` URL percent-encoding (RFC 3986 unreserved kept).
pub(crate) fn pct(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ---------------------------------------------------------------- storage checks

/// Whether the account has a confirmed authenticator app.
pub async fn enabled<C: ConnectionTrait>(db: &C, account_id: Uuid) -> Result<bool, ApiError> {
    Ok(db
        .query_one(stmt(
            "SELECT 1 AS one FROM devplat_partner_mfa WHERE account_id = $1 AND confirmed_at IS NOT NULL",
            vec![account_id.into()],
        ))
        .await?
        .is_some())
}

/// Checks a second factor of an account with confirmed TOTP in `txn`: six digits are a
/// TOTP code (its step is then spent), anything else a recovery code (then used up).
pub(crate) async fn check_second_factor(
    txn: &DatabaseTransaction,
    p: &PartnerAccounts,
    account_id: Uuid,
    code: &str,
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    if let Some(digits) = normalize_code(code) {
        let Some(row) = txn
            .query_one(stmt(
                "SELECT enrollment_id, secret_ct, last_used_step FROM devplat_partner_mfa \
                 WHERE account_id = $1 AND confirmed_at IS NOT NULL FOR UPDATE",
                vec![account_id.into()],
            ))
            .await?
        else {
            return Ok(false);
        };
        let enrollment: Uuid = row.try_get("", "enrollment_id")?;
        let ct: Vec<u8> = row.try_get("", "secret_ct")?;
        let last: Option<i64> = row.try_get("", "last_used_step")?;
        let secret = seal_secret(&p.pepper, account_id, enrollment, &ct);
        let Some(step) = matching_step(&secret, &digits, now, last) else {
            return Ok(false);
        };
        txn.execute(stmt(
            "UPDATE devplat_partner_mfa SET last_used_step = $2 WHERE account_id = $1",
            vec![account_id.into(), step.into()],
        ))
        .await?;
        return Ok(true);
    }
    let Some(normalized) = normalize_recovery(code) else {
        return Ok(false);
    };
    let used = txn
        .execute(stmt(
            "UPDATE devplat_partner_recovery_codes SET used_at = $3 \
             WHERE account_id = $1 AND code_digest = $2 AND used_at IS NULL \
               AND EXISTS (SELECT 1 FROM devplat_partner_mfa m WHERE m.account_id = $1 AND m.confirmed_at IS NOT NULL)",
            vec![
                account_id.into(),
                recovery_digest(&p.pepper, account_id, &normalized).into(),
                now.into(),
            ],
        ))
        .await?
        .rows_affected();
    Ok(used == 1)
}

// ---------------------------------------------------------------- routes

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Code {
    pub code: String,
}

/// `GET /v1/partner-account/mfa`.
pub async fn status(state: &AppState, caller: &Caller) -> Result<Value, ApiError> {
    let (h, _) = partner(caller)?;
    let row = state
        .db
        .query_one(stmt(
            "SELECT (SELECT confirmed_at IS NOT NULL FROM devplat_partner_mfa WHERE account_id = $1) AS enabled, \
                    (SELECT count(*) FROM devplat_partner_recovery_codes WHERE account_id = $1 AND used_at IS NULL) AS remaining",
            vec![h.user_id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InternalError))?;
    let enabled: Option<bool> = row.try_get("", "enabled")?;
    let enabled = enabled.unwrap_or(false);
    let remaining: i64 = row.try_get("", "remaining")?;
    Ok(json!({
        "totpEnabled": enabled,
        "recoveryCodesRemaining": if enabled { remaining } else { 0 },
    }))
}

/// `POST /v1/partner-account/mfa/totp`: a new pending enrollment (replacing an unconfirmed
/// one). 409 `INVALID_STATE` while an app is confirmed (turn it off first).
pub async fn enroll(
    state: &AppState,
    p: &PartnerAccounts,
    caller: &Caller,
) -> Result<Value, ApiError> {
    let (h, _) = partner(caller)?;
    let email = h
        .verified_email
        .clone()
        .ok_or(ApiError(ErrorCode::PermissionDenied))?;
    let now = Utc::now();
    let mut secret = [0u8; SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let enrollment = Uuid::new_v4();
    let txn = state.db.begin().await?;
    let existing = txn
        .query_one(stmt(
            "SELECT confirmed_at FROM devplat_partner_mfa WHERE account_id = $1 FOR UPDATE",
            vec![h.user_id.into()],
        ))
        .await?;
    if let Some(r) = existing {
        let confirmed: Option<DateTime<Utc>> = r.try_get("", "confirmed_at")?;
        if confirmed.is_some() {
            return Err(ApiError(ErrorCode::InvalidState));
        }
    }
    txn.execute(stmt(
        "INSERT INTO devplat_partner_mfa (account_id, enrollment_id, secret_ct, created_at) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (account_id) DO UPDATE SET enrollment_id = EXCLUDED.enrollment_id, \
           secret_ct = EXCLUDED.secret_ct, confirmed_at = NULL, last_used_step = NULL, created_at = EXCLUDED.created_at",
        vec![
            h.user_id.into(),
            enrollment.into(),
            seal_secret(&p.pepper, h.user_id, enrollment, &secret).into(),
            now.into(),
        ],
    ))
    .await?;
    txn.commit().await?;
    let b32 = base32_encode(&secret);
    let issuer = pct(ISSUER);
    Ok(json!({
        "secret": b32,
        "otpauthUrl": format!(
            "otpauth://totp/{issuer}:{}?secret={b32}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
            pct(&email)
        ),
    }))
}

/// `POST /v1/partner-account/mfa/totp/confirm`: the first code from the app confirms the
/// pending enrollment; answers the recovery codes (shown once).
pub async fn confirm(
    state: &AppState,
    p: &PartnerAccounts,
    caller: &Caller,
    body: Code,
) -> Result<Value, ApiError> {
    let (h, session) = partner(caller)?;
    let code = normalize_code(&body.code).ok_or(ApiError(ErrorCode::ValidationError))?;
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let row = txn
        .query_one(stmt(
            "SELECT enrollment_id, secret_ct, confirmed_at FROM devplat_partner_mfa \
             WHERE account_id = $1 FOR UPDATE",
            vec![h.user_id.into()],
        ))
        .await?
        .ok_or(ApiError(ErrorCode::InvalidState))?;
    let confirmed: Option<DateTime<Utc>> = row.try_get("", "confirmed_at")?;
    if confirmed.is_some() {
        return Err(ApiError(ErrorCode::InvalidState));
    }
    let enrollment: Uuid = row.try_get("", "enrollment_id")?;
    let ct: Vec<u8> = row.try_get("", "secret_ct")?;
    let secret = seal_secret(&p.pepper, h.user_id, enrollment, &ct);
    let step = matching_step(&secret, &code, now, None).ok_or(ApiError(ErrorCode::CodeInvalid))?;
    txn.execute(stmt(
        "UPDATE devplat_partner_mfa SET confirmed_at = $2, last_used_step = $3 WHERE account_id = $1",
        vec![h.user_id.into(), now.into(), step.into()],
    ))
    .await?;
    txn.execute(stmt(
        "DELETE FROM devplat_partner_recovery_codes WHERE account_id = $1",
        vec![h.user_id.into()],
    ))
    .await?;
    let mut codes = Vec::with_capacity(RECOVERY_CODES);
    while codes.len() < RECOVERY_CODES {
        let c = new_recovery_code();
        if codes.contains(&c) {
            continue;
        }
        let normalized = normalize_recovery(&c).ok_or(ApiError(ErrorCode::InternalError))?;
        txn.execute(stmt(
            "INSERT INTO devplat_partner_recovery_codes (id, account_id, code_digest, created_at) \
             VALUES ($1, $2, $3, $4)",
            vec![
                Uuid::new_v4().into(),
                h.user_id.into(),
                recovery_digest(&p.pepper, h.user_id, &normalized).into(),
                now.into(),
            ],
        ))
        .await?;
        codes.push(c);
    }
    record_security_event(&txn, h.user_id, "MFA_ENABLED", Some(session), None, now).await?;
    txn.commit().await?;
    Ok(json!({ "recoveryCodes": codes }))
}

/// `DELETE /v1/partner-account/mfa/totp { code }`: a current TOTP code or a recovery code
/// turns two-step sign-in off (secret and recovery codes deleted).
pub async fn disable(
    state: &AppState,
    p: &PartnerAccounts,
    caller: &Caller,
    body: Code,
) -> Result<(), ApiError> {
    let (h, session) = partner(caller)?;
    if body.code.trim().is_empty() || body.code.len() > 32 {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    let now = Utc::now();
    let txn = state.db.begin().await?;
    if !enabled(&txn, h.user_id).await? {
        return Err(ApiError(ErrorCode::InvalidState));
    }
    if !check_second_factor(&txn, p, h.user_id, &body.code, now).await? {
        txn.commit().await?;
        return Err(ApiError(ErrorCode::CodeInvalid));
    }
    txn.execute(stmt(
        "DELETE FROM devplat_partner_recovery_codes WHERE account_id = $1",
        vec![h.user_id.into()],
    ))
    .await?;
    txn.execute(stmt(
        "DELETE FROM devplat_partner_mfa WHERE account_id = $1",
        vec![h.user_id.into()],
    ))
    .await?;
    record_security_event(&txn, h.user_id, "MFA_DISABLED", Some(session), None, now).await?;
    txn.commit().await?;
    Ok(())
}

/// A random 43-character base64url value (state, nonce, PKCE verifier).
pub(crate) fn random_b64() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn totp_matches_the_rfc_6238_vectors() {
        let secret = b"12345678901234567890";
        // RFC 6238 Appendix B (SHA-1), last six digits of the 8-digit values.
        for (t, want) in [
            (59i64, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            let now = Utc.timestamp_opt(t, 0).unwrap();
            assert_eq!(totp_at(secret, step_of(now)), want, "{t}");
        }
    }

    #[test]
    fn a_step_is_accepted_once_and_drift_is_one_step() {
        let secret = b"12345678901234567890";
        let now = Utc.timestamp_opt(1_234_567_890, 0).unwrap();
        let s = step_of(now);
        let code = totp_at(secret, s);
        assert_eq!(matching_step(secret, &code, now, None), Some(s));
        assert_eq!(matching_step(secret, &code, now, Some(s)), None);
        let prev = totp_at(secret, s - 1);
        assert_eq!(matching_step(secret, &prev, now, None), Some(s - 1));
        let far = totp_at(secret, s - 2);
        assert_eq!(matching_step(secret, &far, now, None), None);
    }

    #[test]
    fn base32_round_trips_and_sealing_is_reversible() {
        assert_eq!(
            base32_encode(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        let data = b"hello world, a secret of some length that spans blocks!";
        assert_eq!(base32_decode(&base32_encode(data)).unwrap(), data);
        let pepper = [9u8; 32];
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let ct = xor_seal(&pepper, "sso", &[a.as_bytes(), b.as_bytes()], data);
        assert_ne!(&ct[..], &data[..]);
        assert_eq!(
            xor_seal(&pepper, "sso", &[a.as_bytes(), b.as_bytes()], &ct),
            data
        );
        assert_ne!(
            xor_seal(&pepper, "sso", &[b.as_bytes(), a.as_bytes()], &ct),
            data
        );
    }

    #[test]
    fn recovery_codes_have_the_shape_and_normalize() {
        let c = new_recovery_code();
        assert_eq!(c.len(), 9);
        assert_eq!(&c[4..5], "-");
        let n = normalize_recovery(&c.to_uppercase()).unwrap();
        assert_eq!(n.len(), 8);
        assert!(normalize_recovery("123456").is_none());
        assert!(normalize_recovery("abcd-efg1").is_none());
        assert_eq!(
            pct("CF Meet Partner Portal"),
            "CF%20Meet%20Partner%20Portal"
        );
    }
}
