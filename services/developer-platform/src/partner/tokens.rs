//! Token, digest and request helpers of partner accounts (ADR 0075).
//!
//! * Bearer tokens (`cfps_` access, `cfpr_` refresh, `cfpsu_` sign-up) are 32 random bytes
//!   (base64url); only their SHA-256 digest is stored (a 256-bit random secret needs no
//!   pepper).
//! * Emails and codes are low-entropy: their digests are HMAC-SHA-256 under the partner
//!   pepper (`DEVELOPER_PLATFORM_PARTNER_PEPPER*`), domain-separated by a label, and codes
//!   are compared in constant time.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::http::error::{ApiError, ErrorCode};

pub const ACCESS_PREFIX: &str = "cfps_";
pub const REFRESH_PREFIX: &str = "cfpr_";
pub const SIGN_UP_PREFIX: &str = "cfpsu_";

type HmacSha256 = Hmac<Sha256>;

/// A new bearer token `<prefix><43 base64url chars>`.
pub fn new_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Whether `token` has the exact shape of a token with `prefix` (cheap pre-check before a
/// database lookup).
pub fn well_formed(token: &str, prefix: &str) -> bool {
    token
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.len() == 43 && URL_SAFE_NO_PAD.decode(rest).is_ok())
}

pub fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn mac(pepper: &[u8], label: &str, parts: &[&str]) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(pepper).expect("HMAC accepts any key length");
    m.update(b"cfmeet.partner/v1\n");
    m.update(label.as_bytes());
    for p in parts {
        m.update(b"\n");
        m.update(p.as_bytes());
    }
    m
}

/// Keyed digest (hex) of `parts` under `label`.
pub fn keyed_hex(pepper: &[u8], label: &str, parts: &[&str]) -> String {
    hex::encode(mac(pepper, label, parts).finalize().into_bytes())
}

/// Constant-time check of a stored keyed digest.
pub fn keyed_matches(pepper: &[u8], label: &str, parts: &[&str], stored_hex: &str) -> bool {
    let Ok(expected) = hex::decode(stored_hex) else {
        return false;
    };
    mac(pepper, label, parts).verify_slice(&expected).is_ok()
}

pub fn email_digest(pepper: &[u8], email: &str) -> String {
    keyed_hex(pepper, "email", &[email])
}

pub fn code_digest(pepper: &[u8], challenge: Uuid, code: &str) -> String {
    keyed_hex(pepper, "code", &[&challenge.to_string(), code])
}

pub fn code_matches(pepper: &[u8], challenge: Uuid, code: &str, stored: &str) -> bool {
    keyed_matches(pepper, "code", &[&challenge.to_string(), code], stored)
}

/// A uniformly random 6-digit code.
pub fn new_code() -> String {
    format!("{:06}", rand::rngs::OsRng.gen_range(0..1_000_000u32))
}

/// A code as typed: exactly six ASCII digits (spaces and dashes ignored).
pub fn normalize_code(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    (digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// An email as the partner identity: trimmed, lower-cased, ≤ 254, one `@`, a dot-free
/// local part allowed, a domain with a dot, no spaces or control characters.
pub fn normalize_email(raw: &str) -> Result<String, ApiError> {
    let e = raw.trim().to_ascii_lowercase();
    let invalid = || ApiError(ErrorCode::ValidationError);
    if e.is_empty() || e.len() > 254 || e.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid());
    }
    let (local, domain) = e.split_once('@').ok_or_else(invalid)?;
    if local.is_empty()
        || local.len() > 64
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(invalid());
    }
    Ok(e)
}

/// "Chrome on macOS"-style label of a user agent (never the raw header).
pub fn client_label(user_agent: Option<&str>) -> String {
    let ua = user_agent.unwrap_or("");
    let browser = if ua.contains("Edg/") {
        "Edge"
    } else if ua.contains("OPR/") || ua.contains("Opera") {
        "Opera"
    } else if ua.contains("Firefox/") {
        "Firefox"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else if ua.contains("curl/") {
        "curl"
    } else {
        "A browser"
    };
    let os = if ua.contains("iPhone") || ua.contains("iPad") {
        "iOS"
    } else if ua.contains("Android") {
        "Android"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        "macOS"
    } else if ua.contains("CrOS") {
        "ChromeOS"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        ""
    };
    if os.is_empty() {
        browser.to_string()
    } else {
        format!("{browser} on {os}")
    }
}

/// Keyed digest of the client's network (/24 for IPv4, /48 for IPv6) from the first
/// `X-Forwarded-For` hop; `None` when absent or unparsable. Used only to notice a new
/// device; the address itself is never stored.
pub fn network_digest(pepper: &[u8], forwarded_for: Option<&str>) -> Option<String> {
    let first = forwarded_for?.split(',').next()?.trim();
    let ip: std::net::IpAddr = first.parse().ok()?;
    let network = match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    };
    Some(keyed_hex(pepper, "network", &[&network]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_well_formed_and_prefixed() {
        let a = new_token(ACCESS_PREFIX);
        let b = new_token(ACCESS_PREFIX);
        assert_ne!(a, b);
        assert!(well_formed(&a, ACCESS_PREFIX));
        assert!(!well_formed(&a, REFRESH_PREFIX));
        assert!(!well_formed("cfps_short", ACCESS_PREFIX));
        assert_eq!(sha256_hex(&a).len(), 64);
    }

    #[test]
    fn codes_are_six_digits_and_compared_by_keyed_digest() {
        let pepper = b"0123456789abcdef0123456789abcdef";
        let id = Uuid::new_v4();
        for _ in 0..50 {
            let c = new_code();
            assert_eq!(c.len(), 6);
            let d = code_digest(pepper, id, &c);
            assert!(code_matches(pepper, id, &c, &d));
            assert!(!code_matches(pepper, Uuid::new_v4(), &c, &d));
            assert!(!code_matches(
                b"another pepper another pepper!!!",
                id,
                &c,
                &d
            ));
        }
        assert_eq!(normalize_code(" 123-456 ").as_deref(), Some("123456"));
        assert_eq!(normalize_code("12345"), None);
        assert_eq!(normalize_code("12345a"), None);
    }

    #[test]
    fn emails_are_normalized_and_validated() {
        assert_eq!(normalize_email("  Ada@Acme.IO ").unwrap(), "ada@acme.io");
        for bad in [
            "",
            "ada",
            "ada@",
            "@acme.io",
            "ada@acme",
            "a b@acme.io",
            "ada@acme..io",
            "a@b@c.io",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad}");
        }
        let pepper = b"0123456789abcdef0123456789abcdef";
        assert_eq!(
            email_digest(pepper, "ada@acme.io"),
            email_digest(pepper, "ada@acme.io")
        );
        assert_ne!(
            email_digest(pepper, "ada@acme.io"),
            sha256_hex("ada@acme.io")
        );
    }

    #[test]
    fn client_labels_never_echo_the_header() {
        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
        assert_eq!(client_label(Some(mac)), "Chrome on macOS");
        assert_eq!(
            client_label(Some(
                "Mozilla/5.0 (Windows NT 10.0) Gecko/20100101 Firefox/133.0"
            )),
            "Firefox on Windows"
        );
        assert_eq!(client_label(None), "A browser");
        assert_eq!(client_label(Some("curl/8.5")), "curl");
    }

    #[test]
    fn networks_are_digested_by_prefix() {
        let pepper = b"0123456789abcdef0123456789abcdef";
        let a = network_digest(pepper, Some("203.0.113.7, 10.0.0.1")).unwrap();
        let b = network_digest(pepper, Some("203.0.113.200")).unwrap();
        let c = network_digest(pepper, Some("198.51.100.7")).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(network_digest(pepper, Some("not-an-ip")).is_none());
        assert!(network_digest(pepper, None).is_none());
    }
}
