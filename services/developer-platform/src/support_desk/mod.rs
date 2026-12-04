//! CF Meet Partner Portal support desk (ADR 0075 P6, contract §9 / §10).
//!
//! * [`tickets`] — support tickets of a partner workspace: members read them, OWNER /
//!   ADMIN / DEVELOPER / BILLING open them, write to them and close them; HQ staff answer
//!   them through the operator / admin bridge routes (internal notes are never shown to
//!   partners; a staff reply emails the opener, `developer-platform.partner.ticket.replied`).
//! * [`status`] — the public platform status (incidents) and changelog, read anonymously
//!   and written by HQ staff.
//! * [`http`] — the routes.
//!
//! Tickets are behind `DEVELOPER_PLATFORM_SUPPORT_TICKETS_ENABLED`, status and changelog
//! behind `DEVELOPER_PLATFORM_PLATFORM_STATUS_ENABLED` (both default off: the routes are
//! 404 like any unknown route).

pub mod http;
pub mod status;
pub mod tickets;

use crate::config::ConfigError;

pub const TICKETS_VAR: &str = "DEVELOPER_PLATFORM_SUPPORT_TICKETS_ENABLED";
pub const STATUS_VAR: &str = "DEVELOPER_PLATFORM_PLATFORM_STATUS_ENABLED";

/// Which parts of the support desk are served (default: none).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SupportDesk {
    /// `DEVELOPER_PLATFORM_SUPPORT_TICKETS_ENABLED`: partner and operator ticket routes.
    pub tickets: bool,
    /// `DEVELOPER_PLATFORM_PLATFORM_STATUS_ENABLED`: `/v1/platform-status`,
    /// `/v1/changelog` and their operator routes.
    pub platform_status: bool,
}

impl SupportDesk {
    pub const ALL: SupportDesk = SupportDesk {
        tickets: true,
        platform_status: true,
    };
}

/// The support desk flags from the environment.
pub fn from_env(get: &impl Fn(&str) -> Option<String>) -> Result<SupportDesk, ConfigError> {
    Ok(SupportDesk {
        tickets: crate::config::flag(get, TICKETS_VAR)?,
        platform_status: crate::config::flag(get, STATUS_VAR)?,
    })
}

/// Trimmed text of 1..=`max` characters (no control characters other than newlines and
/// tabs).
pub(crate) fn text(value: &str, max: usize) -> Option<String> {
    let t = value.trim();
    let n = t.chars().count();
    ((1..=max).contains(&n)
        && t.chars()
            .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t'))
    .then(|| t.to_string())
}

/// A single-line title of 1..=`max` characters.
pub(crate) fn line(value: &str, max: usize) -> Option<String> {
    text(value, max).filter(|t| !t.contains(['\n', '\r', '\t']))
}

/// An upper-snake reason code (`^[A-Z][A-Z0-9_]{1,63}$`).
pub(crate) fn reason_code(v: &str) -> bool {
    (2..=64).contains(&v.len())
        && v.as_bytes()[0].is_ascii_uppercase()
        && v.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// An opaque reference (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,max-1}$`).
pub(crate) fn reference(v: &str, max: usize) -> bool {
    let b = v.as_bytes();
    (1..=max).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_support_desk_is_off_by_default() {
        let none = |_: &str| None::<String>;
        assert_eq!(from_env(&none).unwrap(), SupportDesk::default());
        let on = |k: &str| (k == TICKETS_VAR || k == STATUS_VAR).then(|| "true".to_string());
        assert_eq!(from_env(&on).unwrap(), SupportDesk::ALL);
        let bad = |k: &str| (k == TICKETS_VAR).then(|| "maybe".to_string());
        assert!(from_env(&bad).is_err());
    }

    #[test]
    fn text_and_codes_are_bounded() {
        assert_eq!(text("  hi \n there ", 20).as_deref(), Some("hi \n there"));
        assert!(text("   ", 20).is_none());
        assert!(text("a\u{0007}b", 20).is_none());
        assert!(text(&"x".repeat(21), 20).is_none());
        assert!(line("a\nb", 20).is_none());
        assert!(reason_code("CUSTOMER_CONFIRMED") && !reason_code("lower") && !reason_code("A"));
        assert!(reference("req_123:abc", 128) && !reference("-x", 128) && !reference("a b", 128));
    }
}
