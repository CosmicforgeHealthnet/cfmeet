//! Partner Portal dashboard data and automations (ADR 0075 P4, contract §5 / §6), behind
//! `DEVELOPER_PLATFORM_INSIGHTS_ENABLED` (default off: every route is 404 and the worker
//! jobs do nothing).
//!
//! * [`ingest`] — `POST /internal/v1/gateway/request-logs`: the API Gateway's per-request
//!   records (route template, operation, status, latency, credential id, SDK header, error
//!   code; never a body, a raw path, a query string or an address), idempotent on the
//!   request id, with the hourly rollups updated in the same transaction.
//! * [`views`] — onboarding, overview tiles, usage series / endpoints, the request log,
//!   error groups and webhook health (console only, any member).
//! * [`alerts`] — alert rules (OWNER / ADMIN), fired alerts and their evaluation by the
//!   worker (every 5 minutes): portal notification and email to each partner owner /
//!   admin, resolution when the condition clears.
//! * [`notifications`] — the signed-in partner's portal notifications.
//! * [`digest`] — the weekly digest (Monday 08:00 UTC, once per account and week).
//! * [`worker`] — the worker's jobs (purge, alerts, digest).
//!
//! Latency percentiles come from a fixed histogram ([`LATENCY_BOUNDS_MS`] plus an overflow
//! bucket): each rollup row counts its requests per bucket, rows merge by adding the
//! counters, and p50 / p95 are interpolated linearly inside the bucket that holds the
//! rank ([`percentile`]). The estimate is exact at bucket bounds and never further from the
//! truth than one bucket's width.

pub mod alerts;
pub mod digest;
pub mod http;
pub mod ingest;
pub mod notifications;
pub mod views;
pub mod worker;

use chrono::{DateTime, Utc};

use crate::{
    control::Caller,
    http::error::{ApiError, ErrorCode},
};

/// Upper bounds (inclusive, milliseconds) of the latency buckets; one more bucket counts
/// everything slower.
pub const LATENCY_BOUNDS_MS: [u32; 18] = [
    5, 10, 25, 50, 75, 100, 150, 200, 300, 500, 750, 1_000, 1_500, 2_000, 3_000, 5_000, 10_000,
    30_000,
];

/// Number of histogram counters (`LATENCY_BOUNDS_MS` + overflow).
pub const BUCKETS: usize = LATENCY_BOUNDS_MS.len() + 1;

/// Request logs are kept this long.
pub const REQUEST_LOG_RETENTION_DAYS: i64 = 30;

/// The histogram bucket of a latency.
pub fn bucket_of(latency_ms: u32) -> usize {
    LATENCY_BOUNDS_MS
        .iter()
        .position(|b| latency_ms <= *b)
        .unwrap_or(LATENCY_BOUNDS_MS.len())
}

/// The `q` quantile (0 < q ≤ 1) of a latency histogram, interpolated linearly inside the
/// bucket that holds the rank; the overflow bucket answers its lower bound. `None` when
/// the histogram is empty.
pub fn percentile(histogram: &[i64], q: f64) -> Option<u64> {
    let total: i64 = histogram.iter().map(|c| (*c).max(0)).sum();
    if total == 0 {
        return None;
    }
    let rank = (q.clamp(0.0, 1.0) * total as f64).ceil().max(1.0);
    let mut before = 0f64;
    for (i, count) in histogram.iter().enumerate() {
        let count = (*count).max(0) as f64;
        if count == 0.0 {
            continue;
        }
        if before + count >= rank {
            let lower = if i == 0 {
                0.0
            } else {
                f64::from(LATENCY_BOUNDS_MS[(i - 1).min(LATENCY_BOUNDS_MS.len() - 1)])
            };
            let upper = LATENCY_BOUNDS_MS
                .get(i)
                .map(|b| f64::from(*b))
                .unwrap_or(lower);
            let within = (rank - before) / count;
            return Some((lower + (upper - lower) * within).round() as u64);
        }
        before += count;
    }
    LATENCY_BOUNDS_MS.last().map(|b| u64::from(*b))
}

/// Element-wise sum of two histograms (`into` grows to [`BUCKETS`]).
pub fn merge(into: &mut Vec<i64>, other: &[i64]) {
    if into.len() < BUCKETS {
        into.resize(BUCKETS, 0);
    }
    for (a, b) in into.iter_mut().zip(other.iter()) {
        *a += *b;
    }
}

/// Dashboard reads are console only (never a machine credential).
pub(crate) fn console(caller: &Caller) -> Result<(), ApiError> {
    caller.human().map(|_| ())
}

/// An optional RFC 3339 instant from a query string.
pub(crate) fn instant(value: Option<&str>) -> Result<Option<DateTime<Utc>>, ApiError> {
    value
        .map(|v| {
            DateTime::parse_from_rfc3339(v)
                .map(|t| t.with_timezone(&Utc))
                .map_err(|_| ApiError(ErrorCode::ValidationError))
        })
        .transpose()
}

/// `<micros>.<id>` keyset cursor.
pub(crate) fn cursor(value: Option<&str>) -> Result<Option<(i64, String)>, ApiError> {
    let Some(c) = value else {
        return Ok(None);
    };
    let (m, id) = c
        .split_once('.')
        .ok_or(ApiError(ErrorCode::ValidationError))?;
    let micros = m
        .parse::<i64>()
        .map_err(|_| ApiError(ErrorCode::ValidationError))?;
    if id.is_empty() || id.len() > 128 || c.len() > 200 {
        return Err(ApiError(ErrorCode::ValidationError));
    }
    Ok(Some((micros, id.to_string())))
}

/// A page size (default 50, 1–100).
pub(crate) fn page_limit(limit: Option<u32>) -> Result<i64, ApiError> {
    match limit {
        None => Ok(50),
        Some(n @ 1..=100) => Ok(i64::from(n)),
        Some(_) => Err(ApiError(ErrorCode::ValidationError)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hist(pairs: &[(usize, i64)]) -> Vec<i64> {
        let mut h = vec![0; BUCKETS];
        for (i, n) in pairs {
            h[*i] = *n;
        }
        h
    }

    #[test]
    fn latencies_land_in_their_bucket() {
        assert_eq!(bucket_of(0), 0);
        assert_eq!(bucket_of(5), 0);
        assert_eq!(bucket_of(6), 1);
        assert_eq!(bucket_of(100), 5);
        assert_eq!(bucket_of(101), 6);
        assert_eq!(bucket_of(30_000), 17);
        assert_eq!(bucket_of(30_001), 18);
        assert_eq!(bucket_of(3_600_000), 18);
    }

    #[test]
    fn an_empty_histogram_has_no_percentile() {
        assert_eq!(percentile(&[0; BUCKETS], 0.5), None);
        assert_eq!(percentile(&[], 0.95), None);
    }

    #[test]
    fn percentiles_interpolate_inside_the_rank_bucket() {
        // 100 requests all in (50, 75]: p50 is the middle of the bucket, p95 near the top.
        let h = hist(&[(4, 100)]);
        assert_eq!(percentile(&h, 0.5), Some(63)); // 50 + 25 * 0.5 = 62.5 -> 63
        assert_eq!(percentile(&h, 0.95), Some(74)); // 50 + 25 * 0.95 = 73.75 -> 74
        assert_eq!(percentile(&h, 1.0), Some(75));
        // 90 fast (≤ 5 ms) and 10 slow (1000, 1500]: p50 is fast, p95 in the slow bucket.
        let h = hist(&[(0, 90), (12, 10)]);
        assert_eq!(percentile(&h, 0.5), Some(3)); // 0 + 5 * 50/90 = 2.8 -> 3
        assert_eq!(percentile(&h, 0.95), Some(1_250)); // 1000 + 500 * 5/10
    }

    #[test]
    fn the_overflow_bucket_answers_its_lower_bound() {
        let h = hist(&[(18, 3)]);
        assert_eq!(percentile(&h, 0.5), Some(30_000));
        assert_eq!(percentile(&h, 0.95), Some(30_000));
    }

    #[test]
    fn merged_histograms_add_up() {
        let mut a = hist(&[(0, 1), (5, 2)]);
        merge(&mut a, &hist(&[(5, 3), (18, 1)]));
        assert_eq!(a[0], 1);
        assert_eq!(a[5], 5);
        assert_eq!(a[18], 1);
        let mut empty = Vec::new();
        merge(&mut empty, &hist(&[(2, 4)]));
        assert_eq!(empty.len(), BUCKETS);
        assert_eq!(empty[2], 4);
    }

    #[test]
    fn cursors_and_limits_are_strict() {
        assert_eq!(cursor(None).unwrap(), None);
        assert_eq!(
            cursor(Some("123.req_1")).unwrap(),
            Some((123, "req_1".to_string()))
        );
        assert!(cursor(Some("x.req")).is_err());
        assert!(cursor(Some("123")).is_err());
        assert!(cursor(Some("123.")).is_err());
        assert_eq!(page_limit(None).unwrap(), 50);
        assert!(page_limit(Some(0)).is_err());
        assert!(page_limit(Some(101)).is_err());
    }
}
