//! Partner Portal request logs (ADR 0075 §5, `API_GATEWAY_REQUEST_LOGS_ENABLED`, default
//! off).
//!
//! The gateway records ONE entry per proxied request that resolved to an environment
//! (PLATFORM_CREDENTIAL, OAUTH_ACCESS_TOKEN and USER_TOKEN requests: the environment of
//! the authority chain / verified token; DEVELOPER_SESSION requests: only when the route
//! names an `{environmentId}` and the Developer Platform answered 2xx, so a caller can
//! never write entries into an environment it is not a member of). An entry carries the
//! route TEMPLATE and operation id, status, latency, credential id, the validated
//! `X-CF-SDK` header and the upstream JSON `error.code` — never a body, a raw path, a
//! query string, a token or an address.
//!
//! Entries are buffered in memory (bounded: the oldest is dropped when full, counted in
//! [`RequestLogBuffer::dropped`] and reported by `/ready`) and flushed to the Developer
//! Platform (`POST /internal/v1/gateway/request-logs`, permission
//! `developer-request-log.ingest`) in batches of at most [`BATCH`] records, every flush
//! interval or as soon as a batch is full. Request logs are best effort: a batch the
//! Developer Platform does not acknowledge is put back (oldest dropped if the buffer
//! filled meanwhile) and retried with the next flush.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::http::HeaderMap;
use cf_service_auth::{client::InternalServiceClient, OutboundServiceRequest, ServiceId};
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::headers::SDK_HEADER;

/// Records per batch (the ingestion contract's maximum).
pub const BATCH: usize = 500;
/// Default buffer bound.
pub const DEFAULT_CAPACITY: usize = 20_000;
/// The ingestion route of the Developer Platform.
pub const INGEST_PATH: &str = "/internal/v1/gateway/request-logs";

/// One request-log record (contract `GatewayRequestLogRecord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestLogRecord {
    pub request_id: String,
    /// RFC 3339 UTC with milliseconds.
    pub occurred_at: String,
    pub environment_id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub credential_id: Option<Uuid>,
    pub method: String,
    /// The route template, never the raw path.
    pub path: String,
    /// The contract operation id of the route.
    pub operation: String,
    pub status: u16,
    pub latency_ms: u64,
    pub sdk: Option<String>,
    pub error_code: Option<String>,
}

/// The `X-CF-SDK` header when it is 1–64 characters of `[A-Za-z0-9._/@+-]` (else `None`).
pub fn sdk_header(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(SDK_HEADER)?.to_str().ok()?;
    ((1..=64).contains(&v.len())
        && v.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'@' | b'+' | b'-')
        }))
    .then(|| v.to_string())
}

/// `error.code` of an upstream JSON error body when it is 1–64 characters of
/// `[A-Z0-9_]` (else `None`).
pub fn error_code(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let code = v.get("error")?.get("code")?.as_str()?;
    ((1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
    .then(|| code.to_string())
}

/// Where batches go (the Developer Platform; scripted in tests).
#[async_trait::async_trait]
pub trait RequestLogSink: Send + Sync {
    /// `true`: acknowledged.
    async fn send(&self, records: &[RequestLogRecord]) -> bool;
}

/// The Developer Platform over authenticated internal HTTP.
pub struct DeveloperPlatformRequestLogs {
    client: Arc<InternalServiceClient>,
}

impl DeveloperPlatformRequestLogs {
    pub fn new(client: Arc<InternalServiceClient>) -> Self {
        Self { client }
    }
}

#[async_trait::async_trait]
impl RequestLogSink for DeveloperPlatformRequestLogs {
    async fn send(&self, records: &[RequestLogRecord]) -> bool {
        let req = OutboundServiceRequest::new_operation(ServiceId::developer_platform());
        self.client
            .post_json(&req, INGEST_PATH, &json!({ "records": records }))
            .await
            .is_ok()
    }
}

/// The bounded in-memory buffer and its flusher.
pub struct RequestLogBuffer {
    queue: Mutex<VecDeque<RequestLogRecord>>,
    capacity: usize,
    dropped: AtomicU64,
    sent: AtomicU64,
    full: tokio::sync::Notify,
    sink: Arc<dyn RequestLogSink>,
}

impl RequestLogBuffer {
    pub fn new(sink: Arc<dyn RequestLogSink>, capacity: usize) -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            full: tokio::sync::Notify::new(),
            sink,
        }
    }

    /// Buffers one record (drops the oldest when full) and wakes the flusher once a
    /// batch is ready.
    pub fn push(&self, record: RequestLogRecord) {
        let len = {
            let mut q = self.queue.lock().unwrap();
            if q.len() >= self.capacity {
                q.pop_front();
                self.note_dropped(1);
            }
            q.push_back(record);
            q.len()
        };
        if len >= BATCH {
            self.full.notify_one();
        }
    }

    fn note_dropped(&self, n: u64) {
        let before = self.dropped.fetch_add(n, Ordering::Relaxed);
        // One warning per 1000 dropped records (never a record's content).
        if before / 1000 != (before + n) / 1000 || before == 0 {
            tracing::warn!(
                dropped_total = before + n,
                "request-log buffer full: oldest records dropped"
            );
        }
    }

    /// Records currently buffered.
    pub fn buffered(&self) -> usize {
        self.queue.lock().unwrap().len()
    }

    /// Records dropped since start (buffer full).
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Records acknowledged by the Developer Platform since start.
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    /// Sends buffered records in batches of at most [`BATCH`] until the buffer is empty
    /// or a batch is not acknowledged (put back for the next flush). Returns the number
    /// of records acknowledged.
    pub async fn flush(&self) -> usize {
        let mut total = 0;
        loop {
            let batch: Vec<RequestLogRecord> = {
                let mut q = self.queue.lock().unwrap();
                let n = q.len().min(BATCH);
                q.drain(..n).collect()
            };
            if batch.is_empty() {
                return total;
            }
            if self.sink.send(&batch).await {
                total += batch.len();
                self.sent.fetch_add(batch.len() as u64, Ordering::Relaxed);
                continue;
            }
            tracing::warn!(
                records = batch.len(),
                "request logs deferred (developer platform unavailable)"
            );
            let mut q = self.queue.lock().unwrap();
            let room = self.capacity.saturating_sub(q.len());
            let keep = batch.len().min(room);
            if keep < batch.len() {
                self.note_dropped((batch.len() - keep) as u64);
            }
            // Put the newest `keep` of the batch back in front (older than what arrived
            // meanwhile).
            for r in batch.into_iter().rev().take(keep) {
                q.push_front(r);
            }
            return total;
        }
    }

    /// Flushes every `interval`, or as soon as a batch is full, forever.
    pub async fn run_flusher(self: Arc<Self>, interval: Duration) {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = self.full.notified() => {}
            }
            self.flush().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Scripted {
        fail: Mutex<usize>,
        batches: Mutex<Vec<Vec<RequestLogRecord>>>,
    }

    #[async_trait::async_trait]
    impl RequestLogSink for Scripted {
        async fn send(&self, records: &[RequestLogRecord]) -> bool {
            let mut fail = self.fail.lock().unwrap();
            if *fail > 0 {
                *fail -= 1;
                return false;
            }
            self.batches.lock().unwrap().push(records.to_vec());
            true
        }
    }

    fn record(n: usize) -> RequestLogRecord {
        RequestLogRecord {
            request_id: format!("req_{n}"),
            occurred_at: "2026-12-04T10:00:00.000Z".into(),
            environment_id: Uuid::nil(),
            tenant_id: None,
            credential_id: None,
            method: "GET".into(),
            path: "/v1/calls/{call_id}".into(),
            operation: "getCall".into(),
            status: 200,
            latency_ms: 3,
            sdk: None,
            error_code: None,
        }
    }

    #[tokio::test]
    async fn batches_are_bounded_and_the_oldest_is_dropped_when_full() {
        let sink = Arc::new(Scripted::default());
        let buffer = RequestLogBuffer::new(sink.clone(), 1200);
        for n in 0..1300 {
            buffer.push(record(n));
        }
        assert_eq!(buffer.buffered(), 1200);
        assert_eq!(buffer.dropped(), 100);
        assert_eq!(buffer.flush().await, 1200);
        let batches = sink.batches.lock().unwrap().clone();
        assert_eq!(
            batches.iter().map(Vec::len).collect::<Vec<_>>(),
            [500, 500, 200]
        );
        // Drop-oldest: the first kept record is #100.
        assert_eq!(batches[0][0].request_id, "req_100");
        assert_eq!(buffer.sent(), 1200);
        assert_eq!(buffer.buffered(), 0);
    }

    #[tokio::test]
    async fn an_unacknowledged_batch_is_put_back_in_order() {
        let sink = Arc::new(Scripted::default());
        *sink.fail.lock().unwrap() = 1;
        let buffer = RequestLogBuffer::new(sink.clone(), 100);
        for n in 0..3 {
            buffer.push(record(n));
        }
        assert_eq!(buffer.flush().await, 0);
        assert_eq!(buffer.buffered(), 3);
        buffer.push(record(3));
        assert_eq!(buffer.flush().await, 4);
        let ids: Vec<_> = sink.batches.lock().unwrap()[0]
            .iter()
            .map(|r| r.request_id.clone())
            .collect();
        assert_eq!(ids, ["req_0", "req_1", "req_2", "req_3"]);
    }

    #[test]
    fn sdk_and_error_code_are_validated() {
        let mut h = HeaderMap::new();
        assert_eq!(sdk_header(&h), None);
        h.insert(SDK_HEADER, "cfmeet-ts/1.4.0".parse().unwrap());
        assert_eq!(sdk_header(&h).as_deref(), Some("cfmeet-ts/1.4.0"));
        h.insert(
            SDK_HEADER,
            "@cfmeet/platform-sdk@2.0.0+build".parse().unwrap(),
        );
        assert!(sdk_header(&h).is_some());
        for bad in ["has space", "x;y", &"a".repeat(65)] {
            h.insert(SDK_HEADER, bad.parse().unwrap());
            assert_eq!(sdk_header(&h), None, "{bad}");
        }
        assert_eq!(
            error_code(br#"{"error":{"code":"CALL_NOT_FOUND","message":"x"}}"#).as_deref(),
            Some("CALL_NOT_FOUND")
        );
        for bad in [
            &br#"{"error":{"code":"lower"}}"#[..],
            br#"{"error":"x"}"#,
            b"not json",
            br#"{"error":{"code":""}}"#,
        ] {
            assert_eq!(error_code(bad), None);
        }
        let long = format!(r#"{{"error":{{"code":"{}"}}}}"#, "A".repeat(65));
        assert_eq!(error_code(long.as_bytes()), None);
    }

    #[test]
    fn records_serialize_as_the_contract_shape() {
        let v = serde_json::to_value(record(1)).unwrap();
        for key in [
            "requestId",
            "occurredAt",
            "environmentId",
            "tenantId",
            "credentialId",
            "method",
            "path",
            "operation",
            "status",
            "latencyMs",
            "sdk",
            "errorCode",
        ] {
            assert!(v.get(key).is_some(), "{key}");
        }
        assert_eq!(v.as_object().unwrap().len(), 12);
    }
}
