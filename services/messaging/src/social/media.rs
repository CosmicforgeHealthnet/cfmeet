//! Status and channel media: photos (≤ 8 MiB), voice notes / music (≤ 8 MiB) and videos
//! (≤ 64 MiB) in protected object storage, one object per part.
//!
//! * **Start** (`POST …/media`): kind, content type, size, duration. The answer says how
//!   many parts of `partBytes` to send (the last one carries the rest).
//! * **Part** (`POST …/media/{id}/parts/{part}`, body `{sha256}`): a signed single-object
//!   upload of exactly that part (size and SHA-256 are signed, the store refuses anything
//!   else). Asking again for the same part and digest is idempotent; a stored part cannot
//!   be replaced by different bytes. Parts are independent, so a client may send several
//!   at once.
//! * **Resume** (`GET …/media/{id}`): the owner sees `storedParts`, checked against the store.
//! * **Complete**: every part stored, the content recognised as the declared kind (a file
//!   that is not is deleted). Only COMPLETE media of the caller can be posted.
//! * **Cancel** (`DELETE …/media/{id}`): the owner removes an upload no live status / post uses.
//! * **Read** (`POST …/media/{id}/download-grants`): short-lived signed reads of every part,
//!   minted only after the reader passed the same gate as the status or channel post.
//! * **Scan** (ADR 0072, amended): a channel DOCUMENT is sent to the shared security scan
//!   gateway ([`crate::attachments::scanner`], the scanner of MANAGED attachments) when its
//!   upload completes. It can be posted while `PENDING`, but nobody (its owner included) gets
//!   a read until the scan is `CLEAN`; `INFECTED` documents lose their bytes, can no longer be
//!   posted, and a post that carries one shows a removed placeholder. An unavailable scanner
//!   leaves the document `PENDING` (fail closed) and the sweep retries it ([`scan_due`]).
//!   Photos, videos and voice notes are recognised by content and shown, never opened as
//!   files: they are `NOT_REQUIRED`.
//!
//! The sweep removes uploads not completed within 24 hours, completed media no live status
//! (or channel post) uses after 24 hours, and status media as soon as its last status ends.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, FromQueryResult};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::not_found;
use crate::{
    conversations::service::rfc3339,
    db,
    error::{Error, ErrorCode, Result},
    http::middleware::Acting,
    identity::TrustedContext,
    limits::{self, Window},
    state::AppState,
};

/// Size of every part but the last.
pub const PART_BYTES: i64 = 4 * 1024 * 1024;
pub const MAX_IMAGE_BYTES: i64 = 8 * 1024 * 1024;
pub const MAX_AUDIO_BYTES: i64 = 8 * 1024 * 1024;
pub const MAX_VIDEO_BYTES: i64 = 64 * 1024 * 1024;
/// Channel documents (PDF, Office, text, zip; ADR 0072).
pub const MAX_DOCUMENT_BYTES: i64 = 32 * 1024 * 1024;
/// A document's shown file name.
pub const MAX_FILE_NAME: usize = 200;
/// Uploads started per principal and hour.
pub const UPLOADS_PER_HOUR: i64 = 120;
/// An unfinished upload, or finished media nothing uses, is removed after this.
pub const UNUSED_TTL_HOURS: i64 = 24;
/// Signed part uploads stay valid this long.
pub const UPLOAD_TTL: Duration = Duration::from_secs(3600);
/// Signed part reads stay valid this long (re-requested by the client when needed).
pub const READ_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Status,
    Channel,
    /// ADR 0071: an event's cover photo.
    Event,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Status => "STATUS",
            Purpose::Channel => "CHANNEL",
            Purpose::Event => "EVENT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MediaKind {
    Image,
    Video,
    Audio,
    /// Channel posts only (ADR 0072).
    Document,
}

impl MediaKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MediaKind::Image => "IMAGE",
            MediaKind::Video => "VIDEO",
            MediaKind::Audio => "AUDIO",
            MediaKind::Document => "DOCUMENT",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "IMAGE" => Some(MediaKind::Image),
            "VIDEO" => Some(MediaKind::Video),
            "AUDIO" => Some(MediaKind::Audio),
            "DOCUMENT" => Some(MediaKind::Document),
            _ => None,
        }
    }

    pub(crate) fn max_bytes(self) -> i64 {
        match self {
            MediaKind::Image => MAX_IMAGE_BYTES,
            MediaKind::Video => MAX_VIDEO_BYTES,
            MediaKind::Audio => MAX_AUDIO_BYTES,
            MediaKind::Document => MAX_DOCUMENT_BYTES,
        }
    }

    pub(crate) fn accepts(self, content_type: &str) -> bool {
        let t = content_type.split(';').next().unwrap_or("").trim();
        match self {
            MediaKind::Image => {
                matches!(t, "image/jpeg" | "image/png" | "image/webp" | "image/gif")
            }
            MediaKind::Video => matches!(t, "video/mp4" | "video/webm" | "video/quicktime"),
            MediaKind::Audio => matches!(
                t,
                "audio/webm"
                    | "audio/ogg"
                    | "audio/mp4"
                    | "audio/mpeg"
                    | "audio/aac"
                    | "audio/wav"
                    | "audio/x-m4a"
            ),
            MediaKind::Document => matches!(
                t,
                "application/pdf"
                    | "application/msword"
                    | "application/vnd.ms-excel"
                    | "application/vnd.ms-powerpoint"
                    | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                    | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    | "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                    | "application/vnd.oasis.opendocument.text"
                    | "application/vnd.oasis.opendocument.spreadsheet"
                    | "application/epub+zip"
                    | "application/zip"
                    | "text/plain"
                    | "text/csv"
            ),
        }
    }
}

/// Recognises the first bytes of an upload as the declared kind of media.
pub fn sniff_matches(kind: MediaKind, head: &[u8]) -> bool {
    let starts = |p: &[u8]| head.len() >= p.len() && &head[..p.len()] == p;
    let ftyp = head.len() >= 12 && &head[4..8] == b"ftyp";
    let webm = starts(&[0x1A, 0x45, 0xDF, 0xA3]);
    match kind {
        MediaKind::Image => {
            starts(&[0xFF, 0xD8, 0xFF])
                || starts(b"\x89PNG\r\n\x1a\n")
                || (starts(b"RIFF") && head.len() >= 12 && &head[8..12] == b"WEBP")
                || starts(b"GIF87a")
                || starts(b"GIF89a")
        }
        MediaKind::Video => ftyp || webm,
        MediaKind::Audio => {
            ftyp || webm
                || starts(b"OggS")
                || starts(b"ID3")
                || (head.len() >= 2 && head[0] == 0xFF && head[1] & 0xE0 == 0xE0)
                || (starts(b"RIFF") && head.len() >= 12 && &head[8..12] == b"WAVE")
        }
        // PDF, ZIP containers (OOXML, ODF, EPUB, zip), OLE (legacy Office), or plain text
        // (no NUL byte in the first bytes). Never an executable or a script: the declared
        // content type is one of the document types above.
        MediaKind::Document => {
            starts(b"%PDF-")
                || starts(b"PK\x03\x04")
                || starts(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
                || (!head.is_empty()
                    && !head.contains(&0)
                    && !starts(b"MZ")
                    && !starts(b"\x7fELF")
                    && !starts(b"#!"))
        }
    }
}

#[derive(Debug, Clone, FromQueryResult)]
pub struct MediaRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Uuid,
    pub environment_id: Uuid,
    pub owner_principal_id: Uuid,
    pub purpose: String,
    pub kind: String,
    pub media_type: String,
    pub size_bytes: i64,
    pub part_bytes: i32,
    pub part_count: i32,
    pub duration_ms: Option<i32>,
    pub state: String,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub file_name: Option<String>,
    /// `NOT_REQUIRED`, `PENDING`, `CLEAN` or `INFECTED` (ADR 0072, amended).
    pub scan_status: String,
}

impl MediaRow {
    pub fn complete(&self) -> bool {
        self.state == "COMPLETE"
    }

    pub fn media_kind(&self) -> Option<MediaKind> {
        MediaKind::parse(&self.kind)
    }

    /// Complete and, where a scan is required, scanned CLEAN: only then is it ever read.
    pub fn readable_bytes(&self) -> bool {
        self.complete() && matches!(self.scan_status.as_str(), SCAN_NOT_REQUIRED | SCAN_CLEAN)
    }

    /// Scanned and found infected: its bytes are gone and a post shows a placeholder.
    pub fn infected(&self) -> bool {
        self.scan_status == SCAN_INFECTED
    }

    fn part_size(&self, part: i32) -> i64 {
        if part == self.part_count - 1 {
            self.size_bytes - self.part_bytes as i64 * (self.part_count as i64 - 1)
        } else {
            self.part_bytes as i64
        }
    }
}

/// The columns of a [`MediaRow`] (also selected by the channel and status reads).
pub(crate) const COLUMNS: &str =
    "id, tenant_id, application_id, environment_id, owner_principal_id, purpose, kind, \
    media_type, size_bytes, part_bytes, part_count, duration_ms, state, created_at, completed_at, file_name, \
    scan_status";

pub const SCAN_NOT_REQUIRED: &str = "NOT_REQUIRED";
pub const SCAN_PENDING: &str = "PENDING";
pub const SCAN_CLEAN: &str = "CLEAN";
pub const SCAN_INFECTED: &str = "INFECTED";

/// Whether media of `kind` must be scanned before anyone reads it: channel documents.
pub fn scan_required(kind: MediaKind) -> bool {
    kind == MediaKind::Document
}

pub fn object_key(environment_id: Uuid, media_id: Uuid, part: i32) -> String {
    format!(
        "social/{}/{}/{part}",
        environment_id.simple(),
        media_id.simple()
    )
}

/// The public view (no object key, no URL). `stored_parts` only for the uploading owner.
pub fn view(row: &MediaRow, stored_parts: Option<&[i32]>) -> Value {
    let mut v = json!({
        "mediaId": row.id,
        "kind": row.kind,
        "contentType": row.media_type,
        "sizeBytes": row.size_bytes,
        "partBytes": row.part_bytes,
        "partCount": row.part_count,
        "durationMs": row.duration_ms,
        "state": row.state,
        "complete": row.complete(),
        "createdAt": rfc3339(row.created_at),
        "scanStatus": row.scan_status,
    });
    if let Some(name) = &row.file_name {
        v["fileName"] = json!(name);
    }
    if let Some(parts) = stored_parts {
        v["storedParts"] = json!(parts);
        if !row.complete() {
            v["uploadExpiresAt"] = json!(rfc3339(
                row.created_at + chrono::Duration::hours(UNUSED_TTL_HOURS)
            ));
        }
    }
    v
}

fn storage_error(e: cf_object_storage::StorageError) -> Error {
    match e {
        cf_object_storage::StorageError::NotConfigured => {
            Error::reason(ErrorCode::FeatureDisabled, "MEDIA_STORAGE_NOT_CONFIGURED")
        }
        cf_object_storage::StorageError::Integrity => Error::code(ErrorCode::IntegrityCheckFailed),
        _ => Error::code(ErrorCode::StorageUnavailable),
    }
}

fn require_storage(state: &AppState) -> Result<()> {
    if state.storage.configured() {
        Ok(())
    } else {
        Err(Error::reason(
            ErrorCode::FeatureDisabled,
            "MEDIA_STORAGE_NOT_CONFIGURED",
        ))
    }
}

/// Start an upload.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateMedia {
    pub kind: MediaKind,
    pub content_type: String,
    pub size_bytes: i64,
    #[serde(default)]
    pub duration_ms: Option<i32>,
    /// A document's file name (DOCUMENT only, required there; at most 200 characters).
    #[serde(default)]
    pub file_name: Option<String>,
}

/// A document's shown name: no path, no control characters, at most 200 characters.
pub fn clean_file_name(raw: &str) -> Result<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.chars().count() > MAX_FILE_NAME
        || base.chars().any(char::is_control)
    {
        return Err(Error::validation(
            "Give the document a file name of at most 200 characters",
        ));
    }
    Ok(base.to_string())
}

pub async fn create(
    state: &AppState,
    ctx: &TrustedContext,
    acting: &Acting,
    purpose: Purpose,
    req: CreateMedia,
) -> Result<Value> {
    require_storage(state)?;
    let content_type = req.content_type.trim().to_ascii_lowercase();
    if content_type.len() > 64 || !req.kind.accepts(&content_type) {
        return Err(Error::validation("This type of file isn't supported here"));
    }
    let content_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if req.size_bytes <= 0 || req.size_bytes > req.kind.max_bytes() {
        return Err(Error::validation(format!(
            "Files of this kind can be at most {} MB",
            req.kind.max_bytes() / (1024 * 1024)
        )));
    }
    if let Some(d) = req.duration_ms {
        if !(0..=3_600_000).contains(&d) {
            return Err(Error::validation("durationMs is out of range"));
        }
    }
    if req.kind == MediaKind::Video && req.duration_ms.is_none() {
        return Err(Error::validation("A video needs its durationMs"));
    }
    let file_name = match (req.kind, req.file_name.as_deref()) {
        (MediaKind::Document, _) if purpose != Purpose::Channel => {
            return Err(Error::validation(
                "Documents can be posted in channels only",
            ))
        }
        (MediaKind::Document, Some(name)) => Some(clean_file_name(name)?),
        (MediaKind::Document, None) => {
            return Err(Error::validation("A document needs its fileName"))
        }
        (_, Some(_)) => return Err(Error::validation("fileName is for documents only")),
        (_, None) => None,
    };
    let now = state.now();
    let key = format!(
        "social-media:{}:{}",
        ctx.scope.environment_id.simple(),
        acting.principal_id.simple()
    );
    if let Some(retry) = limits::hit(&state.db, &key, Window::Hour, UPLOADS_PER_HOUR, now).await? {
        return Err(Error::RateLimited {
            retry_after_seconds: retry,
        });
    }
    let parts = ((req.size_bytes + PART_BYTES - 1) / PART_BYTES) as i32;
    let id = Uuid::new_v4();
    db::exec(
        &state.db,
        "INSERT INTO messaging_social_media (id, tenant_id, application_id, environment_id, owner_principal_id, purpose, \
           kind, media_type, size_bytes, part_bytes, part_count, duration_ms, state, created_at, file_name, scan_status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'UPLOADING', $13, $14, $15)",
        vec![
            id.into(),
            ctx.scope.tenant_id.into(),
            ctx.scope.application_id.into(),
            ctx.scope.environment_id.into(),
            acting.principal_id.into(),
            purpose.as_str().into(),
            req.kind.as_str().into(),
            content_type.into(),
            req.size_bytes.into(),
            (PART_BYTES as i32).into(),
            parts.into(),
            req.duration_ms.into(),
            now.into(),
            file_name.into(),
            if scan_required(req.kind) {
                SCAN_PENDING
            } else {
                SCAN_NOT_REQUIRED
            }
            .into(),
        ],
    )
    .await?;
    let row = load(&state.db, ctx.scope.environment_id, id)
        .await?
        .ok_or(Error::code(ErrorCode::InternalError))?;
    crate::metrics::inc(
        "messaging_social_media_started_total",
        &[("purpose", purpose.as_str())],
    );
    Ok(view(&row, Some(&[])))
}

pub async fn load<C: ConnectionTrait>(
    db: &C,
    environment_id: Uuid,
    id: Uuid,
) -> Result<Option<MediaRow>> {
    Ok(db::one(
        db,
        &format!(
            "SELECT {COLUMNS} FROM messaging_social_media WHERE id = $1 AND environment_id = $2"
        ),
        vec![id.into(), environment_id.into()],
    )
    .await?)
}

/// The caller's own media of `purpose` (anything else is 404).
async fn owned(
    state: &AppState,
    ctx: &TrustedContext,
    acting: &Acting,
    purpose: Purpose,
    id: Uuid,
) -> Result<MediaRow> {
    load(&state.db, ctx.scope.environment_id, id)
        .await?
        .filter(|m| m.owner_principal_id == acting.principal_id && m.purpose == purpose.as_str())
        .ok_or_else(not_found)
}

/// Completed media of the caller of `purpose` and `kind`, for a new status / post.
pub async fn usable<C: ConnectionTrait>(
    db: &C,
    ctx: &TrustedContext,
    owner: Uuid,
    purpose: Purpose,
    id: Uuid,
) -> Result<MediaRow> {
    let row = load(db, ctx.scope.environment_id, id)
        .await?
        .filter(|m| m.owner_principal_id == owner && m.purpose == purpose.as_str())
        .ok_or_else(not_found)?;
    if !row.complete() {
        return Err(Error::reason(
            ErrorCode::AttachmentNotReady,
            "MEDIA_NOT_COMPLETE",
        ));
    }
    if row.infected() {
        return Err(Error::Code {
            code: ErrorCode::ContentRejected,
            reason: Some("MALWARE_DETECTED"),
            message: Some("This file failed the security check and can't be posted".into()),
        });
    }
    Ok(row)
}

#[derive(FromQueryResult)]
struct PartRow {
    part: i32,
    size_bytes: i32,
    sha256: String,
    stored_at: Option<DateTime<Utc>>,
}

async fn parts<C: ConnectionTrait>(db: &C, media: Uuid) -> Result<Vec<PartRow>> {
    Ok(db::all(
        db,
        "SELECT part, size_bytes, sha256, stored_at FROM messaging_social_media_parts WHERE media_id = $1 ORDER BY part",
        vec![media.into()],
    )
    .await?)
}

/// The parts the store holds (declared parts not yet seen stored are checked with HEAD).
async fn stored_parts(state: &AppState, row: &MediaRow) -> Result<Vec<i32>> {
    let mut out = Vec::new();
    for p in parts(&state.db, row.id).await? {
        if p.stored_at.is_some() {
            out.push(p.part);
            continue;
        }
        let meta = state
            .storage
            .head(&object_key(row.environment_id, row.id, p.part))
            .await
            .map_err(storage_error)?;
        if meta.is_some_and(|m| m.size == p.size_bytes as u64) {
            db::exec(
                &state.db,
                "UPDATE messaging_social_media_parts SET stored_at = $3 WHERE media_id = $1 AND part = $2 AND stored_at IS NULL",
                vec![row.id.into(), p.part.into(), state.now().into()],
            )
            .await?;
            out.push(p.part);
        }
    }
    Ok(out)
}

/// The caller's view of media: the owner (with the stored parts of an upload), or a reader
/// the status / channel gate admits.
pub async fn get(
    state: &AppState,
    ctx: &TrustedContext,
    acting: &Acting,
    purpose: Purpose,
    id: Uuid,
) -> Result<Value> {
    let row = load(&state.db, ctx.scope.environment_id, id)
        .await?
        .filter(|m| m.purpose == purpose.as_str())
        .ok_or_else(not_found)?;
    if row.owner_principal_id == acting.principal_id {
        let stored = if row.complete() {
            (0..row.part_count).collect()
        } else {
            require_storage(state)?;
            stored_parts(state, &row).await?
        };
        return Ok(view(&row, Some(&stored)));
    }
    if !readable(state, ctx, acting.principal_id, &row).await? {
        return Err(not_found());
    }
    Ok(view(&row, None))
}

/// Ask to upload one part.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartRequest {
    /// Lower-case hex SHA-256 of the part's bytes.
    pub sha256: String,
    /// The part's size (optional; must match the server's split when given).
    #[serde(default)]
    pub size_bytes: Option<i64>,
}

pub async fn part_upload(
    state: &AppState,
    ctx: &TrustedContext,
    acting: &Acting,
    purpose: Purpose,
    id: Uuid,
    part: i32,
    req: PartRequest,
) -> Result<Value> {
    require_storage(state)?;
    let row = owned(state, ctx, acting, purpose, id).await?;
    if row.complete() {
        return Err(Error::reason(ErrorCode::Conflict, "MEDIA_ALREADY_COMPLETE"));
    }
    if part < 0 || part >= row.part_count {
        return Err(Error::validation("No such part of this upload"));
    }
    let sha = req.sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::validation("sha256 must be 64 hex characters"));
    }
    let size = row.part_size(part);
    if req.size_bytes.is_some_and(|s| s != size) {
        return Err(Error::validation(format!(
            "Part {part} must be {size} bytes"
        )));
    }
    let now = state.now();
    let existing: Option<PartRow> = db::one(
        &state.db,
        "SELECT part, size_bytes, sha256, stored_at FROM messaging_social_media_parts WHERE media_id = $1 AND part = $2",
        vec![row.id.into(), part.into()],
    )
    .await?;
    let key = object_key(row.environment_id, row.id, part);
    let stored = match &existing {
        Some(p) if p.stored_at.is_some() => true,
        Some(_) => state
            .storage
            .head(&key)
            .await
            .map_err(storage_error)?
            .is_some_and(|m| m.size == size as u64),
        None => false,
    };
    if stored {
        let same = existing.as_ref().is_some_and(|p| p.sha256 == sha);
        if !same {
            return Err(Error::reason(ErrorCode::Conflict, "PART_ALREADY_STORED"));
        }
        db::exec(
            &state.db,
            "UPDATE messaging_social_media_parts SET stored_at = coalesce(stored_at, $3) WHERE media_id = $1 AND part = $2",
            vec![row.id.into(), part.into(), now.into()],
        )
        .await?;
        return Ok(
            json!({ "part": part, "sizeBytes": size, "sha256": sha, "stored": true, "upload": Value::Null }),
        );
    }
    db::exec(
        &state.db,
        "INSERT INTO messaging_social_media_parts (media_id, part, size_bytes, sha256, declared_at) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (media_id, part) DO UPDATE SET sha256 = EXCLUDED.sha256, declared_at = EXCLUDED.declared_at \
           WHERE messaging_social_media_parts.stored_at IS NULL",
        vec![row.id.into(), part.into(), (size as i32).into(), sha.clone().into(), now.into()],
    )
    .await?;
    let w = state
        .storage
        .signed_write(&key, UPLOAD_TTL, now, size as u64, &sha, &row.media_type)
        .map_err(storage_error)?;
    Ok(json!({
        "part": part,
        "sizeBytes": size,
        "sha256": sha,
        "stored": false,
        "upload": {
            "method": w.method,
            "url": w.url,
            "headers": w.headers.iter().map(|(n, v)| json!({ "name": n, "value": v })).collect::<Vec<_>>(),
            "expiresAt": rfc3339(w.expires_at),
        },
    }))
}

pub async fn complete(
    state: &AppState,
    ctx: &TrustedContext,
    acting: &Acting,
    purpose: Purpose,
    id: Uuid,
) -> Result<Value> {
    require_storage(state)?;
    let row = owned(state, ctx, acting, purpose, id).await?;
    if row.complete() {
        let all: Vec<i32> = (0..row.part_count).collect();
        return Ok(view(&row, Some(&all)));
    }
    let stored = stored_parts(state, &row).await?;
    if stored.len() != row.part_count as usize {
        return Err(Error::Code {
            code: ErrorCode::AttachmentNotReady,
            reason: Some("PARTS_MISSING"),
            message: Some(format!(
                "The upload is incomplete ({} of {} parts)",
                stored.len(),
                row.part_count
            )),
        });
    }
    let first = state
        .storage
        .get(
            &object_key(row.environment_id, row.id, 0),
            row.part_size(0) as usize,
        )
        .await
        .map_err(storage_error)?
        .unwrap_or_default();
    let kind = row
        .media_kind()
        .ok_or(Error::code(ErrorCode::InternalError))?;
    if !sniff_matches(kind, &first[..first.len().min(32)]) {
        purge(state, &row).await?;
        return Err(Error::Code {
            code: ErrorCode::ContentRejected,
            reason: Some("MEDIA_NOT_RECOGNISED"),
            message: Some(
                "The file isn't a photo, video, voice note or document this app can show".into(),
            ),
        });
    }
    db::exec(
        &state.db,
        "UPDATE messaging_social_media SET state = 'COMPLETE', completed_at = $2, \
           next_scan_at = CASE WHEN scan_status = 'PENDING' THEN $2 END \
         WHERE id = $1 AND state = 'UPLOADING'",
        vec![row.id.into(), state.now().into()],
    )
    .await?;
    let mut row = load(&state.db, ctx.scope.environment_id, id)
        .await?
        .ok_or_else(not_found)?;
    if row.scan_status == SCAN_PENDING {
        // First attempt now; an unavailable scanner leaves it PENDING for the sweep.
        scan(state, &row).await?;
        row = load(&state.db, ctx.scope.environment_id, id)
            .await?
            .ok_or_else(not_found)?;
    }
    let all: Vec<i32> = (0..row.part_count).collect();
    Ok(view(&row, Some(&all)))
}

/// Reads every part of `row` back (each checked against its declared SHA-256) and
/// concatenates them. `None`: the store did not give them all back intact (retried later).
async fn read_all(state: &AppState, row: &MediaRow) -> Result<Option<Vec<u8>>> {
    let declared = parts(&state.db, row.id).await?;
    if declared.len() != row.part_count as usize {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(row.size_bytes.max(0) as usize);
    for p in declared {
        let got = match state
            .storage
            .get(
                &object_key(row.environment_id, row.id, p.part),
                p.size_bytes.max(0) as usize,
            )
            .await
        {
            Ok(Some(b)) => b,
            _ => return Ok(None),
        };
        if cf_object_storage::sha256_hex(&got) != p.sha256 {
            return Ok(None);
        }
        bytes.extend_from_slice(&got);
    }
    Ok(Some(bytes))
}

/// One scan of a PENDING document: CLEAN: readable; INFECTED: its bytes are deleted and it
/// is never read or posted again; scanner unavailable (or the bytes not readable from the
/// store): still PENDING, retried with back-off (fail closed). The scanner is the one of
/// MANAGED attachments (the shared scan gateway in production).
pub async fn scan(state: &AppState, row: &MediaRow) -> Result<&'static str> {
    use crate::attachments::scanner::ScanOutcome;
    if row.scan_status != SCAN_PENDING || !row.complete() {
        return Ok("skipped");
    }
    let now = state.now();
    let outcome = if row.size_bytes as usize > state.attachments.managed_scan_max_bytes {
        ScanOutcome::Unavailable("larger than the scanner accepts".into())
    } else {
        match read_all(state, row).await? {
            Some(bytes) => state.scanner.scan(&bytes).await,
            None => ScanOutcome::Unavailable("bytes not readable".into()),
        }
    };
    let result = match outcome {
        ScanOutcome::Clean => {
            db::exec(
                &state.db,
                "UPDATE messaging_social_media SET scan_status = 'CLEAN', scanned_at = $2, next_scan_at = NULL, \
                   scan_attempts = scan_attempts + 1 WHERE id = $1 AND scan_status = 'PENDING'",
                vec![row.id.into(), now.into()],
            )
            .await?;
            "clean"
        }
        ScanOutcome::Infected(_) => {
            db::exec(
                &state.db,
                "UPDATE messaging_social_media SET scan_status = 'INFECTED', scanned_at = $2, next_scan_at = NULL, \
                   scan_attempts = scan_attempts + 1 WHERE id = $1 AND scan_status = 'PENDING'",
                vec![row.id.into(), now.into()],
            )
            .await?;
            // The bytes go; the row stays so a post shows the removed placeholder.
            if state.storage.configured() {
                for part in 0..row.part_count {
                    if let Err(e) = state
                        .storage
                        .delete(&object_key(row.environment_id, row.id, part))
                        .await
                    {
                        tracing::warn!(error = %e, "infected channel document part not deleted yet");
                    }
                }
            }
            "infected"
        }
        ScanOutcome::Unavailable(_) => {
            db::exec(
                &state.db,
                "UPDATE messaging_social_media SET scan_attempts = scan_attempts + 1, \
                   next_scan_at = $2 + make_interval(secs => LEAST(30 * power(2, LEAST(scan_attempts, 6)), 3600)) \
                 WHERE id = $1 AND scan_status = 'PENDING'",
                vec![row.id.into(), now.into()],
            )
            .await?;
            "unavailable"
        }
    };
    crate::metrics::inc("messaging_social_media_scans_total", &[("result", result)]);
    Ok(result)
}

/// The sweep's scan pass: PENDING documents whose next attempt is due (at most `limit`).
/// They stay PENDING, never readable, for as long as the scanner is unavailable. Returns
/// how many were settled (CLEAN or INFECTED).
pub async fn scan_due(state: &AppState, now: DateTime<Utc>, limit: i64) -> Result<u64> {
    let rows: Vec<MediaRow> = db::all(
        &state.db,
        &format!(
            "SELECT {COLUMNS} FROM messaging_social_media \
              WHERE scan_status = 'PENDING' AND state = 'COMPLETE' \
                AND (next_scan_at IS NULL OR next_scan_at <= $1) \
              ORDER BY next_scan_at NULLS FIRST LIMIT $2"
        ),
        vec![now.into(), limit.into()],
    )
    .await?;
    let mut n = 0;
    for row in rows {
        if matches!(scan(state, &row).await?, "clean" | "infected") {
            n += 1;
        }
    }
    Ok(n)
}

/// Whether media is used by a live status (or a channel post, or an event's cover).
async fn in_use<C: ConnectionTrait>(db: &C, row: &MediaRow, now: DateTime<Utc>) -> Result<bool> {
    let n = if row.purpose == Purpose::Event.as_str() {
        db::scalar_i64(
            db,
            "SELECT count(*) FROM messaging_events WHERE cover_media_id = $1",
            vec![row.id.into()],
        )
        .await?
    } else if row.purpose == Purpose::Channel.as_str() {
        db::scalar_i64(
            db,
            "SELECT (SELECT count(*) FROM messaging_channel_posts WHERE media_id = $1) \
                  + (SELECT count(*) FROM messaging_channel_scheduled_posts WHERE media_id = $1) \
                  + (SELECT count(*) FROM messaging_channels WHERE avatar_media_id = $1)",
            vec![row.id.into()],
        )
        .await?
    } else {
        db::scalar_i64(
            db,
            "SELECT count(*) FROM messaging_statuses WHERE (media_id = $1 OR music_media_id = $1) AND expires_at > $2",
            vec![row.id.into(), now.into()],
        )
        .await?
    };
    Ok(n > 0)
}

/// Cancel an upload / remove unused media of the caller.
pub async fn cancel(
    state: &AppState,
    ctx: &TrustedContext,
    acting: &Acting,
    purpose: Purpose,
    id: Uuid,
) -> Result<Value> {
    let row = owned(state, ctx, acting, purpose, id).await?;
    if in_use(&state.db, &row, state.now()).await? {
        return Err(Error::reason(ErrorCode::Conflict, "MEDIA_IN_USE"));
    }
    purge(state, &row).await?;
    Ok(json!({ "mediaId": id, "deleted": true }))
}

/// Deletes the stored bytes of every part and then the rows. A store failure keeps the
/// rows (the sweep retries).
pub async fn purge(state: &AppState, row: &MediaRow) -> Result<()> {
    if state.storage.configured() {
        for part in 0..row.part_count {
            state
                .storage
                .delete(&object_key(row.environment_id, row.id, part))
                .await
                .map_err(storage_error)?;
        }
    }
    db::exec(
        &state.db,
        "DELETE FROM messaging_social_media WHERE id = $1",
        vec![row.id.into()],
    )
    .await?;
    Ok(())
}

/// Removes media nothing live uses any more: `ids` after their statuses ended.
pub async fn purge_if_unused(state: &AppState, environment_id: Uuid, ids: &[Uuid]) -> Result<()> {
    let now = state.now();
    for id in ids {
        if let Some(row) = load(&state.db, environment_id, *id).await? {
            if !in_use(&state.db, &row, now).await? {
                if let Err(e) = purge(state, &row).await {
                    tracing::warn!(error = %e, "status media purge deferred to the sweep");
                }
            }
        }
    }
    Ok(())
}

/// The sweep's media pass (at most `limit` media).
pub async fn purge_unused(state: &AppState, now: DateTime<Utc>, limit: i64) -> Result<u64> {
    let cutoff = now - chrono::Duration::hours(UNUSED_TTL_HOURS);
    let rows: Vec<MediaRow> = db::all(
        &state.db,
        &format!(
            "SELECT {COLUMNS} FROM messaging_social_media m WHERE \
               (m.state = 'UPLOADING' AND m.created_at < $1) \
            OR (m.purpose = 'STATUS' AND m.state = 'COMPLETE' AND NOT EXISTS (SELECT 1 FROM messaging_statuses s \
                  WHERE (s.media_id = m.id OR s.music_media_id = m.id) AND s.expires_at > $2) \
                AND m.created_at < $1) \
            OR (m.purpose = 'CHANNEL' AND m.state = 'COMPLETE' AND m.created_at < $1 \
                AND NOT EXISTS (SELECT 1 FROM messaging_channel_posts p WHERE p.media_id = m.id) \
                AND NOT EXISTS (SELECT 1 FROM messaging_channel_scheduled_posts sp WHERE sp.media_id = m.id) \
                AND NOT EXISTS (SELECT 1 FROM messaging_channels ch WHERE ch.avatar_media_id = m.id)) \
            OR (m.purpose = 'EVENT' AND m.state = 'COMPLETE' AND m.created_at < $1 \
                AND NOT EXISTS (SELECT 1 FROM messaging_events ev WHERE ev.cover_media_id = m.id)) \
             ORDER BY m.created_at LIMIT $3"
        ),
        vec![cutoff.into(), now.into(), limit.into()],
    )
    .await?;
    let mut n = 0;
    for row in rows {
        match purge(state, &row).await {
            Ok(()) => n += 1,
            Err(e) => {
                tracing::warn!(error = %e, "media purge failed; retried next pass");
                break;
            }
        }
    }
    Ok(n)
}

/// Whether `viewer` may read `row` (not the owner): channel media needs a post (or the
/// profile picture) of a channel whose posts (or details) the viewer may read (ADR 0072:
/// private channels, moderation); status media needs a live status using it that the
/// viewer passes the gate for.
pub async fn readable(
    state: &AppState,
    ctx: &TrustedContext,
    viewer: Uuid,
    row: &MediaRow,
) -> Result<bool> {
    if !row.readable_bytes() {
        return Ok(false);
    }
    if row.purpose == Purpose::Event.as_str() {
        return crate::calendar::cover_readable(state, row.environment_id, viewer, row.id).await;
    }
    if row.purpose == Purpose::Channel.as_str() {
        return super::channels::media_readable(state, ctx, viewer, row.id).await;
    }
    let statuses =
        super::status::using_media(&state.db, row.environment_id, row.id, state.now()).await?;
    if statuses.is_empty() {
        return Ok(false);
    }
    let gate = super::status::Gate::load(state, ctx, viewer, &statuses).await?;
    Ok(statuses.iter().any(|s| gate.allows(s)))
}

/// Short-lived signed reads of every part, after the gate.
pub async fn download_grants(
    state: &AppState,
    ctx: &TrustedContext,
    acting: &Acting,
    purpose: Purpose,
    id: Uuid,
) -> Result<Value> {
    require_storage(state)?;
    let row = load(&state.db, ctx.scope.environment_id, id)
        .await?
        .filter(|m| m.purpose == purpose.as_str())
        .ok_or_else(not_found)?;
    let allowed = if row.owner_principal_id == acting.principal_id {
        // The owner too: a document is read by nobody until it is scanned CLEAN.
        row.readable_bytes()
    } else {
        readable(state, ctx, acting.principal_id, &row).await?
    };
    if !allowed {
        return Err(not_found());
    }
    let now = state.now();
    let mut parts = Vec::with_capacity(row.part_count as usize);
    let mut expires = now;
    for part in 0..row.part_count {
        let signed = state
            .storage
            .signed_read(&object_key(row.environment_id, row.id, part), READ_TTL, now)
            .map_err(storage_error)?;
        expires = signed.expires_at;
        parts.push(json!({ "part": part, "sizeBytes": row.part_size(part), "url": signed.url }));
    }
    crate::metrics::inc(
        "messaging_social_media_grants_total",
        &[("purpose", purpose.as_str())],
    );
    Ok(json!({
        "mediaId": row.id,
        "contentType": row.media_type,
        "sizeBytes": row.size_bytes,
        "expiresAt": rfc3339(expires),
        "parts": parts,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_is_recognised_by_content() {
        assert!(sniff_matches(MediaKind::Image, &[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(sniff_matches(MediaKind::Image, b"\x89PNG\r\n\x1a\n0000"));
        assert!(!sniff_matches(MediaKind::Image, b"<svg xmlns="));
        assert!(sniff_matches(MediaKind::Video, b"\0\0\0\x18ftypmp42"));
        assert!(!sniff_matches(MediaKind::Video, b"GIF89a00000000"));
        assert!(sniff_matches(MediaKind::Audio, b"OggS\0\0"));
        assert!(sniff_matches(MediaKind::Audio, b"ID3\x04"));
    }

    #[test]
    fn content_types_follow_the_kind() {
        assert!(MediaKind::Video.accepts("video/webm;codecs=vp9"));
        assert!(!MediaKind::Video.accepts("image/png"));
        assert!(MediaKind::Audio.accepts("audio/webm"));
        assert!(!MediaKind::Image.accepts("image/svg+xml"));
        assert!(MediaKind::Document.accepts("application/pdf"));
        assert!(!MediaKind::Document.accepts("application/x-msdownload"));
        assert!(!MediaKind::Document.accepts("text/html"));
    }

    #[test]
    fn documents_are_recognised_and_executables_are_not() {
        assert!(sniff_matches(MediaKind::Document, b"%PDF-1.7\n"));
        assert!(sniff_matches(MediaKind::Document, b"PK\x03\x04\x14\0"));
        assert!(sniff_matches(
            MediaKind::Document,
            b"plain words, a csv,1,2"
        ));
        assert!(!sniff_matches(MediaKind::Document, b"MZ\x90\0\x03\0"));
        assert!(!sniff_matches(MediaKind::Document, b"\x7fELF\x02\x01"));
        assert!(!sniff_matches(MediaKind::Document, b"#!/bin/sh\n"));
        assert!(!sniff_matches(MediaKind::Document, b"bin\0ary"));
    }

    #[test]
    fn file_names_lose_their_path() {
        assert_eq!(clean_file_name("C:\\x\\report.pdf").unwrap(), "report.pdf");
        assert_eq!(clean_file_name("../../etc/passwd").unwrap(), "passwd");
        assert!(clean_file_name("..").is_err());
        assert!(clean_file_name("a\u{0}b.pdf").is_err());
        assert!(clean_file_name(&"x".repeat(201)).is_err());
    }

    #[test]
    fn keys_are_valid_object_keys() {
        let k = object_key(Uuid::new_v4(), Uuid::new_v4(), 3);
        assert!(cf_object_storage::valid_key(&k), "{k}");
    }
}
