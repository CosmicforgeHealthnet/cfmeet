/**
 * Presentation rules: error -> message, retry policy, one-time secrets, badges, formats.
 *
 * Pure module (node tests load it with --experimental-strip-types).
 */
import type { Credential } from "./types.ts";

type ErrorLike = {
  status?: number;
  code?: string;
  message?: string;
  requestId?: string | null;
  retryAfterSeconds?: number | null;
  details?: Record<string, unknown> | null;
  kind?: string;
};

export type ErrorView = { title: string; detail: string; requestId: string | null; action: "signin" | "retry" | "reload" | "none" };

const CODES: Record<string, string> = {
  ORGANIZATION_RESTRICTED: "This workspace is restricted: only membership, billing-reference, closure and access-withdrawal changes are possible.",
  ORGANIZATION_SUSPENDED: "This workspace is suspended: it stays readable, but nothing can be changed.",
  ORGANIZATION_CLOSED: "This workspace is closed: it stays readable, but nothing can be changed.",
  VERSION_CONFLICT: "Someone changed this in the meantime. Reload and try again.",
  INVALID_STATE: "This action is not possible in the current state.",
  LAST_OWNER: "A workspace must keep one owner. Transfer ownership first.",
  ALREADY_MEMBER: "That person is already a member of this workspace.",
  INVITATION_PENDING: "An invitation for that email is already pending.",
  INVITATION_INVALID: "This invitation is invalid, expired, revoked or already used.",
  INVITATION_EMAIL_MISMATCH: "This invitation was sent to a different email address than the one you signed in with.",
  IDEMPOTENCY_KEY_REUSED: "This request was already submitted with different details. Start again.",
  POLICY_VIOLATION: "Platform or workspace policy does not allow this.",
  APPROVAL_EXPIRED: "The production approval has expired. Submit a new request.",
  PRODUCTION_ACCESS_REQUIRED: "This needs approved production access for the project.",
  CODE_INVALID: "That code is not right.",
  CODE_EXPIRED: "That code has expired or was used too many times. Request a new one.",
  SIGN_UP_TOKEN_EXPIRED: "Your sign-up took too long. Start again with your email.",
  ACCOUNT_EXISTS: "An account already exists for this email. Sign in instead.",
  ACCOUNT_SUSPENDED: "This partner account is suspended. Contact CF Meet support.",
  SSO_NOT_CONFIGURED: "Single sign-on is not set up for this email domain.",
  SSO_REQUIRED: "Your workspace requires single sign-on. Continue with SSO.",
  MFA_INVALID: "That authenticator code is not right.",
  IP_NOT_ALLOWED: "Your workspace only allows console access from approved networks.",
  SESSION_EXPIRED: "Your session has ended. Sign in again.",
  RESEND_LIMIT: "This invitation was resent too often today. Try again tomorrow.",
};

export function describeError(error: unknown): ErrorView {
  const e = (error ?? {}) as ErrorLike;
  const requestId = e.requestId ?? null;
  if (e.kind === "unavailable") return { title: "The Partner API isn't configured", detail: e.message ?? "", requestId: null, action: "none" };
  if (e.kind === "network") {
    return { title: "Can't reach CF Meet", detail: "Check your connection and try again. If it keeps happening, see the status page.", requestId: null, action: "retry" };
  }
  const code = e.code ?? "";
  if (code === "CODE_INVALID" && typeof e.details?.attemptsRemaining === "number") {
    const n = e.details.attemptsRemaining as number;
    return { title: "That code is not right", detail: `${n} attempt${n === 1 ? "" : "s"} left.`, requestId, action: "none" };
  }
  if (CODES[code]) return { title: titleFor(e.status), detail: CODES[code], requestId, action: code === "VERSION_CONFLICT" ? "reload" : code === "SESSION_EXPIRED" ? "signin" : "none" };
  switch (e.status) {
    case 401:
      return { title: "Please sign in again", detail: "Your session has ended.", requestId, action: "signin" };
    case 403:
      return { title: "You don't have permission for this", detail: "Your role in this workspace doesn't include it. Ask a workspace owner.", requestId, action: "none" };
    case 404:
      return { title: "Not found", detail: "It may have been deleted, or it belongs to another workspace.", requestId, action: "reload" };
    case 409:
    case 422:
      return { title: titleFor(e.status), detail: e.message ?? "", requestId, action: "none" };
    case 429: {
      const wait = e.retryAfterSeconds;
      return { title: "Slow down a little", detail: wait != null ? `Too many requests. Try again in ${wait} s.` : "Too many requests. Try again shortly.", requestId, action: "retry" };
    }
    case 400:
      return { title: "Check what you entered", detail: e.message ?? "Something in the form isn't right.", requestId, action: "none" };
    case 502:
    case 503:
    case 504:
      return { title: "The service is busy", detail: e.message ?? "Try again in a few minutes.", requestId, action: "retry" };
    default:
      return { title: "Something went wrong", detail: e.message ?? "Try again.", requestId, action: "retry" };
  }
}

function titleFor(status: number | undefined): string {
  if (status === 409) return "That conflicts with something";
  if (status === 422) return "Not allowed by policy";
  if (status === 401) return "Sign-in problem";
  if (status === 403) return "Not allowed";
  if (status === 410) return "Expired";
  return "That isn't possible";
}

/** Reads only: retry network failures, 429 and 502/503/504 (at most `max` times). */
export function shouldRetryQuery(failureCount: number, error: unknown, max = 2): boolean {
  const e = (error ?? {}) as ErrorLike;
  if (failureCount >= max) return false;
  if (e.kind === "network") return true;
  return e.status === 429 || e.status === 502 || e.status === 503 || e.status === 504;
}

export type OneTimeSecret = { kind: "secret"; value: string } | { kind: "redacted" };

/** A one-time secret field (`secret`, `signingSecret`, `token`, `clientSecret`): never twice. */
export function oneTimeSecret(value: unknown): OneTimeSecret {
  return typeof value === "string" && value.length > 0 ? { kind: "secret", value } : { kind: "redacted" };
}

export type Tone = "ok" | "warn" | "bad" | "muted" | "info";

export function statusTone(status: string | null | undefined): Tone {
  switch (status) {
    case "ACTIVE":
    case "SUCCEEDED":
    case "LIVE":
    case "APPROVED":
    case "ACCEPTED":
    case "VERIFIED":
    case "PASS":
    case "PUBLISHED":
    case "OPERATIONAL":
    case "RESOLVED":
      return "ok";
    case "PENDING":
    case "DELIVERING":
    case "RETRY_SCHEDULED":
    case "SUSPENDED":
    case "DISABLED":
    case "PRODUCTION_REQUESTED":
    case "UNDER_REVIEW":
    case "NEEDS_INFO":
    case "ROTATION_OVERLAP":
    case "NOT_YET_VALID":
    case "WARNING":
    case "WARN":
    case "UNVERIFIED":
    case "SUBMITTED":
    case "IN_REVIEW":
    case "DEGRADED":
    case "WAITING_ON_PARTNER":
    case "RESTRICTED":
      return "warn";
    case "FAILED":
    case "FAIL":
    case "REVOKED":
    case "CLOSED":
    case "DELETED":
    case "REJECTED":
    case "EXPIRED":
    case "EXHAUSTED":
    case "OUTAGE":
    case "SUPERSEDED":
      return "bad";
    case "OPEN":
    case "WAITING_ON_CF_MEET":
    case "SANDBOX":
    case "TEST":
      return "info";
    default:
      return "muted";
  }
}

/** HTTP status -> tone (2xx ok, 4xx warn, 5xx bad). */
export function httpTone(status: number | null | undefined): Tone {
  if (status == null) return "muted";
  if (status >= 500) return "bad";
  if (status >= 400) return "warn";
  if (status >= 200 && status < 300) return "ok";
  return "muted";
}

export function humanize(value: string | null | undefined): string {
  if (!value) return "—";
  const s = value.replace(/_/g, " ").toLowerCase();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Credential actions offered for a row (role checks are applied separately). */
export function credentialActions(credential: Pick<Credential, "status" | "effectiveState">): { rotate: boolean; suspend: boolean; resume: boolean; revoke: boolean } {
  const state = credential.effectiveState;
  if (credential.status === "REVOKED" || state === "REVOKED" || state === "EXPIRED") return { rotate: false, suspend: false, resume: false, revoke: false };
  if (state === "SUPERSEDED") return { rotate: false, suspend: false, resume: false, revoke: true };
  if (state === "SUSPENDED") return { rotate: false, suspend: false, resume: true, revoke: true };
  return { rotate: true, suspend: true, resume: false, revoke: true };
}

const DAY = 86_400_000;

/** "Unused 30+ days": the server's `unused` flag, else derived from last use / creation. */
export function isUnused(credential: Pick<Credential, "unused" | "lastUsedAt" | "lastAuthenticatedAt" | "createdAt">, now: number = Date.now()): boolean {
  if (typeof credential.unused === "boolean") return credential.unused;
  const last = credential.lastUsedAt ?? credential.lastAuthenticatedAt ?? credential.createdAt;
  if (!last) return false;
  const at = Date.parse(last);
  return !Number.isNaN(at) && now - at >= 30 * DAY;
}

export function canReplayDelivery(webhookStatus: string | null | undefined, delivery: { status: string }): boolean {
  return webhookStatus === "ACTIVE" && delivery.status !== "PENDING" && delivery.status !== "DELIVERING";
}

export const DELIVERY_STATUS_HELP: Record<string, string> = {
  PENDING: "Queued for delivery.",
  DELIVERING: "Being delivered now.",
  RETRY_SCHEDULED: "The endpoint failed; another attempt is scheduled.",
  SUCCEEDED: "The endpoint answered 2xx.",
  FAILED: "All attempts failed. It can be replayed.",
  CANCELLED: "Cancelled (the subscription was disabled or deleted).",
  SHADOW: "Recorded in shadow mode: nothing was sent.",
};

// ----------------------------------------------------------------------------- formats

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "—";
  const at = Date.parse(value);
  if (Number.isNaN(at)) return "—";
  return new Date(at).toLocaleString("en-GB", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export function formatRelative(value: string | null | undefined, now: number = Date.now()): string {
  if (!value) return "—";
  const at = Date.parse(value);
  if (Number.isNaN(at)) return "—";
  const diff = Math.round((now - at) / 1000);
  const abs = Math.abs(diff);
  const suffix = diff >= 0 ? "ago" : "from now";
  if (abs < 45) return diff >= 0 ? "just now" : "in a moment";
  if (abs < 3600) return `${Math.round(abs / 60)} min ${suffix}`;
  if (abs < 86400) return `${Math.round(abs / 3600)} h ${suffix}`;
  if (abs < 30 * 86400) return `${Math.round(abs / 86400)} d ${suffix}`;
  return formatTimestamp(value);
}

export function formatNumber(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "—";
  return n.toLocaleString("en-US");
}

export function formatPercent(ratio: number | null | undefined, digits = 1): string {
  if (ratio == null || !Number.isFinite(ratio)) return "—";
  return `${(ratio * 100).toFixed(digits)}%`;
}

export function formatMs(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return "—";
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds)) return "—";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  if (seconds < 86400) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86400).toFixed(1)} days`;
}

export function limitRatio(current: number | null | undefined, ceiling: number | null | undefined): number | null {
  if (current == null || ceiling == null || !Number.isFinite(current) || !Number.isFinite(ceiling) || ceiling <= 0) return null;
  return Math.min(1, Math.max(0, current / ceiling));
}

export function expiryFromLocalInput(value: string, now: number = Date.now()): { ok: true; iso: string | null } | { ok: false; reason: string } {
  if (!value) return { ok: true, iso: null };
  const at = Date.parse(value);
  if (Number.isNaN(at)) return { ok: false, reason: "Enter a valid date and time." };
  if (at <= now) return { ok: false, reason: "The expiry must be in the future." };
  return { ok: true, iso: new Date(at).toISOString() };
}

export function validateWebhookUrl(value: string): string | null {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return "Enter a full https:// URL.";
  }
  const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) return "Webhook endpoints must use HTTPS.";
  if (url.username || url.password) return "Do not put credentials in the endpoint URL.";
  return null;
}

/** Only http(s) links are rendered (never `javascript:` / `data:`). */
export function safeLink(value: string | null | undefined, base?: string): string | null {
  if (!value) return null;
  let url: URL;
  try {
    url = base ? new URL(value, `${base.replace(/\/+$/, "")}/`) : new URL(value);
  } catch {
    return null;
  }
  return url.protocol === "https:" || url.protocol === "http:" ? url.toString() : null;
}

/** In-portal notification links: same-origin paths stay in the app, https opens outside. */
export function notificationTarget(link: string | null | undefined): { internal: string } | { external: string } | null {
  if (!link) return null;
  if (link.startsWith("/") && !link.startsWith("//")) return { internal: link };
  try {
    const url = new URL(link);
    if (url.origin === "https://console.cfmeet.com") return { internal: `${url.pathname}${url.search}` };
    if (url.protocol === "https:") return { external: url.toString() };
  } catch {
    return null;
  }
  return null;
}

/** ISO timestamp `hours` before `now` (UTC). */
export function hoursAgo(now: number, hours: number): string {
  return new Date(now - hours * 3_600_000).toISOString();
}

/** RFC 4180 CSV for client-side table exports. */
export function toCsv(rows: Record<string, unknown>[], columns: string[]): string {
  const cell = (v: unknown) => {
    const s = v == null ? "" : String(v);
    // Spreadsheet formula injection: prefix cells that start with = + - @.
    const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  return [columns.join(","), ...rows.map((r) => columns.map((c) => cell(r[c])).join(","))].join("\r\n");
}
