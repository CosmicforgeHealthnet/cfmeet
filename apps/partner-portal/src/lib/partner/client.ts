/**
 * Partner Portal HTTP client.
 *
 * - Origin: the public API Gateway only (NEXT_PUBLIC_PARTNER_API_BASE_URL).
 * - Auth: the partner access token (`cfps_…`) as `Authorization: Bearer`, held in memory
 *   only (token-store.ts). Anonymous operations (sign-in, status, changelog) send none.
 *   A machine credential (`cfmk_…`) is refused: it is never used in a browser.
 * - On 401: refresh once through the portal's own /api/session/refresh, retry once, then
 *   hand over to `onUnauthenticated` (redirect to /sign-in).
 * - No cookies to the gateway, no redirects, no caching.
 *
 * Pure module: no React, no `@/` imports (node tests load it with --experimental-strip-types).
 */
import { ANONYMOUS_OPERATIONS, PARTNER_OPERATIONS } from "./operations.ts";
import type { Method, OperationId } from "./operations.ts";

export type QueryValue = string | number | boolean | null | undefined;

export type RequestSpec = {
  operation: OperationId;
  path?: Record<string, string>;
  query?: Record<string, QueryValue>;
  body?: unknown;
  /** Sent as `Idempotency-Key` (creates, rotations). */
  idempotencyKey?: string;
  accept?: string;
};

export type BuiltRequest = { method: Method; url: string; headers: Record<string, string>; body?: string };

const IDEMPOTENCY_KEY = /^[\x21-\x7e]{1,128}$/;

export type ApiErrorKind = "http" | "network" | "unavailable" | "session";

export class PartnerApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly retryAfterSeconds: number | null;
  readonly details: Record<string, unknown> | null;
  readonly kind: ApiErrorKind;

  constructor(init: {
    status: number;
    code: string;
    message: string;
    requestId?: string | null;
    retryAfterSeconds?: number | null;
    details?: Record<string, unknown> | null;
    kind?: ApiErrorKind;
  }) {
    super(init.message);
    this.name = "PartnerApiError";
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId ?? null;
    this.retryAfterSeconds = init.retryAfterSeconds ?? null;
    this.details = init.details ?? null;
    this.kind = init.kind ?? "http";
  }
}

/** Accepts only a partner access token (`cfps_…`); refuses machine credentials. */
export function assertPartnerBearer(token: string | null | undefined): string {
  const value = (token ?? "").trim();
  if (value.startsWith("cfmk_")) {
    throw new PartnerApiError({
      status: 0,
      code: "MACHINE_CREDENTIAL_REFUSED",
      message: "A partner API key (cfmk_…) is never used in the browser.",
      kind: "session",
    });
  }
  if (!/^cfps_[A-Za-z0-9_-]{16,}$/.test(value)) {
    throw new PartnerApiError({ status: 401, code: "AUTHENTICATION_REQUIRED", message: "Sign in to the Partner Portal.", kind: "session" });
  }
  return value;
}

export function fillPath(template: string, params: Record<string, string> = {}): string {
  return template.replace(/\{([A-Za-z]+)\}/g, (_, name: string) => {
    const value = params[name];
    if (typeof value !== "string" || value.length === 0) throw new Error(`missing path parameter ${name}`);
    return encodeURIComponent(value);
  });
}

export function buildQuery(query: Record<string, QueryValue> = {}): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === "") continue;
    params.append(key, String(value));
  }
  const text = params.toString();
  return text ? `?${text}` : "";
}

/** Builds the gateway request (pure: no network). `token` is ignored for anonymous operations. */
export function buildRequest(baseUrl: string, spec: RequestSpec, token: string | null): BuiltRequest {
  const entry = PARTNER_OPERATIONS[spec.operation];
  if (!entry) throw new Error(`unknown operation ${String(spec.operation)}`);
  const [method, template] = entry;
  const headers: Record<string, string> = { Accept: spec.accept ?? "application/json" };
  if (!ANONYMOUS_OPERATIONS.has(spec.operation)) headers.Authorization = `Bearer ${assertPartnerBearer(token)}`;
  let body: string | undefined;
  if (spec.body !== undefined) {
    if (method === "GET") throw new Error(`${spec.operation} takes no request body`);
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(spec.body);
  }
  if (spec.idempotencyKey !== undefined) {
    if (method !== "POST" && method !== "PUT") throw new Error(`${spec.operation} does not take an Idempotency-Key`);
    if (!IDEMPOTENCY_KEY.test(spec.idempotencyKey)) throw new Error("invalid Idempotency-Key");
    headers["Idempotency-Key"] = spec.idempotencyKey;
  }
  const url = `${baseUrl.replace(/\/+$/, "")}${fillPath(template, spec.path)}${buildQuery(spec.query)}`;
  return body === undefined ? { method, url, headers } : { method, url, headers, body };
}

export function parseRetryAfter(value: string | null | undefined, now: number = Date.now()): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) return Number(trimmed);
  const at = Date.parse(trimmed);
  if (Number.isNaN(at)) return null;
  return Math.max(0, Math.ceil((at - now) / 1000));
}

type HeaderLike = { get(name: string): string | null };

/** Maps a non-2xx answer (`{"error":{code,message,requestId,details}}`) to a PartnerApiError. */
export function parseError(status: number, headers: HeaderLike, bodyText: string): PartnerApiError {
  let code = `HTTP_${status}`;
  let message = `The Partner API answered ${status}.`;
  let requestId: string | null = headers.get("x-request-id");
  let details: Record<string, unknown> | null = null;
  try {
    const parsed = JSON.parse(bodyText) as { error?: { code?: unknown; message?: unknown; requestId?: unknown; details?: unknown } };
    const error = parsed?.error;
    if (error && typeof error === "object") {
      if (typeof error.code === "string" && error.code) code = error.code;
      if (typeof error.message === "string" && error.message) message = error.message;
      if (typeof error.requestId === "string" && error.requestId) requestId = error.requestId;
      if (error.details && typeof error.details === "object") details = error.details as Record<string, unknown>;
    }
  } catch {
    // Not a contract error body (an edge page, an empty body): keep the defaults.
  }
  return new PartnerApiError({ status, code, message, requestId, details, retryAfterSeconds: parseRetryAfter(headers.get("retry-after")) });
}

export type ApiResult<T> = { data: T; requestId: string | null; replayed: boolean };

export type PartnerClientOptions = {
  baseUrl: string | null;
  /** The in-memory access token (null when signed out). */
  getAccessToken: () => string | null;
  /** Refreshes through /api/session/refresh; resolves the new access token or null. */
  refresh?: () => Promise<string | null>;
  /** Called once when the session cannot be recovered (redirect to /sign-in). */
  onUnauthenticated?: () => void;
  fetchImpl?: typeof fetch;
};

export function createPartnerClient(options: PartnerClientOptions) {
  const doFetch = options.fetchImpl ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));

  function unavailable(): PartnerApiError {
    return new PartnerApiError({
      status: 0,
      code: "PARTNER_API_UNAVAILABLE",
      message: "The Partner API is not configured for this deployment.",
      kind: "unavailable",
    });
  }

  async function attempt(spec: RequestSpec, token: string | null): Promise<Response> {
    if (!options.baseUrl) throw unavailable();
    const built = buildRequest(options.baseUrl, spec, token);
    try {
      return await doFetch(built.url, {
        method: built.method,
        headers: built.headers,
        body: built.body,
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
      });
    } catch {
      throw new PartnerApiError({
        status: 0,
        code: "PARTNER_API_UNREACHABLE",
        message: "The Partner API could not be reached. Check your connection and try again.",
        kind: "network",
      });
    }
  }

  async function send(spec: RequestSpec): Promise<Response> {
    const anonymous = ANONYMOUS_OPERATIONS.has(spec.operation);
    let token: string | null = null;
    if (!anonymous) {
      token = options.getAccessToken();
      if (!token && options.refresh) token = await options.refresh().catch(() => null);
      if (!token) {
        options.onUnauthenticated?.();
        assertPartnerBearer(token);
      }
    }
    let response = await attempt(spec, token);
    if (response.status === 401 && !anonymous) {
      const fresh = options.refresh ? await options.refresh().catch(() => null) : null;
      if (fresh) response = await attempt(spec, fresh);
      if (response.status === 401) options.onUnauthenticated?.();
    }
    if (!response.ok) throw parseError(response.status, response.headers, await response.text().catch(() => ""));
    return response;
  }

  async function request<T>(spec: RequestSpec): Promise<ApiResult<T>> {
    const response = await send(spec);
    const requestId = response.headers.get("x-request-id");
    const replayed = response.headers.get("idempotent-replayed") === "true";
    if (response.status === 204) return { data: undefined as T, requestId, replayed };
    const text = await response.text();
    return { data: (text ? JSON.parse(text) : undefined) as T, requestId, replayed };
  }

  return {
    configured: Boolean(options.baseUrl),
    request,
    call: async <T>(spec: RequestSpec): Promise<T> => (await request<T>(spec)).data,
    /** Raw download (usage export CSV). */
    download: async (spec: RequestSpec): Promise<{ blob: Blob; requestId: string | null }> => {
      const response = await send(spec);
      return { blob: await response.blob(), requestId: response.headers.get("x-request-id") };
    },
  };
}

export type PartnerClient = ReturnType<typeof createPartnerClient>;

/** A fresh Idempotency-Key for one user-initiated create. */
export function newIdempotencyKey(): string {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (c && typeof c.randomUUID === "function") return `cfpp-${c.randomUUID()}`;
  const bytes = new Uint8Array(16);
  c?.getRandomValues?.(bytes);
  return `cfpp-${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** List bodies are `{ items, nextCursor }`; `data` is accepted too (early drafts of the partner contract). */
export function listOf<T>(page: { items?: T[]; data?: T[] } | null | undefined): T[] {
  if (!page) return [];
  return page.items ?? page.data ?? [];
}
