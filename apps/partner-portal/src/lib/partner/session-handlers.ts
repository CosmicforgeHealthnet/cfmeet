/**
 * The portal's own session route handlers (app/api/session/**), framework-free so they
 * can be tested with node's Request / Response.
 *
 * The refresh token (`cfpr_…`) only ever lives in an httpOnly, Secure, SameSite=Strict,
 * `__Host-` cookie on the portal origin. These handlers are the only code that reads it:
 *
 *   POST /api/session           { refreshToken, refreshTokenExpiresAt } -> sets the cookie (204)
 *   POST /api/session/refresh   -> gateway POST /v1/partner-auth/refresh with the cookie's
 *                                  token; rotates the cookie; answers the ACCESS part only
 *   POST /api/session/sign-out  -> gateway POST /v1/partner-auth/sign-out (bearer from the
 *                                  request), always clears the cookie (204)
 *
 * CSRF: SameSite=Strict, plus every call must be same-origin (Origin or Sec-Fetch-Site)
 * and carry the X-CF-Partner-Portal header (a custom header forces a CORS preflight).
 *
 * Pure module (no `next/*` imports).
 */

export const REFRESH_COOKIE = "__Host-cfpp_refresh";
const SESSION_HEADER = "x-cf-partner-portal";
const REFRESH_TOKEN = /^cfpr_[A-Za-z0-9_-]{16,}$/;
const MAX_AGE_SECONDS = 30 * 24 * 60 * 60;

export type HandlerEnv = {
  /** Gateway base URL, or null when not configured. */
  apiBaseUrl: string | null;
  enabled: boolean;
  fetchImpl?: typeof fetch;
  now?: () => number;
};

export function refreshCookie(token: string, expiresAt: string | null | undefined, now: number = Date.now()): string {
  let maxAge = MAX_AGE_SECONDS;
  const at = expiresAt ? Date.parse(expiresAt) : NaN;
  if (!Number.isNaN(at)) maxAge = Math.max(0, Math.min(MAX_AGE_SECONDS, Math.floor((at - now) / 1000)));
  return `${REFRESH_COOKIE}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`;
}

export function clearedCookie(): string {
  return `${REFRESH_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`;
}

export function readCookie(header: string | null, name: string = REFRESH_COOKIE): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return part.slice(index + 1).trim() || null;
  }
  return null;
}

const NO_STORE = { "Cache-Control": "no-store", "Content-Type": "application/json" };

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(body === null ? null : JSON.stringify(body), { status, headers: { ...NO_STORE, ...extra } });
}

function error(status: number, code: string, message: string, extra: Record<string, string> = {}): Response {
  return json(status, { error: { code, message } }, extra);
}

/** Same-origin + custom header check. Returns an error response, or null when allowed. */
export function checkRequest(request: Request, env: HandlerEnv): Response | null {
  if (!env.enabled) return error(404, "NOT_FOUND", "Not found.");
  if (request.method !== "POST") return error(405, "METHOD_NOT_ALLOWED", "Use POST.", { Allow: "POST" });
  if (request.headers.get(SESSION_HEADER) !== "1") return error(403, "FORBIDDEN", "Missing portal header.");
  const site = request.headers.get("sec-fetch-site");
  if (site && site !== "same-origin") return error(403, "FORBIDDEN", "Cross-site request refused.");
  const origin = request.headers.get("origin");
  if (origin) {
    const own = new URL(request.url);
    const forwardedHost = request.headers.get("x-forwarded-host") ?? request.headers.get("host");
    let allowed = origin === own.origin;
    if (!allowed && forwardedHost) {
      try {
        allowed = new URL(origin).host === forwardedHost;
      } catch {
        allowed = false;
      }
    }
    if (!allowed) return error(403, "FORBIDDEN", "Cross-origin request refused.");
  } else if (!site) {
    return error(403, "FORBIDDEN", "Origin required.");
  }
  return null;
}

/** POST /api/session — store the refresh token in the cookie. */
export async function handleStore(request: Request, env: HandlerEnv): Promise<Response> {
  const refused = checkRequest(request, env);
  if (refused) return refused;
  let body: { refreshToken?: unknown; refreshTokenExpiresAt?: unknown };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return error(400, "VALIDATION_ERROR", "JSON body required.");
  }
  if (typeof body.refreshToken !== "string" || !REFRESH_TOKEN.test(body.refreshToken)) {
    return error(400, "VALIDATION_ERROR", "refreshToken must be a partner refresh token.");
  }
  const expiresAt = typeof body.refreshTokenExpiresAt === "string" ? body.refreshTokenExpiresAt : null;
  return new Response(null, {
    status: 204,
    headers: { "Cache-Control": "no-store", "Set-Cookie": refreshCookie(body.refreshToken, expiresAt, (env.now ?? Date.now)()) },
  });
}

/** POST /api/session/refresh — rotate through the gateway; answer only the access part. */
export async function handleRefresh(request: Request, env: HandlerEnv): Promise<Response> {
  const refused = checkRequest(request, env);
  if (refused) return refused;
  const token = readCookie(request.headers.get("cookie"));
  if (!token || !REFRESH_TOKEN.test(token)) {
    return error(401, "SESSION_EXPIRED", "Sign in again.", { "Set-Cookie": clearedCookie() });
  }
  if (!env.apiBaseUrl) return error(503, "PARTNER_API_UNAVAILABLE", "The Partner API is not configured.");
  const doFetch = env.fetchImpl ?? fetch;
  let upstream: Response;
  try {
    upstream = await doFetch(`${env.apiBaseUrl.replace(/\/+$/, "")}/v1/partner-auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ refreshToken: token }),
      cache: "no-store",
      redirect: "error",
    });
  } catch {
    // Keep the cookie: the gateway was unreachable, the session may still be valid.
    return error(502, "PARTNER_API_UNREACHABLE", "The Partner API could not be reached.");
  }
  const requestId = upstream.headers.get("x-request-id");
  const extra: Record<string, string> = requestId ? { "X-Request-Id": requestId } : {};
  if (upstream.status === 401 || upstream.status === 403) {
    return error(401, "SESSION_EXPIRED", "Sign in again.", { ...extra, "Set-Cookie": clearedCookie() });
  }
  if (!upstream.ok) return error(upstream.status >= 500 ? 502 : upstream.status, "REFRESH_FAILED", "The session could not be refreshed.", extra);
  let body: { session?: Record<string, unknown> };
  try {
    body = (await upstream.json()) as typeof body;
  } catch {
    return error(502, "REFRESH_FAILED", "Unexpected answer from the Partner API.", extra);
  }
  const s = body.session ?? {};
  if (typeof s.refreshToken !== "string" || !REFRESH_TOKEN.test(s.refreshToken) || typeof s.accessToken !== "string") {
    return error(502, "REFRESH_FAILED", "Unexpected answer from the Partner API.", extra);
  }
  return json(
    200,
    { sessionId: s.sessionId ?? null, accessToken: s.accessToken, accessTokenExpiresAt: s.accessTokenExpiresAt ?? null },
    { ...extra, "Set-Cookie": refreshCookie(s.refreshToken, typeof s.refreshTokenExpiresAt === "string" ? s.refreshTokenExpiresAt : null, (env.now ?? Date.now)()) },
  );
}

/** POST /api/session/sign-out — end the gateway session (best effort) and clear the cookie. */
export async function handleSignOut(request: Request, env: HandlerEnv): Promise<Response> {
  const refused = checkRequest(request, env);
  if (refused) return refused;
  const auth = request.headers.get("authorization") ?? "";
  let access = /^Bearer (cfps_[A-Za-z0-9_-]{16,})$/.exec(auth)?.[1] ?? null;
  const doFetch = env.fetchImpl ?? fetch;
  const base = env.apiBaseUrl?.replace(/\/+$/, "") ?? null;
  const refresh = readCookie(request.headers.get("cookie"));
  if (!access && base && refresh && REFRESH_TOKEN.test(refresh)) {
    // No access token in this tab (e.g. after a reload): trade the cookie for one so the
    // gateway session itself ends, not only this browser's cookie.
    try {
      const r = await doFetch(`${base}/v1/partner-auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ refreshToken: refresh }),
        cache: "no-store",
        redirect: "error",
      });
      if (r.ok) {
        const t = ((await r.json()) as { session?: { accessToken?: unknown } }).session?.accessToken;
        if (typeof t === "string") access = t;
      }
    } catch {
      // Best effort.
    }
  }
  if (access && base) {
    try {
      await doFetch(`${base}/v1/partner-auth/sign-out`, {
        method: "POST",
        headers: { Authorization: `Bearer ${access}`, Accept: "application/json" },
        cache: "no-store",
        redirect: "error",
      });
    } catch {
      // Best effort: the access token expires within 15 minutes and the cookie is gone.
    }
  }
  return new Response(null, { status: 204, headers: { "Cache-Control": "no-store", "Set-Cookie": clearedCookie() } });
}
