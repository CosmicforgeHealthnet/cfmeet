/**
 * Browser session manager.
 *
 * - The access token (`cfps_…`) lives in this module's memory only: never in
 *   Web Storage, a cookie readable by script, or the URL.
 * - The refresh token (`cfpr_…`) is handed once to the portal's own route handler
 *   (POST /api/session) which stores it in an httpOnly, Secure, SameSite=Strict cookie,
 *   and is then dropped from memory. Refresh goes through POST /api/session/refresh.
 * - Refreshes are serialised across tabs (Web Locks) so two tabs never present the same
 *   refresh token (reuse would revoke the whole session family).
 * - A silent refresh is scheduled one minute before the access token expires.
 *
 * Pure module (node tests load it with --experimental-strip-types).
 */

export type AccessSession = { sessionId: string; accessToken: string; accessTokenExpiresAt: string };
export type FullSession = AccessSession & { refreshToken: string; refreshTokenExpiresAt: string };

type Fetch = typeof fetch;

/** Header the portal's session handlers require (with the Origin check) against CSRF. */
export const SESSION_HEADER = "X-CF-Partner-Portal";

export function createSessionManager(opts: {
  fetchImpl?: Fetch;
  /** Same-origin base ("" in the browser). */
  origin?: string;
  now?: () => number;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
  locks?: { request: (name: string, cb: () => Promise<unknown>) => Promise<unknown> } | null;
}) {
  const doFetch: Fetch = opts.fetchImpl ?? ((i, init) => fetch(i, init));
  const base = opts.origin ?? "";
  const now = opts.now ?? (() => Date.now());
  const setTimer = opts.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
  const clearTimer = opts.clearTimer ?? ((h) => clearTimeout(h as ReturnType<typeof setTimeout>));
  const locks =
    opts.locks === undefined
      ? ((globalThis as { navigator?: { locks?: { request: (n: string, cb: () => Promise<unknown>) => Promise<unknown> } } }).navigator?.locks ?? null)
      : opts.locks;

  let current: AccessSession | null = null;
  let timer: unknown = null;
  let inflight: Promise<string | null> | null = null;
  const listeners = new Set<(s: AccessSession | null) => void>();

  function emit() {
    for (const l of listeners) l(current);
  }

  function schedule() {
    if (timer) clearTimer(timer);
    timer = null;
    if (!current) return;
    const at = Date.parse(current.accessTokenExpiresAt);
    if (Number.isNaN(at)) return;
    const delay = Math.max(5_000, at - now() - 60_000);
    timer = setTimer(() => {
      void refresh();
    }, delay);
  }

  function set(session: AccessSession | null) {
    current = session ? { sessionId: session.sessionId, accessToken: session.accessToken, accessTokenExpiresAt: session.accessTokenExpiresAt } : null;
    schedule();
    emit();
  }

  function headers(extra: Record<string, string> = {}): Record<string, string> {
    return { "Content-Type": "application/json", Accept: "application/json", [SESSION_HEADER]: "1", ...extra };
  }

  async function doRefresh(): Promise<string | null> {
    let response: Response;
    try {
      response = await doFetch(`${base}/api/session/refresh`, {
        method: "POST",
        headers: headers(),
        credentials: "same-origin",
        cache: "no-store",
      });
    } catch {
      return current?.accessToken ?? null;
    }
    if (!response.ok) {
      set(null);
      return null;
    }
    const body = (await response.json()) as AccessSession;
    set(body);
    return body.accessToken;
  }

  /** One refresh at a time, per tab and across tabs. */
  function refresh(): Promise<string | null> {
    if (inflight) return inflight;
    const run = () => doRefresh();
    inflight = (locks ? (locks.request("cf-partner-portal-refresh", run) as Promise<string | null>) : run()).finally(() => {
      inflight = null;
    });
    return inflight;
  }

  /** After sign-in / sign-up: keep the access token, give the refresh token to the cookie handler. */
  async function establish(session: FullSession): Promise<void> {
    const response = await doFetch(`${base}/api/session`, {
      method: "POST",
      headers: headers(),
      credentials: "same-origin",
      cache: "no-store",
      body: JSON.stringify({ refreshToken: session.refreshToken, refreshTokenExpiresAt: session.refreshTokenExpiresAt }),
    });
    if (!response.ok) throw new Error("The session could not be stored. Try again.");
    set(session);
  }

  async function signOut(): Promise<void> {
    const token = current?.accessToken;
    set(null);
    try {
      await doFetch(`${base}/api/session/sign-out`, {
        method: "POST",
        headers: headers(token ? { Authorization: `Bearer ${token}` } : {}),
        credentials: "same-origin",
        cache: "no-store",
      });
    } catch {
      // The cookie is cleared on the next successful call; the access token is already gone.
    }
  }

  return {
    getAccessToken: () => current?.accessToken ?? null,
    getSession: () => current,
    set,
    refresh,
    establish,
    signOut,
    subscribe(listener: (s: AccessSession | null) => void) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}

export type SessionManager = ReturnType<typeof createSessionManager>;
