// ACC-019 / SEC-021: the web account session — access token in memory only, refresh token
// in an httpOnly SameSite=Strict cookie set by this app's own same-origin routes, single-flight
// refresh serialized across tabs, one-time migration of the legacy JS-readable cookies.
//   node --experimental-strip-types --test tests/account-session.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ACCESS_TOKEN_SKEW_MS,
  REFRESH_LOCK_NAME,
  SessionEndedError,
  SessionUnavailableError,
  createSessionManager,
  jwtExpiry,
} from "../src/lib/auth/session-core.ts";
import {
  HINT_COOKIE,
  REFRESH_COOKIE,
  accountRefreshUrl,
  clearedSessionCookies,
  isSameOriginSessionRequest,
  readCookie,
  refreshCookieMaxAge,
  refreshOutcome,
  sessionCookies,
} from "../src/lib/auth/session-cookies.ts";

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (claims) => `${b64({ alg: "HS256" })}.${b64(claims)}.sig`;
const NOW = 1_800_000_000_000;
const fresh = (n = 1) => jwt({ exp: NOW / 1000 + 900, n });
const expired = () => jwt({ exp: NOW / 1000 - 10 });

const reply = (status, body = {}) => ({ ok: status >= 200 && status < 300, status, json: async () => body });

function harness({ hint = "persistent", responses = [], legacy = null, locks = null } = {}) {
  const calls = [];
  const state = { hint, legacy, cleared: 0 };
  const queue = [...responses];
  const manager = createSessionManager({
    now: () => NOW,
    readHint: () => state.hint,
    locks: () => locks,
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      const next = queue.shift();
      if (typeof next === "function") return next(url, init);
      if (!next) throw new Error("network down");
      return next;
    },
    legacy: state.legacy === null ? null : {
      read: () => state.legacy,
      clear: () => { state.legacy = null; state.cleared += 1; },
    },
  });
  return { manager, calls, state };
}

test("establish stores the refresh token through the same-origin route and keeps the access token in memory", async () => {
  const access = fresh();
  const refresh = fresh(2);
  const { manager, calls } = harness({ hint: null, responses: [reply(200, { success: true })] });
  const events = [];
  manager.subscribe((signedIn, change) => events.push([signedIn, change]));
  await manager.establish(access, refresh, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "/api/session");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.credentials, "same-origin");
  assert.equal(calls[0].init.headers["X-CF-Session"], "1", "custom header forces a CORS preflight cross-site");
  assert.deepEqual(JSON.parse(calls[0].init.body), { refresh_token: refresh, remember: true });
  assert.equal(manager.peekAccessToken(), access);
  assert.deepEqual(events, [[true, "signed_in"]]);
});

test("establish refuses a non-JWT refresh token and a failing session route", async () => {
  const { manager } = harness({ responses: [reply(403)] });
  await assert.rejects(manager.establish(fresh(), "not-a-token", false), SessionUnavailableError);
  await assert.rejects(manager.establish(fresh(), fresh(2), false), SessionUnavailableError);
  assert.equal(manager.peekAccessToken(), null);
});

test("signed-out visitors (no hint cookie) never hit the network", async () => {
  const { manager, calls } = harness({ hint: null });
  assert.equal(manager.hasSession(), false);
  assert.equal(await manager.getAccessToken(), null);
  assert.equal(calls.length, 0);
});

test("a reload mints a new access token through the refresh route; only the access token comes back", async () => {
  const access = fresh(3);
  const { manager, calls } = harness({ responses: [reply(200, { access_token: access })] });
  assert.equal(manager.hasSession(), true);
  assert.equal(await manager.getAccessToken(), access);
  assert.equal(calls[0].url, "/api/session/refresh");
  assert.equal(calls[0].init.body, "{}", "the refresh token is never in the request body: it is the httpOnly cookie");
  assert.equal(await manager.getAccessToken(), access, "a usable token is reused");
  assert.equal(calls.length, 1);
});

test("refresh is single-flight in a tab and serialized across tabs with the Web Lock", async () => {
  const lockNames = [];
  const locks = { request: async (name, cb) => { lockNames.push(name); return cb(); } };
  let release;
  const gate = new Promise((r) => { release = r; });
  const access = fresh(4);
  const { manager, calls } = harness({ locks, responses: [async () => { await gate; return reply(200, { access_token: access }); }] });
  const all = Promise.all([manager.refreshAccessToken(), manager.refreshAccessToken(), manager.getAccessToken()]);
  release();
  assert.deepEqual(await all, [access, access, access]);
  assert.equal(calls.length, 1, "refresh tokens are single-use: one call only");
  assert.deepEqual(lockNames, [REFRESH_LOCK_NAME]);
});

test("a token close to expiry is refreshed before use", async () => {
  const soon = jwt({ exp: (NOW + ACCESS_TOKEN_SKEW_MS - 1000) / 1000 });
  const next = fresh(5);
  const { manager, calls } = harness({ responses: [reply(200), reply(200, { access_token: next })] });
  await manager.establish(soon, fresh(6), false);
  assert.equal(manager.peekAccessToken(), null, "inside the skew window: not handed out");
  assert.equal(await manager.getAccessToken(), next);
  assert.equal(calls[1].url, "/api/session/refresh");
  const gone = harness({ responses: [reply(200)] });
  await gone.manager.establish(expired(), fresh(6), false);
  assert.equal(gone.manager.peekAccessToken(), null);
});

test("a rejected refresh ends the session (401) and notifies; an outage does not", async () => {
  const { manager } = harness({ responses: [reply(503), reply(401)] });
  const events = [];
  manager.subscribe((signedIn, change) => events.push([signedIn, change]));
  await assert.rejects(manager.refreshAccessToken(), SessionUnavailableError);
  assert.deepEqual(events, [], "503: the session may still be valid");
  await assert.rejects(manager.refreshAccessToken(), SessionEndedError);
  assert.deepEqual(events, [[false, "ended"]]);
  assert.equal(manager.peekAccessToken(), null);
});

test("getAccessToken answers null (signed out) when the refresh cookie was rejected", async () => {
  const { manager } = harness({ responses: [reply(401)] });
  assert.equal(await manager.getAccessToken(), null);
});

test("a malformed refresh answer is an outage, never a token", async () => {
  const { manager } = harness({ responses: [reply(200, { access_token: "nope" })] });
  await assert.rejects(manager.refreshAccessToken(), SessionUnavailableError);
});

test("clear removes the cookies through DELETE /api/session, the legacy cookies, and notifies", async () => {
  const { manager, calls, state } = harness({ responses: [reply(200), reply(204)], legacy: { accessToken: null, refreshToken: null, remember: false } });
  const events = [];
  manager.subscribe((signedIn, change) => events.push(change));
  await manager.establish(fresh(), fresh(2), false);
  await manager.clear();
  assert.equal(calls.at(-1).init.method, "DELETE");
  assert.equal(calls.at(-1).url, "/api/session");
  assert.equal(manager.peekAccessToken(), null);
  assert.ok(state.cleared >= 1);
  assert.deepEqual(events, ["signed_in", "signed_out"]);
});

test("forget (another tab signed out) drops the token without a network call", async () => {
  const { manager, calls } = harness({ responses: [reply(200)] });
  await manager.establish(fresh(), fresh(2), false);
  const events = [];
  manager.subscribe((s, change) => events.push(change));
  manager.forget();
  assert.equal(manager.peekAccessToken(), null);
  assert.equal(calls.length, 1);
  assert.deepEqual(events, ["signed_out_elsewhere"]);
});

test("logout orders cookie deletion after a pending rotation and discards its access token", async () => {
  let release;
  let started;
  const requested = new Promise((resolve) => { started = resolve; });
  const rotation = new Promise((resolve) => { release = resolve; });
  const { manager, calls } = harness({
    responses: [async () => { started(); return rotation; }, reply(204)],
  });
  const pending = manager.refreshAccessToken();
  const rejected = assert.rejects(pending, SessionEndedError);
  await requested;
  const logout = manager.clear();
  release(reply(200, { access_token: fresh() }));
  await Promise.all([logout, rejected]);
  assert.deepEqual(calls.map(({ init }) => init.method), ["POST", "DELETE"]);
  assert.equal(manager.peekAccessToken(), null);
  assert.equal(await manager.getAccessToken(), null);
});

test("a sign-in in another tab cannot reuse the previous account's token or profile key", async () => {
  const { manager } = harness({ responses: [reply(200), reply(200, { access_token: fresh(2) })] });
  await manager.establish(fresh(), fresh(3), true);
  const previous = manager.version();
  manager.replaceFromAnotherTab();
  assert.ok(manager.version() > previous);
  assert.equal(manager.peekAccessToken(), null);
  assert.equal(await manager.getAccessToken(), fresh(2));
});

test("legacy JS-readable cookies are migrated once into the httpOnly model, then erased", async () => {
  const legacyRefresh = fresh(7);
  const legacyAccess = fresh(8);
  const { manager, calls, state } = harness({
    hint: null,
    legacy: { accessToken: legacyAccess, refreshToken: legacyRefresh, remember: true },
    responses: [reply(200)],
  });
  assert.equal(manager.hasSession(), true, "a legacy refresh cookie still counts as a session");
  assert.equal(await manager.getAccessToken(), legacyAccess, "the legacy access token is kept in memory only");
  assert.equal(calls[0].url, "/api/session");
  assert.deepEqual(JSON.parse(calls[0].init.body), { refresh_token: legacyRefresh, remember: true });
  assert.equal(state.legacy, null, "legacy cookies removed after the move");
  assert.equal(manager.peekAccessToken(), legacyAccess);
});

test("parallel profile and API requests wait for the same legacy migration", async () => {
  let release;
  const rotation = new Promise((resolve) => { release = resolve; });
  const { manager, calls } = harness({
    hint: null, legacy: { accessToken: fresh(), refreshToken: fresh(2), remember: true },
    responses: [async () => rotation],
  });
  const results = Promise.all([manager.getAccessToken(), manager.getAccessToken()]);
  release(reply(200));
  assert.deepEqual(await results, [fresh(), fresh()]);
  assert.equal(calls.length, 1);
});

test("garbage legacy cookies are erased without being sent anywhere", async () => {
  const { manager, calls, state } = harness({ hint: null, legacy: { accessToken: "x", refreshToken: "y", remember: false } });
  assert.equal(await manager.getAccessToken(), null);
  assert.equal(calls.length, 0);
  assert.equal(state.legacy, null);
});

test("jwtExpiry reads exp without trusting anything else", () => {
  assert.equal(jwtExpiry(jwt({ exp: 42 })), 42);
  assert.equal(jwtExpiry(jwt({})), null);
  assert.equal(jwtExpiry("a.b"), null);
});

// ---- server half: cookies and request guard ------------------------------------------

test("the refresh cookie is HttpOnly, SameSite=Strict, scoped to /api/session and Secure on HTTPS", () => {
  const token = jwt({ exp: NOW / 1000 + 3600 });
  const [rt, hint] = sessionCookies({ refreshToken: token, persistent: true, secure: true, nowMs: NOW });
  assert.ok(rt.startsWith(`${REFRESH_COOKIE}=`));
  for (const part of ["HttpOnly", "SameSite=Strict", "Path=/api/session", "Secure", "Max-Age=3600"]) assert.ok(rt.includes(part), `${part} in ${rt}`);
  assert.ok(hint.startsWith(`${HINT_COOKIE}=persistent`));
  assert.ok(!hint.includes("HttpOnly"), "the hint is readable by script and carries no secret");
  assert.ok(!hint.includes(token), "the hint never carries the token");
  const [sessionOnly] = sessionCookies({ refreshToken: token, persistent: false, secure: false, nowMs: NOW });
  assert.ok(!sessionOnly.includes("Max-Age") && !sessionOnly.includes("Secure"), "browser-session cookie without remember me");
});

test("cookie lifetime never exceeds the token's expiry or 30 days", () => {
  assert.equal(refreshCookieMaxAge(jwt({ exp: NOW / 1000 + 100 }), NOW), 100);
  assert.equal(refreshCookieMaxAge(jwt({ exp: NOW / 1000 + 90 * 86400 }), NOW), 30 * 86400);
  assert.equal(refreshCookieMaxAge(jwt({ exp: NOW / 1000 - 5 }), NOW), 0);
});

test("clearing sets both cookies to Max-Age=0", () => {
  for (const c of clearedSessionCookies(true)) assert.ok(c.includes("Max-Age=0"), c);
});

const headers = (h) => ({ get: (k) => h[k.toLowerCase()] ?? null });

test("session routes accept only same-origin script requests (CSRF / login CSRF)", () => {
  const url = "https://meet.example/api/session";
  assert.equal(isSameOriginSessionRequest(headers({ "x-cf-session": "1", origin: "https://meet.example", "sec-fetch-site": "same-origin" }), url), true);
  assert.equal(isSameOriginSessionRequest(headers({ origin: "https://meet.example", "sec-fetch-site": "same-origin" }), url), false, "custom header required");
  assert.equal(isSameOriginSessionRequest(headers({ "x-cf-session": "1", origin: "https://evil.example", "sec-fetch-site": "cross-site" }), url), false);
  assert.equal(isSameOriginSessionRequest(headers({ "x-cf-session": "1", origin: "https://evil.example" }), url), false);
  assert.equal(isSameOriginSessionRequest(headers({ "x-cf-session": "1" }), url), false, "no Origin and no Sec-Fetch-Site: refused");
  assert.equal(
    isSameOriginSessionRequest(headers({ "x-cf-session": "1", origin: "https://meet.example", "x-forwarded-proto": "https", "x-forwarded-host": "meet.example" }), "http://internal:3000/api/session"),
    true,
    "behind the TLS-terminating proxy",
  );
});

test("refresh outcomes: 400/401 end the session, 429 rate limited, others unavailable", () => {
  assert.equal(refreshOutcome(200), "rotated");
  assert.equal(refreshOutcome(400), "ended");
  assert.equal(refreshOutcome(401), "ended");
  assert.equal(refreshOutcome(429), "rate_limited");
  assert.equal(refreshOutcome(502), "unavailable");
});

test("readCookie and the refresh URL", () => {
  assert.equal(readCookie("a=1; cfm_session=persistent; b=2", HINT_COOKIE), "persistent");
  assert.equal(readCookie("", HINT_COOKIE), null);
  assert.equal(accountRefreshUrl("https://api.example/api/v1/"), "https://api.example/api/v1/auth/refresh");
});

// ---- static guard: no bearer / refresh token in script-readable storage ----------------

const SRC = fileURLToPath(new URL("../src/", import.meta.url));
function* files(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) yield* files(path);
    else if (/\.(ts|tsx)$/.test(name) && !path.includes(`${join("types", "generated")}`)) yield path;
  }
}

test("no source file writes an account token to a JS-readable cookie, localStorage or sessionStorage", () => {
  const offenders = [];
  const write = /(Cookies\.set|document\.cookie\s*=|localStorage\.setItem|sessionStorage\.setItem)\s*\(?([^;\n]*)/g;
  for (const file of files(SRC)) {
    const text = readFileSync(file, "utf8");
    for (const m of text.matchAll(write)) {
      if (/(access|refresh)_?token|accessToken|refreshToken|bearer/i.test(m[2])) offenders.push(`${file}: ${m[0].trim()}`);
    }
  }
  assert.deepEqual(offenders, []);
  assert.equal(
    [...files(SRC)].some((f) => readFileSync(f, "utf8").includes("cookie.store")),
    false,
    "the pre-Section 17 cookie token store is gone",
  );
});

// ---------------------------------------------------------------- multi-device (ADR 0060)
import { createAccountDevice, proofStatement, sessionIdOf } from "../src/lib/auth/account-device-core.ts";
import { deviceProofOf } from "../src/lib/auth/session-cookies.ts";

function memoryDevice(api = {}) {
  const store = new Map();
  let current = null;
  const calls = [];
  const device = createAccountDevice({
    subtle: globalThis.crypto.subtle,
    randomBytes: (n) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
    load: async (a) => store.get(a) ?? null,
    save: async (a, d) => { store.set(a, d); },
    loadCurrent: async () => current,
    saveCurrent: async (a) => { current = a; },
    api: {
      declare: async (body) => { calls.push(["declare", body]); return { device: { deviceId: "d1", trust: "TRUSTED", state: "ACTIVE", keyThumbprint: "", deviceClass: "WEB", platform: "WEB", primary: false } }; },
      ...api,
    },
  });
  return { device, calls, stored: () => store.get(current), store };
}

const claimsJwt = (claims) => `h.${b64(claims)}.s`;

test("the browser device key is non-extractable and its proofs follow the server statement", async () => {
  const { device, calls, stored } = memoryDevice();
  const view = await device.declare(claimsJwt({ sub: "acct-a", sid: "11111111-2222-3333-4444-555555555555" }));
  assert.equal(view.deviceId, "d1");
  const s = stored();
  assert.equal(s.privateKey.extractable, false, "private key never exportable");
  assert.equal(s.sessionId, "11111111-2222-3333-4444-555555555555");
  const [, body] = calls[0];
  assert.equal(body.deviceClass, "WEB");
  assert.match(body.installationId, /^web-[A-Za-z0-9_-]{16,}$/);
  // The signature verifies over exactly the documented statement.
  const pub = await crypto.subtle.importKey("raw", Buffer.from(body.publicKey, "base64url"), { name: "Ed25519" }, true, ["verify"]);
  const thumb = Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from(body.publicKey, "base64url"))).toString("hex");
  const statement = proofStatement("DECLARE", thumb, s.sessionId, body.proof.issuedAt, body.proof.nonce);
  assert.ok(statement.startsWith("cfmeet-account-device-proof:v1\nDECLARE\n"));
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, pub, Buffer.from(body.proof.signature, "base64url"), new TextEncoder().encode(statement)));
  // Refresh proofs are bound to the declared sign-in, with a fresh nonce each time.
  const r1 = await device.refreshProof();
  const r2 = await device.refreshProof();
  assert.notEqual(r1.nonce, r2.nonce);
  const refreshStatement = proofStatement("REFRESH", thumb, s.sessionId, r1.issuedAt, r1.nonce);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, pub, Buffer.from(r1.signature, "base64url"), new TextEncoder().encode(refreshStatement)));
});

test("an undeclared browser sends no refresh proof; each account gets its own key", async () => {
  const { device, store } = memoryDevice();
  assert.equal(await device.refreshProof(), null);
  await device.declare(claimsJwt({ sub: "acct-a", sid: "s-a" }));
  await device.declare(claimsJwt({ sub: "acct-b", sid: "s-b" }));
  assert.notDeepEqual(store.get("acct-a").publicKey, store.get("acct-b").publicKey, "never one key for two accounts");
  assert.equal(store.get("acct-a").installationId === store.get("acct-b").installationId, false);
  assert.equal(sessionIdOf(claimsJwt({ sid: "abc" })), "abc");
  assert.equal(sessionIdOf("not-a-jwt"), null);
});

test("the session manager sends the device proof with the refresh", async () => {
  const sent = [];
  const token = claimsJwt({ exp: Math.floor(Date.now() / 1000) + 900 });
  const manager = createSessionManager({
    fetchImpl: async (url, init) => { sent.push([url, init]); return new Response(JSON.stringify({ access_token: token }), { status: 200 }); },
    readHint: () => "session",
    refreshProof: async () => ({ issuedAt: 1, nonce: "n", signature: "s" }),
  });
  await manager.refreshAccessToken();
  assert.deepEqual(JSON.parse(sent[0][1].body), { device_proof: { issuedAt: 1, nonce: "n", signature: "s" } });
  const plain = createSessionManager({
    fetchImpl: async (url, init) => { sent.push([url, init]); return new Response(JSON.stringify({ access_token: token }), { status: 200 }); },
    readHint: () => "session",
    refreshProof: async () => { throw new Error("no IndexedDB"); },
  });
  await plain.refreshAccessToken();
  assert.deepEqual(JSON.parse(sent[1][1].body), {}, "a failing proof provider never blocks the refresh");
});

test("the refresh route forwards only a well-formed device proof", () => {
  assert.deepEqual(deviceProofOf({ device_proof: { issuedAt: 5, nonce: "abc_-", signature: "xyz" } }), { issuedAt: 5, nonce: "abc_-", signature: "xyz" });
  for (const bad of [null, {}, { device_proof: "x" }, { device_proof: { issuedAt: "5", nonce: "a", signature: "b" } },
    { device_proof: { issuedAt: 5, nonce: "a b", signature: "b" } }, { device_proof: { issuedAt: 5, nonce: "a", signature: "x".repeat(200) } }]) {
    assert.equal(deviceProofOf(bad), null, JSON.stringify(bad));
  }
});

// ------------------------------------------------- automatic Messaging onboarding (closure)
import { messagingRealtimeOrigin } from "../src/lib/messaging/urls.ts";
import { browserDeviceLabel } from "../src/lib/auth/device-label.ts";

test("concurrent declarations of one sign-in send ONE request; a new sign-in reuses the browser key", async () => {
  let resolveDeclare;
  const { device, calls, store } = memoryDevice({
    declare: (body) => {
      calls.push(["declare", body]);
      return new Promise((r) => { resolveDeclare = () => r({ device: { deviceId: "d1", trust: "TRUSTED", state: "ACTIVE", keyThumbprint: "", deviceClass: "WEB", platform: "WEB", primary: false } }); });
    },
  });
  const token = claimsJwt({ sub: "acct-a", sid: "s-1" });
  const a = device.declare(token, "Chrome on macOS");
  const b = device.declare(token, "Chrome on macOS");
  while (!resolveDeclare) await new Promise((r) => setTimeout(r, 1));
  resolveDeclare();
  const [va, vb] = await Promise.all([a, b]);
  assert.equal(va.deviceId, "d1");
  assert.equal(vb.deviceId, "d1");
  assert.equal(calls.length, 1, "sign-in and Messaging share one declaration of the same sign-in");
  const first = store.get("acct-a");
  // The next sign-in on this browser: the same installation and key (never a new device).
  resolveDeclare = null;
  const c = device.declare(claimsJwt({ sub: "acct-a", sid: "s-2" }), "Chrome on macOS");
  while (!resolveDeclare) await new Promise((r) => setTimeout(r, 1));
  resolveDeclare();
  await c;
  assert.equal(calls.length, 2);
  assert.equal(calls[1][1].installationId, first.installationId);
  assert.equal(calls[1][1].publicKey, calls[0][1].publicKey);
  assert.equal(store.get("acct-a").sessionId, "s-2", "refresh proofs follow the newest sign-in");
});

test("a sign-in without a session id is never declared", async () => {
  const { device, calls } = memoryDevice();
  assert.equal(await device.declare(claimsJwt({ sub: "acct-a" })), null);
  assert.equal(calls.length, 0);
});

test("the email step-up of a pending link calls the account authority for that link", async () => {
  const seen = [];
  const { device } = memoryDevice({ emailCode: async (id) => { seen.push(id); return { linkId: id, status: "PENDING" }; } });
  await device.sendEmailCode("link-1");
  assert.deepEqual(seen, ["link-1"]);
});

test("live updates use the API origin when NEXT_PUBLIC_MESSAGING_URL is not configured", () => {
  // Production root cause of "Live updates unavailable": the build had no Messaging URL,
  // so the engine never opened a socket. The API origin serves /v1/realtime.
  assert.equal(messagingRealtimeOrigin(undefined, "https://api.cfmeet.com/api/v1"), "https://api.cfmeet.com");
  assert.equal(messagingRealtimeOrigin("", "https://api.cfmeet.com/api/v1"), "https://api.cfmeet.com");
  assert.equal(messagingRealtimeOrigin("https://rt.example.com/", "https://api.cfmeet.com/api/v1"), "https://rt.example.com");
  // Local development keeps realtime off unless configured (separate service ports).
  assert.equal(messagingRealtimeOrigin(undefined, "http://localhost:8080/api/v1"), "");
  assert.equal(messagingRealtimeOrigin(undefined, "https://user:pw@api.example.com/api/v1"), "");
  assert.equal(messagingRealtimeOrigin(undefined, "not a url"), "");
  assert.equal(messagingRealtimeOrigin(undefined, undefined), "");
});

test("device labels are short, readable and never identifiers", () => {
  assert.equal(browserDeviceLabel("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"), "Chrome on macOS");
  assert.equal(browserDeviceLabel("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"), "Firefox on Windows");
  assert.equal(browserDeviceLabel("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/141.0 Safari/537.36 Edg/141.0"), "Edge on Windows");
  assert.equal(browserDeviceLabel("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1"), "Safari on iOS");
  assert.equal(browserDeviceLabel(""), "Browser");
});

test("Messaging has no manual activation control; sign-in declares the browser device", () => {
  const ui = readFileSync(new URL("../src/components/messaging/MessagesContent.tsx", import.meta.url), "utf8");
  assert.ok(!/Turn on private messaging/.test(ui), "no 'Turn on private messaging' panel");
  assert.ok(!/data-testid="register-device"/.test(ui), "no activation button");
  assert.ok(/reason=secure_messaging/.test(ui), "an old sign-in goes through the standard sign-in flow");
  const engine = readFileSync(new URL("../src/lib/messaging/engine.ts", import.meta.url), "utf8");
  assert.ok(/void this\.autoEnroll\(\)/.test(engine), "the engine enrolls on its own");
  assert.ok(!/NO_DEVICE_TO_ADD/.test(engine), "a chat with someone not yet set up is pending, not an error");
  const auth = readFileSync(new URL("../src/services/auth.service.ts", import.meta.url), "utf8");
  assert.ok(/await declareThisBrowser\(response\.access_token\)/.test(auth), "every sign-in path declares the device");
});
