// The portal's /api/session route handlers: the refresh token only ever lives in an
// httpOnly, Secure, SameSite=Strict __Host- cookie; the browser only gets access tokens.
import assert from "node:assert/strict";
import test from "node:test";

import { clearedCookie, handleRefresh, handleSignOut, handleStore, readCookie, REFRESH_COOKIE, refreshCookie } from "../src/lib/partner/session-handlers.ts";

const ORIGIN = "https://console.cfmeet.com";
const API = "https://api.cfmeet.example";
const RT = `cfpr_${"r".repeat(43)}`;
const RT2 = `cfpr_${"s".repeat(43)}`;
const AT = `cfps_${"a".repeat(43)}`;
const env = (extra = {}) => ({ apiBaseUrl: API, enabled: true, now: () => Date.parse("2026-12-04T00:00:00Z"), ...extra });

function req(path, { body, cookie, origin = ORIGIN, header = true, site = "same-origin", auth, method = "POST" } = {}) {
  const headers = new Headers({ "content-type": "application/json" });
  if (header) headers.set("x-cf-partner-portal", "1");
  if (origin) headers.set("origin", origin);
  if (site) headers.set("sec-fetch-site", site);
  if (cookie) headers.set("cookie", cookie);
  if (auth) headers.set("authorization", auth);
  return new Request(`${ORIGIN}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
}

function assertCookieFlags(setCookie) {
  assert.match(setCookie, /^__Host-cfpp_refresh=/);
  for (const flag of ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"]) assert.ok(setCookie.includes(flag), `${flag} missing in ${setCookie}`);
  assert.ok(!/Domain=/i.test(setCookie), "a __Host- cookie has no Domain");
}

test("store: sets the refresh cookie with strict flags and returns no token", async () => {
  const res = await handleStore(req("/api/session", { body: { refreshToken: RT, refreshTokenExpiresAt: "2026-12-05T00:00:00Z" } }), env());
  assert.equal(res.status, 204);
  const set = res.headers.get("set-cookie");
  assertCookieFlags(set);
  assert.ok(set.includes(`=${RT};`));
  assert.ok(set.includes("Max-Age=86400"));
  assert.equal(await res.text(), "");
});

test("store: refuses anything but a partner refresh token", async () => {
  for (const refreshToken of [AT, "cfmk_sbx_abc", "", 42]) {
    const res = await handleStore(req("/api/session", { body: { refreshToken } }), env());
    assert.equal(res.status, 400);
    assert.equal(res.headers.get("set-cookie"), null);
  }
});

test("CSRF: cross-site, foreign origin, missing header, or GET are refused", async () => {
  const body = { refreshToken: RT };
  assert.equal((await handleStore(req("/api/session", { body, origin: "https://evil.example", site: "cross-site" }), env())).status, 403);
  assert.equal((await handleStore(req("/api/session", { body, origin: "https://evil.example", site: null }), env())).status, 403);
  assert.equal((await handleStore(req("/api/session", { body, header: false }), env())).status, 403);
  assert.equal((await handleStore(req("/api/session", { body, origin: null, site: null }), env())).status, 403);
  assert.equal((await handleStore(req("/api/session", { method: "GET" }), env())).status, 405);
});

test("disabled portal: 404 everywhere", async () => {
  assert.equal((await handleStore(req("/api/session", { body: { refreshToken: RT } }), env({ enabled: false }))).status, 404);
  assert.equal((await handleRefresh(req("/api/session/refresh", { cookie: `${REFRESH_COOKIE}=${RT}` }), env({ enabled: false }))).status, 404);
});

test("refresh: rotates the cookie and answers only the access part", async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return new Response(JSON.stringify({ session: { sessionId: "s1", accessToken: AT, accessTokenExpiresAt: "2026-12-04T00:15:00Z", refreshToken: RT2, refreshTokenExpiresAt: "2027-01-03T00:00:00Z" } }), { status: 200, headers: { "x-request-id": "req-9" } });
  };
  const res = await handleRefresh(req("/api/session/refresh", { cookie: `other=1; ${REFRESH_COOKIE}=${RT}` }), env({ fetchImpl }));
  assert.equal(res.status, 200);
  assert.equal(calls[0].url, `${API}/v1/partner-auth/refresh`);
  assert.deepEqual(JSON.parse(calls[0].init.body), { refreshToken: RT });
  const body = await res.json();
  assert.deepEqual(body, { sessionId: "s1", accessToken: AT, accessTokenExpiresAt: "2026-12-04T00:15:00Z" });
  assert.ok(!JSON.stringify(body).includes("cfpr_"), "the refresh token never reaches the browser");
  const set = res.headers.get("set-cookie");
  assertCookieFlags(set);
  assert.ok(set.includes(`=${RT2};`));
  assert.equal(res.headers.get("cache-control"), "no-store");
});

test("refresh: no cookie or an expired session clears the cookie with 401", async () => {
  const none = await handleRefresh(req("/api/session/refresh"), env({ fetchImpl: async () => assert.fail("no upstream call") }));
  assert.equal(none.status, 401);
  assert.equal(none.headers.get("set-cookie"), clearedCookie());
  const expired = await handleRefresh(req("/api/session/refresh", { cookie: `${REFRESH_COOKIE}=${RT}` }), env({ fetchImpl: async () => new Response('{"error":{"code":"SESSION_EXPIRED"}}', { status: 401 }) }));
  assert.equal(expired.status, 401);
  assert.match(expired.headers.get("set-cookie"), /Max-Age=0/);
});

test("refresh: an unreachable gateway keeps the cookie", async () => {
  const res = await handleRefresh(req("/api/session/refresh", { cookie: `${REFRESH_COOKIE}=${RT}` }), env({ fetchImpl: async () => { throw new Error("down"); } }));
  assert.equal(res.status, 502);
  assert.equal(res.headers.get("set-cookie"), null);
});

test("sign-out: ends the gateway session with the bearer and clears the cookie", async () => {
  const calls = [];
  const res = await handleSignOut(req("/api/session/sign-out", { auth: `Bearer ${AT}`, cookie: `${REFRESH_COOKIE}=${RT}` }), env({ fetchImpl: async (url, init) => (calls.push({ url, init }), new Response(null, { status: 204 })) }));
  assert.equal(res.status, 204);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${API}/v1/partner-auth/sign-out`);
  assert.equal(calls[0].init.headers.Authorization, `Bearer ${AT}`);
  assert.match(res.headers.get("set-cookie"), /Max-Age=0/);
});

test("sign-out without an access token trades the cookie for one first", async () => {
  const urls = [];
  const fetchImpl = async (url) => {
    urls.push(url);
    if (url.endsWith("/refresh")) return new Response(JSON.stringify({ session: { accessToken: AT, refreshToken: RT2 } }), { status: 200 });
    return new Response(null, { status: 204 });
  };
  const res = await handleSignOut(req("/api/session/sign-out", { cookie: `${REFRESH_COOKIE}=${RT}` }), env({ fetchImpl }));
  assert.equal(res.status, 204);
  assert.deepEqual(urls, [`${API}/v1/partner-auth/refresh`, `${API}/v1/partner-auth/sign-out`]);
});

test("cookie helpers", () => {
  assert.equal(readCookie(`a=1; ${REFRESH_COOKIE}=${RT}; b=2`), RT);
  assert.equal(readCookie("a=1"), null);
  assert.equal(readCookie(null), null);
  assert.match(refreshCookie(RT, null), /Max-Age=2592000/);
  assert.match(refreshCookie(RT, "2000-01-01T00:00:00Z"), /Max-Age=0/);
});
