// Partner API client: bearer only for session operations, one refresh on 401, then
// sign-in; machine credentials refused; no cookies, no redirects.
import assert from "node:assert/strict";
import test from "node:test";

import { buildRequest, createPartnerClient, listOf, newIdempotencyKey, parseError } from "../src/lib/partner/client.ts";
import { portalEnabled, resolveApiBase } from "../src/lib/partner/config.ts";
import { buildCsp } from "../src/lib/partner/csp.ts";
import { describeError, isUnused, notificationTarget, oneTimeSecret, toCsv } from "../src/lib/partner/presentation.ts";

const BASE = "https://api.cfmeet.example";
const AT = `cfps_${"a".repeat(43)}`;
const AT2 = `cfps_${"b".repeat(43)}`;

test("session operations carry the partner bearer; anonymous ones carry none", () => {
  const r = buildRequest(BASE, { operation: "listOrganizations", query: { limit: 50, cursor: null } }, AT);
  assert.equal(r.url, `${BASE}/v1/organizations?limit=50`);
  assert.equal(r.headers.Authorization, `Bearer ${AT}`);
  const anon = buildRequest(BASE, { operation: "partnerRequestEmailCode", body: { email: "a@b.co" } }, null);
  assert.equal(anon.headers.Authorization, undefined);
  assert.throws(() => buildRequest(BASE, { operation: "listOrganizations" }, "cfmk_sbx_secret"), (e) => e.code === "MACHINE_CREDENTIAL_REFUSED");
  assert.throws(() => buildRequest(BASE, { operation: "listOrganizations" }, null), (e) => e.status === 401);
});

test("path parameters are encoded; Idempotency-Key only on POST/PUT", () => {
  const r = buildRequest(BASE, { operation: "createCredential", path: { environmentId: "e/1", serviceAccountId: "s 1" }, body: {}, idempotencyKey: newIdempotencyKey() }, AT);
  assert.equal(r.url, `${BASE}/v1/environments/e%2F1/service-accounts/s%201/credentials`);
  assert.match(r.headers["Idempotency-Key"], /^cfpp-/);
  assert.throws(() => buildRequest(BASE, { operation: "getProject", path: { projectId: "p" }, idempotencyKey: "k" }, AT));
  assert.throws(() => buildRequest(BASE, { operation: "getProject", path: {} }, AT), /missing path parameter/);
});

test("401: refresh once and retry; then hand over to sign-in", async () => {
  const seen = [];
  let unauth = 0;
  const client = createPartnerClient({
    baseUrl: BASE,
    getAccessToken: () => AT,
    refresh: async () => AT2,
    onUnauthenticated: () => unauth++,
    fetchImpl: async (url, init) => {
      seen.push(init);
      return seen.length === 1 ? new Response('{"error":{"code":"AUTHENTICATION_REQUIRED"}}', { status: 401 }) : new Response('{"items":[],"nextCursor":null}', { headers: { "x-request-id": "r1" } });
    },
  });
  const res = await client.request({ operation: "listOrganizations" });
  assert.equal(res.requestId, "r1");
  assert.equal(seen[1].headers.Authorization, `Bearer ${AT2}`);
  assert.equal(unauth, 0);
  for (const init of seen) {
    assert.equal(init.credentials, "omit");
    assert.equal(init.redirect, "error");
    assert.equal(init.cache, "no-store");
  }
  const always401 = createPartnerClient({ baseUrl: BASE, getAccessToken: () => AT, refresh: async () => null, onUnauthenticated: () => unauth++, fetchImpl: async () => new Response("{}", { status: 401 }) });
  await assert.rejects(always401.call({ operation: "listOrganizations" }), (e) => e.status === 401);
  assert.equal(unauth, 1);
});

test("signed out: no network call, sign-in", async () => {
  let calls = 0;
  let unauth = 0;
  const client = createPartnerClient({ baseUrl: BASE, getAccessToken: () => null, refresh: async () => null, onUnauthenticated: () => unauth++, fetchImpl: async () => (calls++, new Response("{}")) });
  await assert.rejects(client.call({ operation: "listOrganizations" }), (e) => e.kind === "session");
  assert.equal(calls, 0);
  assert.equal(unauth, 1);
});

test("errors keep code, requestId, details and Retry-After", () => {
  const e = parseError(401, new Headers({ "retry-after": "7" }), JSON.stringify({ error: { code: "CODE_INVALID", message: "x", requestId: "req-1", details: { attemptsRemaining: 2 } } }));
  assert.equal(e.code, "CODE_INVALID");
  assert.equal(e.requestId, "req-1");
  assert.equal(e.retryAfterSeconds, 7);
  assert.equal(describeError(e).detail, "2 attempts left.");
});

test("lists read items (data tolerated)", () => {
  assert.deepEqual(listOf({ items: [1], nextCursor: null }), [1]);
  assert.deepEqual(listOf({ data: [2] }), [2]);
  assert.deepEqual(listOf(undefined), []);
});

test("config: https only, default api.cfmeet.com, flag exactly true", () => {
  assert.deepEqual(resolveApiBase(undefined), { ok: true, baseUrl: "https://api.cfmeet.com", origin: "https://api.cfmeet.com" });
  assert.equal(resolveApiBase("http://api.cfmeet.com").ok, false);
  assert.equal(resolveApiBase("http://localhost:8080").ok, true);
  assert.equal(resolveApiBase(`${BASE}/api/v1`).ok, false);
  assert.equal(portalEnabled("true"), true);
  assert.equal(portalEnabled("1"), false);
  assert.equal(portalEnabled(undefined), false);
});

test("CSP: nonce scripts, connect-src only self + API, no framing", () => {
  const csp = buildCsp({ nonce: "abcdefghijklmnopqrstuvwx", dev: false, secure: true, apiOrigin: "https://api.cfmeet.com" });
  assert.match(csp, /script-src 'self' 'nonce-abcdefghijklmnopqrstuvwx' 'strict-dynamic'/);
  assert.match(csp, /connect-src 'self' https:\/\/api\.cfmeet\.com;/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.ok(!csp.includes("unsafe-eval"));
  assert.throws(() => buildCsp({ nonce: "x", dev: false, secure: true, apiOrigin: null }));
});

test("presentation helpers", () => {
  assert.deepEqual(oneTimeSecret("s3cret"), { kind: "secret", value: "s3cret" });
  assert.deepEqual(oneTimeSecret(undefined), { kind: "redacted" });
  const now = Date.parse("2026-12-04T00:00:00Z");
  assert.equal(isUnused({ unused: true }, now), true);
  assert.equal(isUnused({ lastUsedAt: "2026-10-01T00:00:00Z" }, now), true);
  assert.equal(isUnused({ lastUsedAt: "2026-12-01T00:00:00Z" }, now), false);
  assert.deepEqual(notificationTarget("/go-live"), { internal: "/go-live" });
  assert.deepEqual(notificationTarget("https://console.cfmeet.com/alerts?x=1"), { internal: "/alerts?x=1" });
  assert.equal(notificationTarget("javascript:alert(1)"), null);
  assert.equal(notificationTarget("//evil.example"), null);
  assert.equal(toCsv([{ a: "=SUM(1)", b: 'x,"y"' }], ["a", "b"]), `a,b\r\n'=SUM(1),"x,""y"""`);
});
