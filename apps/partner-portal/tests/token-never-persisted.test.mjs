// The partner access token lives in memory only; the refresh token goes once to the
// portal's own cookie handler. Nothing in the browser code writes tokens to Web Storage,
// document.cookie or the URL.
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createSessionManager } from "../src/lib/partner/token-store.ts";
import { isStorableValue, writePreference } from "../src/lib/partner/preferences.ts";

const AT = `cfps_${"a".repeat(43)}`;
const RT = `cfpr_${"r".repeat(43)}`;
const SRC = fileURLToPath(new URL("../src", import.meta.url));

function files(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : /\.(ts|tsx)$/.test(n) ? [p] : [];
  });
}

test("source: only preferences.ts touches Web Storage; nothing writes document.cookie", () => {
  for (const file of files(SRC)) {
    const text = readFileSync(file, "utf8");
    const rel = file.slice(SRC.length + 1).replace(/\\/g, "/");
    if (rel !== "lib/partner/preferences.ts") {
      assert.ok(!/\b(localStorage|sessionStorage)\b/.test(text), `${rel} must not use Web Storage`);
    }
    assert.ok(!/document\.cookie/.test(text), `${rel} must not touch document.cookie`);
    assert.ok(!/indexedDB/.test(text), `${rel} must not use IndexedDB`);
  }
});

test("preferences refuse token-like values", () => {
  const store = new Map();
  const fake = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
  writePreference("workspace", "0b8f3c1e-1111-4222-8333-944455556666", fake);
  assert.equal(store.size, 1);
  for (const v of [AT, RT, "cfmk_sbx_abc", "cfinv_abc", "has space"]) {
    assert.equal(isStorableValue(v), false, v);
    assert.throws(() => writePreference("workspace", v, fake));
  }
  assert.equal(store.size, 1);
});

test("session manager: tokens never reach storage, cookies or the URL", async () => {
  const forbidden = () => {
    throw new Error("storage must not be touched");
  };
  const trap = { getItem: forbidden, setItem: forbidden, removeItem: forbidden, clear: forbidden };
  const saved = { localStorage: globalThis.localStorage, sessionStorage: globalThis.sessionStorage };
  Object.defineProperty(globalThis, "localStorage", { value: trap, configurable: true });
  Object.defineProperty(globalThis, "sessionStorage", { value: trap, configurable: true });
  try {
    const posted = [];
    const fetchImpl = async (url, init) => {
      posted.push({ url, init });
      if (url.endsWith("/api/session/refresh")) return new Response(JSON.stringify({ sessionId: "s", accessToken: AT, accessTokenExpiresAt: new Date(Date.now() + 900_000).toISOString() }), { status: 200 });
      return new Response(null, { status: 204 });
    };
    const timers = [];
    const m = createSessionManager({ fetchImpl, locks: null, setTimer: (fn, ms) => (timers.push(ms), 1), clearTimer: () => {} });
    await m.establish({ sessionId: "s", accessToken: AT, accessTokenExpiresAt: new Date(Date.now() + 900_000).toISOString(), refreshToken: RT, refreshTokenExpiresAt: new Date(Date.now() + 86_400_000).toISOString() });
    assert.equal(m.getAccessToken(), AT);
    // The refresh token went once, in a POST body, to the portal's own handler.
    assert.equal(posted[0].url, "/api/session");
    assert.equal(posted[0].init.method, "POST");
    assert.equal(posted[0].init.credentials, "same-origin");
    assert.equal(JSON.parse(posted[0].init.body).refreshToken, RT);
    assert.ok(!posted[0].url.includes("cfp"));
    // ...and is not kept anywhere in the manager's state.
    assert.ok(!JSON.stringify(m.getSession()).includes("cfpr_"));
    // A silent refresh is scheduled about a minute before expiry.
    assert.ok(timers.at(-1) > 800_000 && timers.at(-1) <= 840_000, String(timers.at(-1)));
    assert.equal(await m.refresh(), AT);
    await m.signOut();
    assert.equal(m.getAccessToken(), null);
    assert.equal(posted.at(-1).url, "/api/session/sign-out");
    assert.equal(posted.at(-1).init.headers.Authorization, `Bearer ${AT}`);
  } finally {
    Object.defineProperty(globalThis, "localStorage", { value: saved.localStorage, configurable: true });
    Object.defineProperty(globalThis, "sessionStorage", { value: saved.sessionStorage, configurable: true });
  }
});

test("session manager: a failed refresh drops the session; concurrent refreshes share one request", async () => {
  let calls = 0;
  let release;
  const gate = new Promise((r) => (release = r));
  const m = createSessionManager({
    locks: null,
    setTimer: () => 1,
    clearTimer: () => {},
    fetchImpl: async () => {
      calls++;
      await gate;
      return new Response("{}", { status: 401 });
    },
  });
  const a = m.refresh();
  const b = m.refresh();
  release();
  assert.equal(await a, null);
  assert.equal(await b, null);
  assert.equal(calls, 1);
  assert.equal(m.getAccessToken(), null);
});
