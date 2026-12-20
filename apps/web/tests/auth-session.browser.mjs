import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createServer } from "node:http";
import { promisify } from "node:util";
import { after, before, test } from "node:test";
import { chromium } from "playwright";

const production = process.env.AUTH_WEB_MODE === "production";
const port = 5100 + Math.floor(Math.random() * 500);
const base = production ? "https://www.cfmeet.com" : `http://127.0.0.1:${port}`;
const email = production ? process.env.AUTH_WEB_EMAIL : "auth-browser@example.test";
const api = production ? "https://api.cfmeet.com" : "http://localhost:8080";
const localCode = "057319";
const profile = { id: "00000000-0000-4000-8000-000000000001", email, username: "browser", role: "user", status: "ACTIVE" };
let web;
let authority;
let browser;
let unavailable = false;
let exchangeCount = 0;
let tokenId = 0;
const access = new Map();
const refresh = new Map();

function issue(session = { ended: false }) {
  const token = () => `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + 3600, jti: ++tokenId,
  })).toString("base64url")}.test`;
  const accessToken = token();
  const refreshToken = token();
  access.set(accessToken, session);
  refresh.set(refreshToken, session);
  return { access_token: accessToken, refresh_token: refreshToken, user: profile };
}

function mockAuthority() {
  return createServer(async (req, res) => {
    const respond = (status, data) => {
      res.writeHead(status, {
        "content-type": "application/json",
        "access-control-allow-origin": base,
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-headers": "authorization, content-type, idempotency-key, x-participant-token",
      });
      res.end(JSON.stringify(data));
    };
    if (req.method === "OPTIONS") return respond(200, {});
    const path = new URL(req.url, api).pathname;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {};
    const session = access.get(req.headers.authorization?.replace(/^Bearer /, ""));
    if (path === "/api/v1/auth/otp/request") return respond(200, { message: "Code sent" });
    if (path === "/api/v1/auth/otp/verify") {
      if (body.code !== localCode) return respond(401, { error: { code: "INVALID_OTP" } });
      return respond(200, { ...issue(), is_new_account: false });
    }
    if (path === "/api/v1/auth/oauth/google/exchange") {
      exchangeCount += 1;
      return respond(exchangeCount === 1 && body.exchange_code === "fixture-google-exchange" ? 200 : 401,
        exchangeCount === 1 ? issue() : {});
    }
    if (path === "/api/v1/auth/refresh") {
      if (unavailable) return respond(503, {});
      const owner = refresh.get(body.refresh_token);
      if (!owner || owner.ended) return respond(401, {});
      refresh.delete(body.refresh_token);
      return respond(200, issue(owner));
    }
    if (path === "/api/v1/users/me") return respond(session && !session.ended ? 200 : 401, profile);
    if (path === "/api/v1/auth/logout" && session && !session.ended) {
      session.ended = true;
      return respond(200, { message: "Signed out" });
    }
    return respond(404, { error: { code: "NOT_FOUND" } });
  });
}

before(async () => {
  if (!production) {
    authority = mockAuthority();
    await new Promise((resolve, reject) => authority.once("error", reject).listen(8080, resolve));
    web = spawn(process.execPath, ["node_modules/next/dist/bin/next", "start", "-p", String(port), "-H", "127.0.0.1"], {
      env: { ...process.env, NEXT_PUBLIC_API_URL: `${api}/api/v1`, ACCOUNT_API_INTERNAL_URL: `${api}/api/v1`, NEXT_TELEMETRY_DISABLED: "1" },
      stdio: "ignore",
    });
    let ready = false;
    for (let attempt = 0; attempt < 80 && !ready; attempt += 1) {
      ready = await fetch(`${base}/login`, { signal: AbortSignal.timeout(1000) }).then((r) => r.ok, () => false);
      if (!ready) await new Promise((resolve) => setTimeout(resolve, 250));
    }
    assert.ok(ready, "built web app did not start");
  }
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  web?.kill();
  authority?.closeAllConnections();
  authority?.close();
});

async function newBrowser() {
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultTimeout(25_000);
  await page.addLocatorHandler(page.getByTestId("push-reminder"), async (dialog) => {
    await dialog.getByRole("button", { name: "Not now", exact: true }).click();
  });
  return { context, page };
}

async function otp() {
  if (!production) return localCode;
  const { AUTH_WEB_SSH_TARGET, AUTH_WEB_REMOTE, AUTH_WEB_RUN_ID } = process.env;
  assert.match(AUTH_WEB_REMOTE, /^\/opt\/cfmeet-core\/production-releases\/[a-f0-9]{40}$/);
  assert.match(AUTH_WEB_RUN_ID, /^[0-9]{1,20}$/);
  const { stdout } = await promisify(execFile)("ssh", [
    "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", AUTH_WEB_SSH_TARGET,
    `python3 '${AUTH_WEB_REMOTE}/auth_web_fixture.py' '${AUTH_WEB_RUN_ID}'`,
  ], { timeout: 30_000 });
  const code = stdout.trim();
  assert.ok(/^\d{6}$/.test(code), "controlled OTP unavailable");
  return code;
}

async function dashboard(page) {
  await page.waitForURL(`${base}/dashboard`);
  await profileMenu(page).waitFor();
}

const profileMenu = (page) => page.getByTestId("profile-menu-toggle").filter({ visible: true }).first();

async function signIn(page, remember) {
  await page.goto(`${base}/login?next=%2Fdashboard`);
  await page.getByPlaceholder("you@example.com").fill(email);
  if (!remember) await page.locator("#remember-me").click();
  await page.getByRole("button", { name: "Continue with email", exact: true }).click();
  await page.getByRole("heading", { name: "Check your email" }).waitFor();
  await page.locator("input[autocomplete='one-time-code']").fill(await otp());
  const skip = page.getByRole("button", { name: "Skip for now" });
  await Promise.race([skip.waitFor(), page.waitForURL(`${base}/dashboard`)]);
  if (await skip.isVisible()) await skip.click();
  await dashboard(page);
}

async function signOut(page) {
  await profileMenu(page).click();
  await page.getByTestId("logout-open").filter({ visible: true }).click();
  const [logout] = await Promise.all([
    page.waitForResponse((response) =>
      response.url() === `${api}/api/v1/auth/logout` && response.request().method() === "POST"),
    page.getByTestId("logout-confirm").filter({ visible: true }).click(),
  ]);
  assert.ok(logout.ok(), "account authority did not revoke the signed-out session");
  await page.waitForURL(/\/login(?:\?|$)/);
}

function refreshResponse(page) {
  return page.waitForResponse((response) =>
    response.url() === `${base}/api/session/refresh` && response.request().method() === "POST");
}

test("orphaned hint is checked once and the login form stays usable", async () => {
  const { context, page } = await newBrowser();
  try {
    await context.addCookies([{ name: "cfm_session", value: "session", url: base, secure: production, sameSite: "Strict" }]);
    const paths = [];
    page.on("framenavigated", (frame) => {
      if (frame === page.mainFrame()) paths.push(new URL(frame.url()).pathname);
    });
    const [rejected] = await Promise.all([refreshResponse(page), page.goto(`${base}/login?next=%2Fdashboard`)]);
    assert.equal(rejected.status(), 401);
    await page.getByRole("button", { name: "Continue with email" }).waitFor();
    assert.ok(!(await context.cookies()).some((cookie) => cookie.name === "cfm_session"));
    assert.ok(!paths.includes("/dashboard"), "an orphaned hint opened the dashboard");
  } finally { await context.close(); }
});

test("OTP persists without a profile cache, rotates concurrently, and signs out only that browser", async () => {
  const first = await newBrowser();
  const second = await newBrowser();
  try {
    await signIn(first.page, true);
    const cookie = (await first.context.cookies()).find((value) => value.name === "cfm_rt");
    assert.ok(cookie?.httpOnly && cookie.path === "/api/session" && cookie.sameSite === "Strict" && cookie.expires > 0);
    if (production) assert.ok(cookie.secure);
    assert.equal(await first.page.evaluate(() => document.cookie.includes("cfm_rt=")), false);
    await first.page.evaluate(() => localStorage.removeItem("cosmic_user_info"));
    const tab = await first.context.newPage();
    await Promise.all([
      first.page.goto(`${base}/dashboard`),
      tab.goto(`${base}/login?next=%2Fdashboard`),
    ]);
    await Promise.all([dashboard(first.page), dashboard(tab)]);
    const rotated = (await first.context.cookies()).find((value) => value.name === "cfm_rt");
    assert.ok(rotated && rotated.value !== cookie.value, "the refresh cookie did not rotate");

    await signIn(second.page, false);
    const sessionCookie = (await second.context.cookies()).find((value) => value.name === "cfm_rt");
    assert.ok(sessionCookie?.httpOnly && sessionCookie.expires === -1);
    const signedOutTab = tab.waitForURL(/\/login(?:\?|$)/);
    await signOut(first.page);
    await signedOutTab;
    assert.ok(!(await first.context.cookies()).some((value) => value.name === "cfm_rt"));
    await second.page.reload();
    await dashboard(second.page);
    await signOut(second.page);
  } finally {
    await first.context.close();
    await second.context.close();
  }
});

test("revoked refresh returns an admitted browser to sign-in", { skip: production }, async () => {
  const { context, page } = await newBrowser();
  try {
    await signIn(page, true);
    const cookie = (await context.cookies()).find((value) => value.name === "cfm_rt");
    const session = refresh.get(cookie?.value);
    assert.ok(session);
    session.ended = true;
    const [rejected] = await Promise.all([refreshResponse(page), page.reload()]);
    assert.equal(rejected.status(), 401);
    await page.waitForURL(/\/login(?:\?|$)/);
    await page.getByRole("button", { name: "Continue with email" }).waitFor();
    assert.ok(!(await context.cookies()).some((value) => value.name === "cfm_rt"));
  } finally { await context.close(); }
});

test("refresh outage offers a retry and recovery keeps the existing session", { skip: production }, async () => {
  const { context, page } = await newBrowser();
  try {
    await signIn(page, true);
    unavailable = true;
    const [failed] = await Promise.all([refreshResponse(page), page.reload()]);
    assert.equal(failed.status(), 503);
    await page.getByTestId("app-unreachable").waitFor();
    assert.equal(new URL(page.url()).pathname, "/dashboard");
    assert.ok((await context.cookies()).some((cookie) => cookie.name === "cfm_rt"));
    unavailable = false;
    await page.getByRole("button", { name: "Try again" }).click();
    await dashboard(page);
  } finally {
    unavailable = false;
    await context.close();
  }
});

test("Google exchange establishes the same browser session and honors a safe return path", { skip: production }, async () => {
  const { context, page } = await newBrowser();
  try {
    await page.goto(`${base}/login`);
    await page.evaluate(() => sessionStorage.setItem("cfmeet:google-next", "/dashboard/settings"));
    await page.goto(`${base}/google/callback?exchange_code=fixture-google-exchange`);
    await page.waitForURL(`${base}/dashboard/settings`);
    await profileMenu(page).waitFor();
    assert.equal(exchangeCount, 1);
    assert.equal(new URL(page.url()).search, "");
    assert.ok((await context.cookies()).some((cookie) => cookie.name === "cfm_rt" && cookie.httpOnly));
  } finally { await context.close(); }
});

test("production Google sign-in starts a real provider authorization", { skip: !production }, async () => {
  const { context, page } = await newBrowser();
  try {
    await context.route("https://accounts.google.com/**", (route) => route.abort());
    await page.goto(`${base}/login`);
    const [request] = await Promise.all([
      page.waitForRequest((value) => new URL(value.url()).origin === "https://accounts.google.com"),
      page.getByRole("button", { name: "Continue with Google" }).click(),
    ]);
    assert.ok(new URL(request.url()).searchParams.get("state"), "provider redirect was missing OAuth state");
  } finally { await context.close(); }
});
