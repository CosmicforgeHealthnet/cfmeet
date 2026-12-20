// Production Chromium Messaging journey with isolated, passwordless fixture accounts.
// Both managed chat and the existing private-chat flow use real production services.
import assert from "node:assert/strict";
import test, { after } from "node:test";
import { readFileSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { chromium } from "playwright";

const WEB = (process.env.PROD_WEB_URL ?? "https://www.cfmeet.com").replace(/\/+$/, "");
const ACCOUNTS = JSON.parse(readFileSync(process.env.PROD_ACCOUNTS, "utf8"));
const EVIDENCE = process.env.PROD_EVIDENCE;
const T = 90_000;
const RUN = randomUUID().slice(0, 8);
const evidence = { web: WEB, startedAt: new Date().toISOString(), checks: {}, timings: {}, conflicts: [] };
const observed = new Set();
let browser;

const [A, B, C] = ACCOUNTS;
const label = (viewer, of) => viewer.labels[of.cfMeetId];

function pass(name, detail = {}) {
  evidence.checks[name] = { result: "PASS", ...detail };
  console.log(`PASS ${name}`);
}

after(async () => {
  await Promise.allSettled([...observed]);
  evidence.finishedAt = new Date().toISOString();
  if (EVIDENCE) writeFileSync(EVIDENCE, JSON.stringify(evidence, null, 2));
  await browser?.close();
});

const isRelay = (url, suffix) => {
  const { hostname, pathname } = new URL(url);
  return hostname === "api.cfmeet.com" && pathname.startsWith("/api/v2/messaging/relay/v1/") && suffix.test(pathname);
};
const isCommit = (response) => response.request().method() === "POST" && isRelay(response.url(), /\/conversations\/[^/]+\/mls\/commits$/);
const enumValue = (value) => typeof value === "string" && /^[A-Z][A-Z_0-9]{0,63}$/.test(value) ? value : null;

async function watchPage(ctx, name) {
  const page = await ctx.newPage();
  await page.addLocatorHandler(page.getByTestId("push-reminder"), async (reminder) => {
    await reminder.getByRole("button", { name: "Not now", exact: true }).click();
  });
  const errors = [];
  page.on("pageerror", () => { errors.push("browser-error"); });
  page.on("response", (response) => {
    if (response.status() !== 409 || response.request().method() !== "POST" || !isRelay(response.url(), /./)) return;
    const record = {
      browser: name,
      method: "POST",
      route: isCommit(response) ? "conversations/{id}/mls/commits" :
        isRelay(response.url(), /\/v1\/conversations$/) ? "conversations" : "other-messaging-relay",
      status: 409,
      code: null,
      reason: null,
    };
    evidence.conflicts.push(record);
    const read = response.json().then(({ error }) => {
      record.code = enumValue(error?.code);
      record.reason = enumValue(error?.reason);
    }).catch(() => {});
    observed.add(read);
    void read.finally(() => observed.delete(read));
  });
  return { ctx, page, errors, name };
}

async function signIn(who, name, token = who.refreshToken, dashboard = "messages") {
  const session = await watchPage(await browser.newContext(), name);
  const { ctx, page } = session;
  // This diagnostic reaches the rekey scenario on a production revision that still
  // requests more contact-list members than the API supports. Regular acceptance
  // goes through the browser's own requests.
  if (process.env.PROD_LEGACY_AUDIENCE_PROBE === "true") {
    await ctx.route((url) => url.hostname === "api.cfmeet.com" &&
      /^\/api\/v2\/communications\/contact-lists\/[a-f0-9-]{36}$/.test(url.pathname) &&
      url.searchParams.get("limit") === "200", async (route) => {
        if (route.request().method() !== "GET") return route.continue();
        const original = await route.fetch();
        const body = await original.json().catch(() => null);
        const probe = { status: original.status(), code: enumValue(body?.error?.code) };
        (evidence.audiencePageProbes ??= []).push(probe);
        if (original.status() !== 400) return route.fulfill({ response: original });
        const url = new URL(route.request().url());
        url.searchParams.set("limit", "100");
        await route.continue({ url: url.href });
      });
  }
  await page.goto(WEB, { waitUntil: "domcontentloaded" });
  const status = await page.evaluate(async ({ refreshToken, user }) => {
    const response = await fetch("/api/session", {
      method: "POST",
      headers: { "content-type": "application/json", "x-cf-session": "1" },
      body: JSON.stringify({ refresh_token: refreshToken, remember: false }),
    });
    if (response.ok && user?.id) localStorage.setItem("cosmic_user_info", JSON.stringify(user));
    return response.status;
  }, { refreshToken: token, user: who.user });
  assert.equal(status, 200, "controlled web session could not be established");
  session.started = Date.now();
  await page.goto(dashboard ? `${WEB}/dashboard/${dashboard}` : `${WEB}/dashboard`, { waitUntil: "domcontentloaded" });
  return session;
}

async function phase(page, p, timeout = T) {
  try {
    await page.waitForSelector(`[data-testid=device-state][data-phase=${p}]`, { timeout, state: "attached" });
  } catch (e) {
    const text = await page.locator("[data-testid=messages-page]").innerText().catch(() => "(no page)");
    throw new Error(`waiting for phase ${p}; the page shows:\n${text.slice(0, 1500)}`, { cause: e });
  }
}
const connected = (page, timeout = T) => page.locator("[data-testid=connection-state][data-connection=connected]").first().waitFor({ timeout, state: "attached" });

async function noManualActivation(page) {
  assert.equal(await page.locator("[data-testid=register-device]").count(), 0, "no activation button");
  const text = await page.locator("[data-testid=messages-page]").innerText();
  assert.ok(!/Turn on private messaging/i.test(text), "no 'Turn on private messaging' panel");
  assert.ok(!/Live updates unavailable/i.test(text), "no persistent live-updates warning");
}

async function startChat(page, contactLabel) {
  await page.getByTestId("new-conversation").click();
  const box = page.locator(`[data-testid=colleague][data-name="${contactLabel}"]`);
  await box.waitFor({ timeout: T, state: "attached" });
  await box.click();
  const dialog = page.locator("[data-testid=new-conversation-form]");
  try {
    await dialog.waitFor({ state: "detached", timeout: T });
  } catch (e) {
    const text = (await dialog.innerText().catch(() => "")).replace(/\s+/g, " ").slice(0, 400);
    throw new Error(`the new chat was not created; the dialog shows: ${text}; API failures: ${JSON.stringify(evidence.conflicts)}`, { cause: e });
  }
  await page.waitForSelector("[data-testid=conversation][data-profile=MANAGED]", { timeout: T });
}

async function openChat(page, nth = 0) {
  const item = page.locator("[data-testid=conversation-item][data-profile=MANAGED]").nth(nth);
  await item.waitFor({ timeout: T });
  await item.click();
  await page.waitForSelector("[data-testid=conversation][data-profile=MANAGED]", { timeout: T });
}

async function openChatWith(page, contactLabel) {
  const item = page.locator("[data-testid=conversation-item][data-profile=MANAGED]", { hasText: contactLabel }).first();
  await item.waitFor({ timeout: T });
  await item.click();
  await page.waitForSelector("[data-testid=conversation][data-profile=MANAGED]", { timeout: T });
}

async function send(page, text) {
  await page.fill("[data-testid=composer]", text);
  await page.click("[data-testid=send]");
}
const shown = (page, text, timeout = T) => page.locator("[data-testid=message-text]", { hasText: text }).first().waitFor({ timeout });
// Realtime receipts can advance directly to delivered before the test sees sent.
const sentOn = (page, text) => page.locator(
  "[data-testid=message][data-mine=true]:is([data-state=sent], [data-state=delivered])",
  { hasText: text },
).first().waitFor({ timeout: T });

test("production: managed messaging and private-chat device recovery after login", { timeout: 30 * 60_000 }, async () => {
  assert.ok(A && B && C, "three accounts");
  browser = await chromium.launch();

  // 1. Fresh accounts: Messaging is ready after sign-in, on its own; live updates connect.
  const a1 = await signIn(A, "a1");
  await phase(a1.page, "ready");
  evidence.timings.signInToReadyMs = Date.now() - a1.started;
  await connected(a1.page);
  await noManualActivation(a1.page);
  const b1 = await signIn(B, "b1");
  await phase(b1.page, "ready");
  await connected(b1.page);
  await noManualActivation(b1.page);
  pass("fresh_accounts_ready_automatically_web_only", { signInToReadyMs: evidence.timings.signInToReadyMs });
  pass("live_updates_connected_authenticated_websocket");

  // 2. Choose a contact → start chat → send → receive (both directions, realtime).
  await startChat(a1.page, label(A, B));
  const hello = `journey ${RUN} hello`;
  let t0 = Date.now();
  await send(a1.page, hello);
  await sentOn(a1.page, hello);
  await openChatWith(b1.page, label(B, A)).catch(() => openChat(b1.page));
  await shown(b1.page, hello);
  evidence.timings.sendToReceiveMs = Date.now() - t0;
  const reply = `journey ${RUN} reply`;
  t0 = Date.now();
  await send(b1.page, reply);
  await shown(a1.page, reply);
  evidence.timings.replyToReceiveMs = Date.now() - t0;
  pass("managed_contact_chat_send_receive", { sendToReceiveMs: evidence.timings.sendToReceiveMs, replyMs: evidence.timings.replyToReceiveMs });

  // 3. Offline recipient: B is away; A's messages are encrypted and queued; B catches up.
  await b1.page.close();
  const away = [1, 2].map((i) => `journey ${RUN} while away ${i}`);
  for (const m of away) await send(a1.page, m);
  await sentOn(a1.page, away[1]);
  b1.page = (await watchPage(b1.ctx, "b1-returning")).page;
  await b1.page.goto(`${WEB}/dashboard/messages`, { waitUntil: "load" });
  await phase(b1.page, "ready");
  await connected(b1.page);
  await openChatWith(b1.page, label(B, A)).catch(() => openChat(b1.page));
  for (const m of away) await shown(b1.page, m);
  pass("offline_recipient_receives_queued_messages", { messages: away.length });
  pass("returning_trusted_browser_starts_automatically");

  // 4. Network interruption: live updates drop and resume on their own.
  await a1.ctx.setOffline(true);
  await a1.page.locator("[data-testid=connection-state]:not([data-connection=connected])").first().waitFor({ timeout: T, state: "attached" });
  const during = `journey ${RUN} during outage`;
  await send(b1.page, during);
  await a1.ctx.setOffline(false);
  t0 = Date.now();
  await connected(a1.page);
  await shown(a1.page, during);
  evidence.timings.reconnectToMessageMs = Date.now() - t0;
  pass("reconnect_after_network_interruption", { reconnectToMessageMs: evidence.timings.reconnectToMessageMs });

  const c1 = await signIn(C, "c1");
  await phase(c1.page, "ready");
  await connected(c1.page);
  pass("third_fixture_ready_on_first_login");

  // A distinct rotating account session is used by each independent browser.
  const a2 = await signIn(A, "a2", A.additionalRefreshTokens[0]);
  await noManualActivation(a2.page);
  await phase(a2.page, "ready");
  await connected(a2.page);
  assert.equal(await a2.page.locator("[data-testid=account-link-code], [data-testid=link-email-code]").count(), 0, "no verification step");
  assert.equal(await a1.page.locator("[data-testid=incoming-link]").count(), 0, "the other browser is not asked to approve");
  pass("new_browser_trusted_by_sign_in");
  await openChatWith(a2.page, label(A, B)).catch(() => openChat(a2.page));
  // A's first browser still shows the chat with C (step 5): open the chat with B there too.
  await openChatWith(a1.page, label(A, B));
  const sync = `journey ${RUN} to both browsers`;
  await send(b1.page, sync);
  await shown(a1.page, sync);
  await shown(a2.page, sync, 2 * T);
  pass("two_trusted_browsers_synchronize");

  // 7. No exposed encryption errors in normal operation.
  for (const s of [a1, b1, c1, a2]) {
    const text = await s.page.locator("[data-testid=messages-page]").innerText();
    assert.ok(!/could not be decrypted|CRYPTO_|DEVICE_REQUIRED|NOT_IN_GROUP|E2EE_NOT_AVAILABLE/.test(text), `${s.name}: no encryption error shown`);
    assert.deepEqual(s.errors, [], `${s.name}: no page errors`);
  }
  pass("no_exposed_encryption_errors");

  // Create a private conversation through the shipped browser UI.
  await a2.ctx.close();
  await a1.page.getByRole("button", { name: "Send a broadcast", exact: true }).click();
  const broadcast = a1.page.getByRole("dialog", { name: "Send a broadcast" });
  await broadcast.getByRole("button", { name: "Audience" }).click();
  const audience = a1.page.waitForResponse((response) =>
    new URL(response.url()).hostname === "api.cfmeet.com" &&
    /\/communications\/contact-lists\/[^/]+$/.test(new URL(response.url()).pathname) &&
    response.request().method() === "GET", { timeout: T });
  const [audienceResponse] = await Promise.all([
    audience,
    broadcast.getByRole("option", { name: /Browser acceptance/ }).getByRole("button").click(),
  ]);
  assert.equal(audienceResponse.status(), 200, "contact-list audience query failed");
  assert.equal((await audienceResponse.json()).members?.length, 1, "fixture audience should contain exactly one contact");
  const privateText = `journey ${RUN} private broadcast`;
  await broadcast.getByLabel("Message", { exact: true }).fill(privateText);
  await broadcast.getByRole("button", { name: "Send broadcast", exact: true }).click();
  await broadcast.getByText("Sent to 1 person.", { exact: true }).waitFor({ timeout: T });
  await broadcast.getByRole("button", { name: "Done", exact: true }).click();
  const privateChat = (page) => page.locator("[data-testid=conversation-item][data-profile=PRIVATE_E2EE]").first();
  await Promise.all([privateChat(a1.page).click({ timeout: T }), privateChat(c1.page).click({ timeout: T })]);
  // The recipient is a new device. History from before it enters the MLS tree
  // is outside this check. Exchange fresh messages after it enrolls.
  const enrolled = `journey ${RUN} enrolled private recipient`;
  await send(c1.page, enrolled);
  await shown(a1.page, enrolled, 2 * T);
  const privateReply = `journey ${RUN} private reply`;
  await send(a1.page, privateReply);
  await shown(c1.page, privateReply);
  pass("private_conversation_established_in_both_browsers");

  // C is offline when A's first browser logs out and revokes its device. A third
  // browser must preserve the rekey barrier, then synchronize once C comes back.
  await c1.page.close();

  // N0-11: the shipped browser registers its Calling endpoint automatically and
  //    must revoke that exact endpoint while its session is still authenticated.
  const endpointPrefix = "cfmeet.calling.endpoint-id.";
  await a1.page.waitForFunction((prefix) => Object.keys(localStorage).some((k) => k.startsWith(prefix)), endpointPrefix, { timeout: T });
  const endpointId = await a1.page.evaluate((prefix) => {
    const key = Object.keys(localStorage).find((k) => k.startsWith(prefix));
    return key ? localStorage.getItem(key) : null;
  }, endpointPrefix);
  assert.match(endpointId ?? "", /^[0-9a-f]{8}-[0-9a-f-]{27}$/i, "this browser registered a Calling endpoint");
  pass("calling_endpoint_registered_by_web_app");
  await a1.page.locator("[data-testid=profile-menu-toggle]:visible").first().click();
  await a1.page.click("[data-testid=logout-open]");
  const revoked = a1.page.waitForResponse((r) => new URL(r.url()).origin === new URL(WEB).origin
    && new URL(r.url()).pathname === `/api/calling/v1/calling/endpoints/${endpointId}`
    && r.request().method() === "DELETE", { timeout: T });
  await a1.page.click("[data-testid=logout-confirm]");
  const revokeResponse = await revoked;
  assert.equal(revokeResponse.status(), 200, "logout authenticated and revoked its Calling endpoint");
  const revokedEndpoint = await revokeResponse.json();
  assert.equal(revokedEndpoint.endpointId, endpointId);
  assert.equal(revokedEndpoint.status, "REVOKED");
  await a1.page.waitForURL(/\/login(?:[?#]|$)/, { timeout: T });
  assert.equal(await a1.page.evaluate((prefix) => Object.keys(localStorage).some((k) => k.startsWith(prefix)), endpointPrefix), false, "logout forgot the Calling endpoint id");
  pass("web_logout_revokes_registered_calling_endpoint");
  const a3 = await signIn(A, "a3", A.additionalRefreshTokens[1], null);
  const statePath = /\/conversations\/[^/]+\/mls\/state$/;
  async function rekeyState(navigate) {
    const checked = a3.page.waitForResponse((response) =>
      response.ok() && response.request().method() === "GET" && isRelay(response.url(), statePath), { timeout: T });
    const [response] = await Promise.all([checked, navigate()]);
    const state = await response.json();
    assert.ok(state.pendingRemovals?.length > 0, "private chat must still require the revoked device's removal");
    evidence.pendingRemovals = state.pendingRemovals.length;
  }
  await rekeyState(() => a3.page.goto(`${WEB}/dashboard/messages`, { waitUntil: "domcontentloaded" }));
  await phase(a3.page, "ready");
  await rekeyState(() => a3.page.reload({ waitUntil: "domcontentloaded" }));
  await phase(a3.page, "ready");
  pass("new_browser_and_refresh_observe_pending_removal");

  c1.page = (await watchPage(c1.ctx, "c1-rekey")).page;
  await c1.page.goto(`${WEB}/dashboard/messages`, { waitUntil: "domcontentloaded" });
  await phase(c1.page, "ready");
  await privateChat(c1.page).click({ timeout: T });
  const recovered = `journey ${RUN} after removal`;
  await privateChat(a3.page).click({ timeout: T });
  await send(a3.page, recovered);
  await shown(c1.page, recovered, 2 * T);
  pass("private_chat_recovered_and_synchronized_after_rekey");
  await Promise.allSettled([...observed]);
  assert.deepEqual(evidence.conflicts, [], "browser issued a conflicting Messaging relay POST");
  evidence.verdict = "PASS";
});
