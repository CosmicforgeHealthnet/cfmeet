import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const { chromium } = createRequire(resolve("package.json"))("playwright");
const web = "https://www.cfmeet.com";
const [host, guest] = JSON.parse(readFileSync(process.env.PROD_ACCOUNTS, "utf8"));
const evidence = { origin: web, checks: {} };
const browser = await chromium.launch({ args: ["--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream", "--autoplay-policy=no-user-gesture-required"] });

async function openProfile(fixture) {
  const context = await browser.newContext({ permissions: ["camera", "microphone"] });
  const response = await context.request.post(`${web}/api/session`, {
    data: { refresh_token: fixture.refreshToken, remember: false },
  });
  assert.ok(response.ok(), "browser session could not be established");
  await context.addInitScript(() => {
    window.acceptancePeerConnections = [];
    window.RTCPeerConnection = new Proxy(window.RTCPeerConnection, {
      construct(target, args, newTarget) {
        const peer = Reflect.construct(target, args, newTarget);
        window.acceptancePeerConnections.push(peer);
        return peer;
      },
    });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(40_000);
  return page;
}

async function media(page, video) {
  await page.waitForFunction(async (requireVideo) => {
    let audio = false;
    let video = false;
    for (const peer of window.acceptancePeerConnections ?? []) {
      if (peer.connectionState !== "connected") continue;
      for (const report of (await peer.getStats()).values()) {
        if (report.type !== "inbound-rtp") continue;
        if (report.kind === "audio" && report.totalSamplesReceived >= 4_800) audio = true;
        if (report.kind === "video" && report.framesDecoded >= 10) video = true;
      }
    }
    return audio && (!requireVideo || video);
  }, video, { timeout: 45_000, polling: 500 });
}

function button(page, name) {
  return page.getByRole("button", { name, exact: typeof name === "string" });
}

async function check(name, run) {
  try {
    await run();
    evidence.checks[name] = "PASS";
    console.log(`PASS ${name}`);
    return true;
  } catch (error) {
    evidence.checks[name] = error?.name === "TimeoutError" ? "TIMEOUT" : "FAIL";
    console.log(`${evidence.checks[name]} ${name}`);
    process.exitCode = 1;
    return false;
  }
}

let a;
let b;
async function endMeeting() {
  const leave = button(a, "Leave call");
  if (!(await leave.isVisible())) return;
  await leave.click();
  await button(a, /^(End for everyone|End meeting)$/).click({ timeout: 8_000 });
  await a.waitForURL(/\/dashboard/, { timeout: 15_000 });
}

async function endCall() {
  const end = button(a, /^(End call|Leave|Cancel call)$/).first();
  if (!(await end.isVisible())) return;
  await end.click({ timeout: 8_000 });
  await end.waitFor({ state: "hidden", timeout: 15_000 });
}

try {
  if (await check("two production browser sessions", async () => {
    [a, b] = await Promise.all([openProfile(host), openProfile(guest)]);
  })) {
    try {
      const joined = await check("Meeting created and both browsers joined", async () => {
        await a.goto(`${web}/dashboard/meetings`, { waitUntil: "domcontentloaded" });
        await button(a, "New meeting").click();
        await a.waitForURL(/\/conferences\/[0-9a-f-]{36}$/);
        await b.goto(a.url(), { waitUntil: "domcontentloaded" });
        await button(a, "Join now").click();
        await button(b, "Join now").click();
        await Promise.all([button(a, "Leave call").waitFor(), button(b, "Leave call").waitFor()]);
      });
      if (joined && await check("Meeting bidirectional browser audio and decoded video", async () => {
        await Promise.all([media(a, true), media(b, true)]);
      })) {
        await check("Meeting guest reload and media rejoin", async () => {
          await b.reload({ waitUntil: "domcontentloaded" });
          await button(b, "Join now").click();
          await media(b, true);
        });
      }
    } finally {
      await check("Meeting fixture ended", endMeeting);
    }

    for (const video of [false, true]) {
      const kind = video ? "Video" : "Voice";
      try {
        const accepted = await check(`${kind} call rang and was accepted in the browser`, async () => {
          await Promise.all([
            a.goto(`${web}/dashboard/contacts`, { waitUntil: "domcontentloaded" }),
            b.goto(`${web}/dashboard/calls`, { waitUntil: "domcontentloaded" }),
          ]);
          const label = host.labels[guest.cfMeetId];
          assert.ok(label, "controlled calling contact missing");
          await a.getByRole("link", { name: `${video ? "Video call" : "Call"} ${label}`, exact: true }).click();
          await button(b, "Accept").click();
        });
        if (accepted) await check(`${kind} call bidirectional browser ${video ? "audio and decoded video" : "audio"}`, async () => {
          await Promise.all([media(a, video), media(b, video)]);
        });
      } finally {
        await check(`${kind} call fixture ended`, endCall);
      }
    }
  }
} finally {
  await browser.close();
  writeFileSync(process.env.PROD_EVIDENCE, JSON.stringify(evidence, null, 2));
}
