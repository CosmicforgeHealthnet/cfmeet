import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const require = createRequire(resolve("package.json"));
const { chromium } = require("playwright");
const { DisconnectReason, LeaveRequest, LeaveRequest_Action, SignalResponse } = require("@livekit/protocol");
const web = "https://www.cfmeet.com";
const [host, guest] = JSON.parse(readFileSync(process.env.PROD_ACCOUNTS, "utf8"));
const evidence = { origin: web, checks: {} };
const browser = await chromium.launch({ args: ["--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream", "--autoplay-policy=no-user-gesture-required"] });

let phase = "initialization";

const pathways = [
  ["session", /^\/api\/session(?:\/refresh)?$/],
  ["account", /^\/api\/v1\/(?:auth|users)\//],
  ["entitlements", /capabilit|entitlement/],
  ["meeting-join", /^\/api\/v2\/conferences\/[^/]+\/join$/],
  ["meeting-media-credential", /^\/api\/v2\/conferences\/[^/]+\/media-credential$/],
  ["meetings", /\/api\/v2\/(?:meeting-spaces|conferences)/],
  ["contact-call-launch", /^\/api\/v2\/communications\/contacts\/[^/]+\/calls$/],
  ["hub-call-history", /^\/api\/v2\/communications\/calls\/history$/],
  ["contacts", /\/api\/v2\/communications/],
  ["calling-identity", /^\/api\/calling\/identity$/],
  ["calling-endpoints", /\/v1\/calling\/endpoints$/],
  ["signaling-credentials", /\/v1\/calling\/signaling-credentials$/],
  ["incoming-offers", /\/v1\/calling\/invitations$/],
  ["offer-acknowledgment", /\/v1\/calling\/invitations\/[^/]+\/acknowledge$/],
  ["offer-accept", /\/v1\/calling\/invitations\/[^/]+\/accept$/],
  ["calling-media-credentials", /\/v1\/(?:calling\/sessions|calls\/[^/]+\/sessions)\/[^/]+\/media-credentials$/],
  ["calling", /\/api\/calling|\/v1\/calling/],
];

function category(url) {
  const parsed = new URL(url);
  if (!['www.cfmeet.com', 'cfmeet.com', 'api.cfmeet.com'].includes(parsed.hostname)) return null;
  return pathways.find(([, path]) => path.test(parsed.pathname))?.[0] ?? null;
}

async function openProfile(fixture, label) {
  const context = await browser.newContext({ permissions: ["camera", "microphone"] });
  await context.addInitScript(() => {
    window.acceptancePeerConnections = [];
    window.acceptanceClicks = {};
    window.acceptanceMeetingSockets = [];
    window.WebSocket = new Proxy(window.WebSocket, {
      construct(target, args, newTarget) {
        const socket = Reflect.construct(target, args, newTarget);
        const url = new URL(socket.url);
        if (["api.cfmeet.com", "livekit.cfmeet.com"].includes(url.hostname) &&
            /\/rtc(?:\/v[0-9]+)?\/?$/.test(url.pathname)) {
          window.acceptanceMeetingSockets.push(socket);
        }
        return socket;
      },
    });
    document.addEventListener("click", (event) => {
      const target = event.target instanceof Element ? event.target.closest("button") : null;
      const label = target?.textContent?.trim();
      if (event.isTrusted && ["Accept", "Join now"].includes(label)) {
        window.acceptanceClicks[label] = (window.acceptanceClicks[label] ?? 0) + 1;
      }
    }, { capture: true });
    window.RTCPeerConnection = new Proxy(window.RTCPeerConnection, {
      construct(target, args, newTarget) {
        const peer = Reflect.construct(target, args, newTarget);
        window.acceptancePeerConnections.push(peer);
        return peer;
      },
    });
  });
  const page = await context.newPage();
  await page.addLocatorHandler(page.getByTestId("push-reminder"), async (reminder) => {
    await reminder.getByRole("button", { name: "Not now", exact: true }).click();
    const dismissals = (evidence.notificationPromptDismissals ??= {});
    dismissals[label] = (dismissals[label] ?? 0) + 1;
  });
  page.on("websocket", (socket) => {
    const url = new URL(socket.url());
    if (url.hostname !== "api.cfmeet.com" || !url.pathname.includes("signaling")) return;
    const signaling = ((evidence.signaling ??= {})[label] ??= {});
    signaling.sockets = (signaling.sockets ?? 0) + 1;
    socket.on("socketerror", () => { signaling.socketErrors = (signaling.socketErrors ?? 0) + 1; });
  });
  page.on("response", (response) => {
    const type = category(response.url());
    if (!type || (response.status() < 400 && ![
      "session", "meeting-join", "meeting-media-credential", "calling-identity", "calling-endpoints", "signaling-credentials",
      "incoming-offers", "offer-acknowledgment", "offer-accept", "calling-media-credentials",
    ].includes(type))) return;
    const key = `${label}:${type}:${response.request().method()}:${response.status()}`;
    const responses = (evidence.responses ??= {});
    responses[key] = (responses[key] ?? 0) + 1;
    if (type === "incoming-offers" && response.ok()) {
      void response.json().then(({ data }) => {
        if (!Array.isArray(data)) return;
        const total = (evidence.maximumRecoveredOffers ??= {});
        total[label] = Math.max(total[label] ?? 0, data.length);
      }).catch(() => undefined);
    }
  });
  page.on("requestfailed", (request) => {
    const type = category(request.url());
    const code = request.failure()?.errorText;
    if (type && /^net::ERR_[A-Z_]{1,60}$/.test(code ?? "")) {
      const failures = (evidence.networkFailures ??= {});
      const key = `${label}:${type}:${code}`;
      failures[key] = (failures[key] ?? 0) + 1;
    }
  });
  page.on("console", (message) => {
    if (message.type() !== "error") return;
    const text = message.text();
    const kind = /content security policy/i.test(text) ? "CSP"
      : /cross.origin|cors/i.test(text) ? "CORS"
      : /net::ERR_/.test(text) ? "network" : null;
    if (kind) (evidence.console ??= {})[`${label}:${kind}`] = true;
  });
  page.setDefaultTimeout(40_000);
  await page.goto(web, { waitUntil: "domcontentloaded" });
  const status = await page.evaluate(async ({ token, user }) => {
    const response = await fetch("/api/session", {
      method: "POST",
      headers: { "content-type": "application/json", "x-cf-session": "1" },
      body: JSON.stringify({ refresh_token: token, remember: false }),
    });
    // The normal sign-in stores this server-issued profile alongside the session cookie.
    if (response.ok && user?.id) localStorage.setItem("cosmic_user_info", JSON.stringify(user));
    return response.status;
  }, { token: fixture.refreshToken, user: fixture.user });
  assert.equal(status, 200, "browser session could not be established");
  assert.ok(fixture.user?.id, "controlled sign-in profile missing");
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

async function renderedRemoteCamera(page) {
  await page.waitForFunction(() => {
    const remoteIds = new Set(window.acceptancePeerConnections
      .filter((peer) => peer.connectionState === "connected")
      .flatMap((peer) => peer.getReceivers().map((receiver) => receiver.track.id)));
    const videos = Array.from(document.querySelectorAll("video"));
    return videos.some((video) => {
      if (!(video.srcObject instanceof MediaStream) ||
          !video.srcObject.getVideoTracks().some((track) => remoteIds.has(track.id)) ||
          video.paused || !video.videoWidth || !video.getBoundingClientRect().width) return false;
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = 16;
      const context = canvas.getContext("2d", { willReadFrequently: true });
      if (!context) return false;
      context.drawImage(video, 0, 0, 16, 16);
      const pixels = context.getImageData(0, 0, 16, 16).data;
      return pixels.some((channel, index) => index % 4 !== 3 && channel > 30);
    });
  }, undefined, { timeout: 45_000, polling: 500 });
}

async function people(page, count) {
  await button(page, `People, ${count} connected in this room`).waitFor();
}

async function verifyRoster(page) {
  const panel = button(page, "People, 2 connected in this room");
  await panel.click();
  const heading = page.getByRole("heading", { name: /Meeting roster\s*2/ });
  await heading.waitFor();
  await page.getByText("2 connected in this room", { exact: true }).waitFor();
  await page.getByText("Connected here", { exact: true }).nth(1).waitFor();
  assert.equal(await page.getByText("Connected here", { exact: true }).count(), 2);
}

function button(page, name) {
  return page.getByRole("button", { name, exact: typeof name === "string" });
}

function failureKind(error) {
  const message = error?.message ?? "";
  if (message.includes("intercepts pointer events")) return "pointer-intercepted";
  if (message.includes("element is not stable")) return "element-moving";
  if (message.includes("element is not enabled")) return "element-disabled";
  if (message.includes("element is not visible")) return "element-hidden";
  if (message.includes("element was detached")) return "element-detached";
  return null;
}

async function check(name, run) {
  try {
    await run();
    evidence.checks[name] = "PASS";
    console.log(`PASS ${name}`);
    return true;
  } catch (error) {
    evidence.checks[name] = error?.name === "TimeoutError" ? "TIMEOUT" : "FAIL";
    console.log(`${evidence.checks[name]} ${name} (${phase})`);
    (evidence.failureStages ??= {})[name] = phase;
    const kind = failureKind(error);
    if (kind) (evidence.browserActionFailures ??= {})[name] = kind;
    process.exitCode = 1;
    return false;
  }
}

let a;
let b;
let guestJoin;
async function endMeeting() {
  const leave = button(a, "Leave call");
  if (!(await leave.isVisible())) return;
  await leave.click();
  await button(a, /^(End for everyone|End meeting)$/).click({ timeout: 8_000 });
  await a.waitForURL(/\/dashboard/, { timeout: 15_000 });
}

async function endCall(accepted) {
  const page = accepted ? b : a;
  const dock = page.getByRole("region", { name: "Active call", exact: true });
  if (accepted) {
    const ended = page.waitForResponse((response) =>
      /\/api\/calling\/v1\/calls\/[^/]+\/end$/.test(new URL(response.url()).pathname) &&
      response.request().method() === "POST" && response.ok(),
    );
    await Promise.all([ended, dock.getByRole("button", { name: "End call", exact: true }).click()]);
  } else {
    const cancel = dock.getByRole("button", { name: /^(Cancel call|Cancel)$/ });
    if (await cancel.isVisible()) await cancel.click({ timeout: 8_000 });
  }
  await dock.waitFor({ state: "hidden", timeout: 15_000 });
}

async function browserState(page) {
  return page.evaluate(() => ({
    clicks: window.acceptanceClicks ?? {},
    mediaStates: (window.acceptancePeerConnections ?? []).map((peer) => peer.connectionState),
    meetingSignalStates: (window.acceptanceMeetingSockets ?? []).map((socket) => socket.readyState),
    connectedPeople: Array.from(document.querySelectorAll("button[aria-label^='People, ']"))
      .map((button) => Number(button.ariaLabel?.match(/People, (\d+) connected/)?.[1])).filter(Number.isFinite),
    manualReconnectShown: !!document.querySelector('[data-testid="room-reconnect"]'),
    meetingConnectionNotice: !!document.querySelector('[data-testid="room-connection-lost"]'),
    incomingCallAlert: Array.from(document.querySelectorAll('[role="alertdialog"] [role="alert"]')).map((alert) => {
      const text = alert.textContent ?? "";
      if (text.startsWith("This browser is still connecting")) return "browser-not-ready";
      if (text.startsWith("The call changed")) return "stale-call-version";
      if (text.startsWith("Could not reach calling")) return "calling-unreachable";
      return "other";
    }),
  })).catch(() => null);
}

try {
  if (await check("two production browser sessions", async () => {
    [a, b] = await Promise.all([openProfile(host, "host"), openProfile(guest, "guest")]);
  })) {
    try {
      const joined = await check("Meeting created and both browsers joined", async () => {
        phase = "open Meetings dashboard";
        await a.goto(`${web}/dashboard/meetings`, { waitUntil: "domcontentloaded" });
        phase = "New meeting button";
        await button(a, "New meeting").click();
        phase = "wait for conference route";
        await a.waitForURL(/\/conferences\/[0-9a-f-]{36}$/);
        // Only this run's synthetic conference is eligible for scoped VPS diagnostics.
        evidence.fixtureConferenceId = new URL(a.url()).pathname.split("/").at(-1);
        phase = "host pre-join";
        await b.goto(a.url(), { waitUntil: "domcontentloaded" });
        await a.bringToFront();
        await button(a, "Join now").click();
        await button(a, "Leave call").waitFor();
        phase = "guest pre-join";
        await b.bringToFront();
        const joined = b.waitForResponse((response) =>
          category(response.url()) === "meeting-join" && response.request().method() === "POST",
        );
        const [response] = await Promise.all([joined, button(b, "Join now").click()]);
        phase = "guest Meeting admission";
        const body = await response.json().catch(() => null);
        guestJoin = { request: response.request(), sessionId: body?.participantSession?.id, participantId: body?.participant?.id };
        const admission = body?.participant?.admissionState;
        evidence.guestAdmission = { status: response.status(), hasMediaCredentials: !!body?.rtc?.credential };
        if (typeof admission === "string" && /^[A-Z_]{1,32}$/.test(admission)) {
          evidence.guestAdmission.state = admission;
        }
        assert.ok(response.ok(), "guest Meeting join failed");
        phase = "live room controls";
        await Promise.all([button(a, "Leave call").waitFor(), button(b, "Leave call").waitFor()]);
      });
      if (joined && await check("Meeting bidirectional browser audio and decoded video", async () => {
        phase = "Meeting receiving tracks";
        await Promise.all([media(a, true), media(b, true)]);
      })) {
        await check("Meeting remote cameras display non-black frames", async () => {
          phase = "remote video element playback";
          await Promise.all([renderedRemoteCamera(a), renderedRemoteCamera(b)]);
        });
        await check("Meeting participant counts agree in both browsers", async () => {
          phase = "Meeting live participant counts";
          await Promise.all([people(a, 2), people(b, 2)]);
          await verifyRoster(a);
          await verifyRoster(b);
        });
        await check("Meeting guest reload and media rejoin", async () => {
          phase = "Meeting guest reload";
          await b.reload({ waitUntil: "domcontentloaded" });
          await b.bringToFront();
          phase = "Meeting guest reload admission request";
          const joining = b.waitForResponse((response) =>
            category(response.url()) === "meeting-join" && response.request().method() === "POST",
          );
          const [response] = await Promise.all([joining, button(b, "Join now").click()]);
          const body = await response.json().catch(() => null);
          evidence.guestReload = { status: response.status(), credentialReturned: typeof body?.rtc?.credential === "string" };
          assert.ok(response.ok() && evidence.guestReload.credentialReturned, "guest did not receive a media credential after reload");
          guestJoin = { request: response.request(), sessionId: body?.participantSession?.id, participantId: body?.participant?.id };
          phase = "Meeting guest receiving tracks after reload";
          await Promise.all([media(a, true), media(b, true)]);
          phase = "Meeting guest restore participant counts and render video after reload";
          await Promise.all([people(a, 2), people(b, 2), renderedRemoteCamera(b)]);
        });
        await check("Meeting automatically reconnects after signaling loss", async () => {
          phase = "interrupt the guest LiveKit signaling socket";
          await b.bringToFront();
          const socketCount = await b.evaluate(() => {
            const sockets = window.acceptanceMeetingSockets;
            const socket = sockets.findLast((candidate) => candidate.readyState === WebSocket.OPEN);
            if (!socket) return 0;
            socket.close(4001, "production browser acceptance");
            return sockets.length;
          });
          assert.ok(socketCount > 0, "could not find the active Meeting socket");
          phase = "wait for automatic signaling recovery";
          await b.waitForFunction((previous) => window.acceptanceMeetingSockets.length > previous &&
            window.acceptanceMeetingSockets.at(-1)?.readyState === WebSocket.OPEN, socketCount);
          await Promise.all([media(a, true), media(b, true), people(a, 2), people(b, 2)]);
        });
        await check("Meeting issues a fresh credential for a live session", async () => {
          phase = "refresh the active guest session's credential";
          assert.ok(guestJoin?.sessionId, "missing admitted fixture session");
          const authorization = await guestJoin.request.headerValue("authorization");
          assert.ok(authorization, "missing authenticated guest fixture request");
          const endpoint = new URL(guestJoin.request.url());
          endpoint.pathname = endpoint.pathname.replace(/\/join$/, "/media-credential");
          const result = await b.evaluate(async ({ url, authorization, participantSessionId }) => {
            const response = await fetch(url, {
              method: "POST",
              headers: { authorization, "content-type": "application/json" },
              body: JSON.stringify({ participantSessionId }),
            });
            const body = await response.json().catch(() => null);
            return { status: response.status, credentialReturned: typeof body?.rtc?.credential === "string" };
          }, { url: endpoint.href, authorization, participantSessionId: guestJoin.sessionId });
          evidence.activeMeetingCredential = result;
          assert.equal(result.status, 200);
          assert.equal(result.credentialReturned, true);
        });
        await check("Meeting replaces a lost media session and recovers automatically", async () => {
          phase = "force a full reconnect after failed media resume";
          // Send the SDK's terminal signal into this fixture browser only. The
          // resulting replacement and media transport use the live service.
          const leave = new LeaveRequest({ reason: DisconnectReason.STATE_MISMATCH, action: LeaveRequest_Action.DISCONNECT });
          const signal = new SignalResponse({ message: { case: "leave", value: leave } });
          await b.bringToFront();
          const requested = b.waitForResponse((response) =>
            category(response.url()) === "meeting-join" && response.request().method() === "POST",
          );
          try {
            const applied = await b.evaluate((bytes) => {
              const socket = window.acceptanceMeetingSockets.findLast((candidate) => candidate.readyState === WebSocket.OPEN);
              if (!socket) return false;
              socket.dispatchEvent(new MessageEvent("message", { data: Uint8Array.from(bytes).buffer }));
              return true;
            }, [...signal.toBinary()]);
            assert.equal(applied, true, "could not find the active Meeting socket");
            phase = "Meeting replacement admission";
            const response = await requested;
            const body = await response.json().catch(() => null);
            evidence.meetingRecovery = {
              status: response.status(),
              credentialReturned: typeof body?.rtc?.credential === "string",
              replacedOwnSession: response.request().postDataJSON()?.previousSessionId === guestJoin.sessionId &&
                typeof body?.participantSession?.id === "string" && body.participantSession.id !== guestJoin.sessionId &&
                body?.participant?.id === guestJoin.participantId,
            };
            assert.ok(response.ok() && evidence.meetingRecovery.credentialReturned, "Meeting did not issue a replacement credential");
            assert.equal(evidence.meetingRecovery.replacedOwnSession, true);
            phase = "Meeting replacement connection";
            await b.getByTestId("room-connection-lost").waitFor({ state: "hidden" });
            phase = "Meeting replacement received media";
            await Promise.all([media(a, true), media(b, true)]);
            phase = "Meeting replacement restored participant counts";
            await Promise.all([people(a, 2), people(b, 2)]);
            phase = "Meeting replacement rendered remote video";
            await renderedRemoteCamera(b);
          } finally {
            (evidence.meetingRecovery ??= {}).browsers = await Promise.all([browserState(a), browserState(b)]);
          }
        });

      }
    } finally {
      evidence.meetingBrowserState = await Promise.all([browserState(a), browserState(b)]);
      await check("Meeting fixture ended", endMeeting);
    }

    for (const video of [false, true]) {
      const kind = video ? "Video" : "Voice";
      let accepted = false;
      try {
        accepted = await check(`${kind} call rang and was accepted in the browser`, async () => {
          phase = "open Contacts and Calls dashboards";
          const ready = b.waitForResponse((response) =>
            category(response.url()) === "incoming-offers" && response.ok(),
          );
          await Promise.all([
            a.goto(`${web}/dashboard/contacts`, { waitUntil: "domcontentloaded" }),
            b.goto(`${web}/calling`, { waitUntil: "domcontentloaded" }),
            ready,
          ]);
          phase = `${kind} callee Calls workspace`;
          await b.getByRole("heading", { name: "Calls", exact: true }).waitFor();
          const label = host.labels[guest.cfMeetId];
          assert.ok(label, "controlled calling contact missing");
          phase = `${kind} call contact button`;
          const launch = a.waitForResponse((response) =>
            category(response.url()) === "contact-call-launch" &&
            response.request().method() === "POST",
          );
          const [response] = await Promise.all([
            launch,
            a.getByRole("link", { name: `${video ? "Video call" : "Call"} ${label}`, exact: true }).click(),
          ]);
          phase = `${kind} contact call launch response`;
          const body = await response.json().catch(() => null);
          const state = body?.state;
          const attempt = { status: response.status() };
          if (["DIALING", "RINGING", "CONNECTED", "BUSY", "NO_ANSWER", "FAILED", "ENDED"].includes(state)) {
            attempt.state = state;
          }
          (evidence.callLaunch ??= {})[kind] = attempt;
          if (!response.ok()) {
            const code = body?.error?.code;
            if (typeof code === "string" && /^[A-Z][A-Z_0-9]{0,63}$/.test(code)) attempt.error = code;
          }
          assert.ok(response.ok(), "contact call launch failed");
          phase = `${kind} incoming call dialog`;
          const accept = b.getByRole("alertdialog").getByRole("button", { name: "Accept", exact: true });
          const acceptLabel = accept.getByText("Accept", { exact: true });
          await acceptLabel.waitFor();
          await b.bringToFront();
          const target = await acceptLabel.evaluate((element) => {
            const rect = element.getBoundingClientRect();
            const hit = document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
            return {
              buttonEnabled: !element.closest("button")?.disabled,
              pointerReachesButton: !!hit && hit.closest("button") === element.closest("button"),
              notificationPromptOpen: !!document.querySelector('[data-testid="push-reminder"]'),
            };
          });
          (evidence.acceptTargets ??= {})[kind] = target;
          phase = `${kind} incoming call click`;
          const answered = b.waitForResponse((response) =>
            category(response.url()) === "offer-accept" && response.request().method() === "POST",
          );
          const clicked = acceptLabel.click({ timeout: 8_000 }).then(() => { phase = `${kind} first answer response`; });
          const [answer] = await Promise.all([answered, clicked]);
          (evidence.firstAnswers ??= {})[kind] = answer.status();
          if (!answer.ok()) {
            const code = (await answer.json().catch(() => null))?.error?.code;
            if (typeof code === "string" && /^[A-Z][A-Z_0-9]{0,63}$/.test(code)) {
              (evidence.firstAnswerCodes ??= {})[kind] = code;
            }
          }
          assert.ok(answer.ok(), "the first answer must succeed");
        });
        if (accepted) await check(`${kind} call bidirectional browser ${video ? "audio and decoded video" : "audio"}`, async () => {
          phase = `${kind} call receiving tracks`;
          await Promise.all([media(a, video), media(b, video)]);
        });
      } finally {
        (evidence.callBrowserState ??= {})[kind] = await browserState(b);
        await check(`${kind} call fixture ended`, () => endCall(accepted));
      }
    }
  }
} finally {
  evidence.pages = [a, b].filter(Boolean).map((page) => {
    const path = new URL(page.url()).pathname;
    if (path === "/calling" || path.startsWith("/calling/")) return "/calling";
    return ["/login", "/dashboard/meetings", "/dashboard/contacts"].includes(path)
      ? path : path.startsWith("/conferences/") ? "/conferences/{id}" : "other";
  });
  await browser.close();
  writeFileSync(process.env.PROD_EVIDENCE, JSON.stringify(evidence, null, 2));
}
