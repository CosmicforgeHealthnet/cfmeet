// The "turn on notifications" reminder (owner decision, 29 Nov 2026).
// Run: node --experimental-strip-types --test tests/push-reminder.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import { neverAgain, parseRecord, REMIND_EVERY_MS, reminderView, snooze } from "../src/lib/push-reminder.ts";

const off = { signedIn: true, online: true, supported: true, available: true, enabled: false, permission: "default" };
const now = 1_800_000_000_000;

test("asks until push is on, and never while it is on", () => {
  assert.deepEqual(reminderView(off, {}, now), { show: true, mode: "ask" });
  assert.deepEqual(reminderView({ ...off, enabled: true, permission: "granted" }, {}, now), { show: false });
});

test("Not now snoozes for exactly 24 hours", () => {
  const r = snooze({}, now);
  assert.deepEqual(reminderView(off, r, now + 1), { show: false });
  assert.deepEqual(reminderView(off, r, now + REMIND_EVERY_MS - 1), { show: false });
  assert.deepEqual(reminderView(off, r, now + REMIND_EVERY_MS), { show: true, mode: "ask" });
});

test("turning push off later brings the reminder back", () => {
  // Enabled: hidden even with an old snooze. Disabled again: the 24-hour rhythm resumes.
  const r = snooze({}, now - 3 * REMIND_EVERY_MS);
  assert.deepEqual(reminderView({ ...off, enabled: true, permission: "granted" }, r, now), { show: false });
  assert.deepEqual(reminderView({ ...off, permission: "granted" }, r, now), { show: true, mode: "ask" });
});

test("Don't show again is final, even after a snooze expires or push is turned off", () => {
  const r = neverAgain(snooze({}, now - 10 * REMIND_EVERY_MS));
  assert.deepEqual(reminderView(off, r, now), { show: false });
  assert.deepEqual(reminderView({ ...off, permission: "denied" }, r, now), { show: false });
});

test("only for a signed-in person who is online", () => {
  assert.deepEqual(reminderView({ ...off, signedIn: false }, {}, now), { show: false });
  assert.deepEqual(reminderView({ ...off, online: false }, {}, now), { show: false });
  assert.deepEqual(reminderView({ ...off, online: false, permission: "denied" }, {}, now), { show: false });
});

test("blocked in the browser shows how to unblock instead of asking", () => {
  assert.deepEqual(reminderView({ ...off, permission: "denied" }, {}, now), { show: true, mode: "blocked" });
});

test("nothing to ask when the browser or the server can't do push", () => {
  assert.deepEqual(reminderView({ ...off, supported: false }, {}, now), { show: false });
  assert.deepEqual(reminderView({ ...off, available: false }, {}, now), { show: false });
});

test("stored records are read defensively", () => {
  assert.deepEqual(parseRecord(null), {});
  assert.deepEqual(parseRecord("not json"), {});
  assert.deepEqual(parseRecord("[1]"), {});
  assert.deepEqual(parseRecord(JSON.stringify({ snoozedAt: "x", never: "yes" })), {});
  assert.deepEqual(parseRecord(JSON.stringify({ snoozedAt: 5, never: true })), { snoozedAt: 5, never: true });
});
