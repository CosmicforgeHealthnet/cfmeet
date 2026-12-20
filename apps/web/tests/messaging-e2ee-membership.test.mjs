// Private chats (MLS) behave like WhatsApp: a sender adds every device the others
// registered, a device keeps KeyPackages published so it can be added while offline,
// pending removals never block a chat, and a message this device cannot read (yet) shows
// a clear placeholder — never a blank bar or an empty chat.
import assert from "node:assert/strict";
import test from "node:test";
import {
  KEY_PACKAGE_STOCK,
  KEY_PACKAGE_TARGET,
  BEFORE_JOIN_PREVIEW,
  WAITING_PREVIEW,
  afterCommitConflict,
  beforeJoinNote,
  chatPreview,
  joinerEntry,
  keyPackagesToPublish,
  mayCommit,
  missingDevices,
  mlsStateFingerprint,
  removalPlan,
  sentBeforeJoin,
} from "../src/lib/messaging/e2ee-membership.ts";

const alice = "aaaaaaaa-0000-4000-8000-000000000001";
const bob = "bbbbbbbb-0000-4000-8000-000000000002";
const carol = "cccccccc-0000-4000-8000-000000000003";
const dev = (n) => `dddddddd-0000-4000-8000-${String(n).padStart(12, "0")}`;

test("a device keeps its KeyPackage stock published (so others can add it while it is offline)", () => {
  assert.equal(keyPackagesToPublish(undefined), 0, "a server that does not report the stock is left alone");
  assert.equal(keyPackagesToPublish(null), 0);
  assert.equal(keyPackagesToPublish(KEY_PACKAGE_STOCK), 0);
  assert.equal(keyPackagesToPublish(50), 0);
  assert.equal(keyPackagesToPublish(0), KEY_PACKAGE_TARGET);
  assert.equal(keyPackagesToPublish(KEY_PACKAGE_STOCK - 1), KEY_PACKAGE_TARGET - KEY_PACKAGE_STOCK + 1);
  assert.ok(keyPackagesToPublish(-5) <= 20, "never more than one publication allows");
});

test("the sender adds every ACTIVE device of ACTIVE members that is not in the tree", () => {
  const devices = {
    [alice]: [{ deviceId: dev(1), status: "ACTIVE" }, { deviceId: dev(2), status: "ACTIVE" }],
    [bob]: [{ deviceId: dev(3), status: "ACTIVE" }, { deviceId: dev(4), status: "ACTIVE" }, { deviceId: dev(5), status: "REVOKED" }],
    [carol]: [{ deviceId: dev(6), status: "ACTIVE" }],
  };
  const members = [{ principalId: alice }, { principalId: bob, state: "ACTIVE" }, { principalId: carol, state: "REMOVED" }];
  const inTree = new Set([dev(1), dev(3)]);
  const r = missingDevices(members, (p) => devices[p] ?? [], inTree, dev(1));
  // Alice's second browser and Bob's new phone; never a revoked device or a removed member's.
  assert.deepEqual(r.principals, [alice, bob]);
  assert.deepEqual(r.deviceIds, [dev(2), dev(4)]);
  assert.deepEqual(r.activeInTree.sort(), [dev(1), dev(3)]);
  // This device itself (not yet in the tree: it joins by itself) is never "added".
  const own = missingDevices([{ principalId: alice }], (p) => devices[p], new Set([dev(3)]), dev(1));
  assert.deepEqual(own.deviceIds, [dev(2)]);
  assert.deepEqual(missingDevices(members, (p) => devices[p] ?? [], new Set([dev(1), dev(2), dev(3), dev(4)]), dev(1)).principals, []);
});

test("pending removals are always committed: leaves removed, devices outside the tree attested", () => {
  const tree = new Set([dev(1), dev(3)]);
  assert.equal(removalPlan([], tree, dev(1)), null);
  assert.deepEqual(removalPlan([dev(3)], tree, dev(1)), { remove: [dev(3)], attest: [dev(3)] });
  // A device revoked before it ever joined blocks nothing: a key update attests it.
  assert.deepEqual(removalPlan([dev(9)], tree, dev(1)), { remove: [], attest: [dev(9)] });
  assert.deepEqual(removalPlan([dev(3), dev(9)], tree, dev(1)), { remove: [dev(3)], attest: [dev(3), dev(9)] });
  // This device is the one to remove: it never commits its own removal.
  assert.equal(removalPlan([dev(1)], tree, dev(1)), null);
});

test("a verified joiner is named to the worker with its exact key", () => {
  assert.equal(joinerEntry(dev(7), new Uint8Array([0, 1, 0xab, 0xff])), `${dev(7)}:0001abff`);
});

test("older history: a clear placeholder, pointing to the other device when there is one", () => {
  assert.equal(beforeJoinNote(true), "Earlier messages are on your other device.");
  assert.equal(beforeJoinNote(false), "Earlier messages are on the device they were sent to.");
  assert.doesNotMatch(beforeJoinNote(false), /other device|linked|Waiting/);
});

test("a message sent before this browser joined never waits forever", () => {
  const joinedAt = "2026-11-19T10:00:00Z";
  assert.equal(sentBeforeJoin("2026-11-19T09:59:59Z", joinedAt), true);
  assert.equal(sentBeforeJoin("2026-11-19T10:00:01Z", joinedAt), false);
  // Unknown join time or send time: it may still arrive, so it keeps waiting.
  assert.equal(sentBeforeJoin("2026-11-19T09:00:00Z", null), false);
  assert.equal(sentBeforeJoin(null, joinedAt), false);
  const summary = { lifecycle: "ACTIVE", previewText: null, attachmentCount: 0, createdAt: "2026-11-19T09:00:00Z" };
  assert.equal(chatPreview({ e2ee: true, groupReady: false, loaded: true, latest: undefined, summary, joinedAt }), BEFORE_JOIN_PREVIEW);
  // Sent after this browser joined: it can still arrive.
  assert.equal(chatPreview({ e2ee: true, groupReady: false, loaded: true, latest: undefined, summary: { ...summary, createdAt: "2026-11-19T11:00:00Z" }, joinedAt }), WAITING_PREVIEW);
});

test("the chat list never shows a blank bar for a private message", () => {
  const summary = { lifecycle: "ACTIVE", previewText: null, attachmentCount: 0 };
  // The incident: a private chat this browser is not in yet, 2 unread messages.
  assert.equal(chatPreview({ e2ee: true, groupReady: false, loaded: false, latest: undefined, summary }), WAITING_PREVIEW);
  assert.equal(chatPreview({ e2ee: true, groupReady: false, loaded: true, latest: undefined, summary }), WAITING_PREVIEW);
  // Rendered, nothing readable: still a label.
  assert.equal(chatPreview({ e2ee: true, groupReady: true, loaded: true, latest: undefined, summary }), WAITING_PREVIEW);
  // Only while a readable chat is loading for the first time: the brief placeholder bar.
  assert.equal(chatPreview({ e2ee: true, groupReady: true, loaded: false, latest: undefined, summary }), null);
  // The latest decrypted message text, a file, or the label for one that can't be read.
  const latest = (extra) => ({ text: null, file: null, note: null, state: "delivered", ...extra });
  assert.equal(chatPreview({ e2ee: true, groupReady: true, loaded: true, latest: latest({ text: "hi" }), summary }), "hi");
  assert.equal(chatPreview({ e2ee: true, groupReady: true, loaded: true, latest: latest({ file: { name: "a.pdf" } }), summary }), "a.pdf");
  assert.equal(chatPreview({ e2ee: true, groupReady: true, loaded: true, latest: latest({ state: "unreadable", note: "a long explanation" }), summary }), WAITING_PREVIEW);
  assert.equal(chatPreview({ e2ee: true, groupReady: true, loaded: true, latest: latest({ state: "before-join", note: "a long explanation" }), summary }), BEFORE_JOIN_PREVIEW);
  assert.equal(chatPreview({ e2ee: true, groupReady: true, loaded: true, latest: latest({ state: "removed", note: "Message deleted" }), summary }), "Message deleted");
  // Server-readable chats and deleted / empty chats as before.
  assert.equal(chatPreview({ e2ee: false, groupReady: false, loaded: false, latest: undefined, summary: { ...summary, previewText: "managed" } }), "managed");
  assert.equal(chatPreview({ e2ee: false, groupReady: false, loaded: false, latest: undefined, summary: { ...summary, attachmentCount: 1 } }), "Attachment");
  assert.equal(chatPreview({ e2ee: true, groupReady: false, loaded: false, latest: undefined, summary: { ...summary, lifecycle: "DELETED" } }), "Message deleted");
  assert.equal(chatPreview({ e2ee: true, groupReady: false, loaded: false, latest: undefined, summary: null }), "No messages yet");
});

// Production: one encrypted group answered 409 to the same commit on every page load. A 409
// now leads to the current group state, and from there to joining again, catching up or
// stopping; a commit the server is certain to refuse is never built or sent.
test("a newly signed-in browser waits for the removal commit before joining a private chat", () => {
  const hasRevokedDevice = { mlsEpoch: 7, pendingRemovals: [{ deviceId: dev(1) }], groupInfo: "current", groupInfoEpoch: 7 };
  const joinedBrowser = { external: false, localEpoch: 7, state: hasRevokedDevice, removes: [dev(1)] };
  assert.equal(mayCommit(joinedBrowser), true, "an existing device can commit the removal");
  for (const refusedAt of [undefined, mlsStateFingerprint(hasRevokedDevice)]) {
    assert.equal(mayCommit({ external: true, localEpoch: null, state: hasRevokedDevice, refusedAt }), false);
  }
  const rekeyed = { mlsEpoch: 8, pendingRemovals: [], groupInfo: "after removal", groupInfoEpoch: 8 };
  assert.equal(mayCommit({ external: true, localEpoch: null, state: rekeyed }), true);
});

test("a refused MLS commit is never retried blindly", () => {
  const state = (extra = {}) => ({ mlsEpoch: 7, pendingRemovals: [], groupInfo: "GI", groupInfoEpoch: 7, ...extra });
  const pending = state({ pendingRemovals: [{ deviceId: "dev-old" }] });

  // The fingerprint names the epoch and the pending removals, in a stable order.
  assert.equal(mlsStateFingerprint(state()), "7:");
  assert.equal(
    mlsStateFingerprint(state({ pendingRemovals: [{ deviceId: "b" }, { deviceId: "a" }] })),
    mlsStateFingerprint(state({ pendingRemovals: [{ deviceId: "a" }, { deviceId: "b" }] })),
  );

  // Before committing: a member device commits only in the server's current epoch.
  assert.equal(mayCommit({ external: false, localEpoch: 7, state: state() }), true);
  assert.equal(mayCommit({ external: false, localEpoch: 5, state: state() }), false, "a local group behind the server never commits");
  assert.equal(mayCommit({ external: false, localEpoch: null, state: state() }), false);
  assert.equal(mayCommit({ external: false, localEpoch: 7, state: null }), false, "no state, no commit");
  // ...and carries every pending removal.
  assert.equal(mayCommit({ external: false, localEpoch: 7, state: pending }), false);
  assert.equal(mayCommit({ external: false, localEpoch: 7, state: pending, removes: ["dev-old"] }), true);
  // An external join needs the current epoch's GroupInfo.
  assert.equal(mayCommit({ external: true, localEpoch: null, state: state() }), true);
  assert.equal(mayCommit({ external: true, localEpoch: null, state: state({ groupInfo: null }) }), false);
  assert.equal(mayCommit({ external: true, localEpoch: null, state: state({ groupInfoEpoch: 6 }) }), false);
  // A state that already refused this device's commit refuses it again: nothing is sent
  // (also after a reload) until the group moves on.
  const refusedAt = mlsStateFingerprint(pending);
  assert.equal(mayCommit({ external: true, localEpoch: null, state: pending, refusedAt }), false);
  assert.equal(mayCommit({ external: true, localEpoch: null, state: state({ mlsEpoch: 8, groupInfoEpoch: 8 }), refusedAt }), true, "a new epoch allows one new attempt");
  assert.equal(mayCommit({ external: false, localEpoch: 7, state: pending, refusedAt, removes: ["dev-old"] }), false);

  // After a 409, with the state fetched again:
  const after = (extra) => afterCommitConflict({ code: "EPOCH_MISMATCH", external: false, localEpoch: 7, state: state(), retried: false, ...extra });
  // another join won the epoch: join once more from the new GroupInfo;
  assert.equal(after({ external: true, localEpoch: null, state: state({ mlsEpoch: 8, groupInfoEpoch: 8 }) }), "rejoin");
  // ...but not without a current GroupInfo, never twice, never while removals block joins;
  assert.equal(after({ external: true, localEpoch: null, state: state({ mlsEpoch: 8, groupInfoEpoch: 7 }) }), "stop");
  assert.equal(after({ external: true, localEpoch: null, retried: true }), "stop");
  assert.equal(after({ external: true, localEpoch: null, code: "MLS_REKEY_REQUIRED", state: pending }), "stop");
  // a member device behind the server catches up first (the refused commit is not resent);
  assert.equal(after({ localEpoch: 6 }), "catch-up");
  // removals pending in its own epoch: catch up (the sync commits them);
  assert.equal(after({ code: "MLS_REKEY_REQUIRED", state: pending }), "catch-up");
  // a second refusal in a row, no state, or nothing to catch up with: stop.
  assert.equal(after({ localEpoch: 6, retried: true }), "stop");
  assert.equal(after({ state: null }), "stop");
  assert.equal(after({ localEpoch: 7 }), "stop");
  assert.equal(after({ code: "MLS_REKEY_REQUIRED", localEpoch: 5, state: pending }), "stop");
});
