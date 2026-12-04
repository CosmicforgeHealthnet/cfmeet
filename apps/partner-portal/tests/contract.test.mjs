// The portal calls only published Developer Platform operations (same operationId,
// method and path as packages/contracts/platform-developer/http/v1.openapi.json).
// Operations the readable contract (docs/platform/partner-portal-api.md) has but the
// OpenAPI does not yet: listed in PENDING_CONTRACT_OPERATIONS and REPORTED, not failed.
//
// Run: node --experimental-strip-types --test tests/contract.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { ANONYMOUS_OPERATIONS, PARTNER_OPERATIONS, PENDING_CONTRACT_OPERATIONS } from "../src/lib/partner/operations.ts";
import { WEBHOOK_EVENT_TYPES } from "../src/lib/partner/webhook-events.ts";
import { APP_BOT_SCOPES, APP_EVENT_TYPES, APP_USER_SCOPES, PRODUCTION_CAPABILITIES } from "../src/lib/partner/types.ts";

const repo = (p) => fileURLToPath(new URL(`../../../${p}`, import.meta.url));
const json = (p) => JSON.parse(readFileSync(repo(p), "utf8"));
const openapi = json("packages/contracts/platform-developer/http/v1.openapi.json");
const control = json("packages/contracts/platform-developer/control/v1.schema.json");

const published = {};
for (const [path, item] of Object.entries(openapi.paths)) {
  for (const [method, op] of Object.entries(item)) {
    if (op && typeof op === "object" && op.operationId) published[op.operationId] = { method: method.toUpperCase(), path, security: op.security };
  }
}

test("every portal operation is a published operation with the same method and path", (t) => {
  const pending = new Set(PENDING_CONTRACT_OPERATIONS);
  const missing = [];
  for (const [id, [method, path]] of Object.entries(PARTNER_OPERATIONS)) {
    const op = published[id];
    if (!op) {
      if (pending.has(id)) missing.push(id);
      else assert.fail(`${id} is not in the OpenAPI and not listed in PENDING_CONTRACT_OPERATIONS`);
      continue;
    }
    assert.deepEqual([op.method, op.path], [method, path], `${id} must match the contract`);
  }
  if (missing.length) t.diagnostic(`PENDING (in docs/platform/partner-portal-api.md, not yet in the OpenAPI): ${missing.join(", ")}`);
});

test("pending list holds only operations that are really still missing", (t) => {
  const stale = PENDING_CONTRACT_OPERATIONS.filter((id) => published[id]);
  if (stale.length) t.diagnostic(`now published, remove from PENDING_CONTRACT_OPERATIONS: ${stale.join(", ")}`);
  assert.deepEqual(stale, [], "remove published operations from the pending list");
});

test("anonymous operations need no security; every other operation needs a session", () => {
  for (const id of Object.keys(PARTNER_OPERATIONS)) {
    const op = published[id];
    if (!op) continue;
    const anonymous = !op.security || op.security.length === 0 || op.security.some((s) => Object.keys(s).length === 0);
    if (ANONYMOUS_OPERATIONS.has(id)) assert.ok(anonymous, `${id} is called without a session but the contract requires one`);
    else assert.ok(!anonymous, `${id} must carry the partner session`);
    if (!ANONYMOUS_OPERATIONS.has(id)) {
      const schemes = op.security.flatMap((s) => Object.keys(s));
      assert.ok(schemes.some((s) => s === "userSession" || s === "partnerSession"), `${id} must accept a console session (has ${schemes})`);
    }
  }
});

test("never the legacy meeting-service API", () => {
  for (const [, path] of Object.values(PARTNER_OPERATIONS)) assert.ok(!path.startsWith("/api/"), path);
});

test("pickers equal the published enums", () => {
  const webhooks = json("packages/contracts/platform-developer/webhooks/v1.schema.json");
  assert.deepEqual([...WEBHOOK_EVENT_TYPES].sort(), [...webhooks.$defs.WebhookEventType.enum].sort());
  assert.deepEqual([...PRODUCTION_CAPABILITIES].sort(), [...control.$defs.ProductionCapability.enum].sort());
  const manifest = control.$defs.PutAppRequest.properties;
  assert.deepEqual([...APP_USER_SCOPES].sort(), [...manifest.userScopes.items.enum].sort());
  assert.deepEqual([...APP_BOT_SCOPES].sort(), [...manifest.botScopes.items.enum].sort());
  assert.deepEqual([...APP_EVENT_TYPES].sort(), [...manifest.eventTypes.items.enum].sort());
});
