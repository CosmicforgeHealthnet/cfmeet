// Invitation tokens live only in the URL fragment, are read once and stripped.
import assert from "node:assert/strict";
import test from "node:test";

import { parseFragmentToken, safeNext, takeFragmentToken } from "../src/lib/partner/fragment.ts";

const TOKEN = `cfinv_${"a".repeat(43)}`;

test("parses only a well-formed invitation token", () => {
  assert.equal(parseFragmentToken(`#token=${TOKEN}`), TOKEN);
  assert.equal(parseFragmentToken(`token=${TOKEN}`), TOKEN);
  assert.equal(parseFragmentToken("#token=cfinv_short"), null);
  assert.equal(parseFragmentToken("#token=cfmk_sbx_xxxxxxxx"), null);
  assert.equal(parseFragmentToken(""), null);
  assert.equal(parseFragmentToken(null), null);
});

test("takeFragmentToken strips the fragment from the address bar", () => {
  const calls = [];
  const location = { hash: `#token=${TOKEN}`, pathname: "/invitations/accept", search: "?x=1" };
  const history = { state: { k: 1 }, replaceState: (...args) => calls.push(args) };
  assert.equal(takeFragmentToken(location, history), TOKEN);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][2], "/invitations/accept?x=1");
  assert.ok(!String(calls[0][2]).includes("token"));
});

test("an invalid fragment is still stripped", () => {
  const calls = [];
  assert.equal(takeFragmentToken({ hash: "#token=garbage", pathname: "/invitations/accept", search: "" }, { replaceState: (...a) => calls.push(a) }), null);
  assert.equal(calls[0][2], "/invitations/accept");
});

test("no fragment: nothing to strip", () => {
  const calls = [];
  assert.equal(takeFragmentToken({ hash: "", pathname: "/invitations/accept", search: "" }, { replaceState: (...a) => calls.push(a) }), null);
  assert.equal(calls.length, 0);
});

test("safeNext keeps same-origin paths only", () => {
  assert.equal(safeNext("/projects?x=1"), "/projects?x=1");
  assert.equal(safeNext("//evil.example"), "/");
  assert.equal(safeNext(String.raw`/\evil.example`), "/");
  assert.equal(safeNext("https://evil.example"), "/");
  assert.equal(safeNext("/sign-in"), "/");
  assert.equal(safeNext("/api/session"), "/");
  assert.equal(safeNext(null), "/");
});
