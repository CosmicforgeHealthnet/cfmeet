#!/usr/bin/env python3
"""Builds the next HQ access policy revision for the admin bridge (runbook §3.1).

The output is UNSIGNED: sign it offline with `admin-bridge-admin policy-sign`,
store it with `policy-put`, then set enable.json's policy_revision. Nothing here
touches keys, the database or the bridge.

    python3 build_policy_revision.py --ceiling ceiling.json --base policy-1.json \
        --revision 2 --issued-at 2026-12-06T12:00:00Z --out policy-2.json

  --ceiling   `admin-bridge-admin policy-ceiling --revision <N>` output (every
              grant the contract allows; the bridge refuses anything outside it).
  --base      the stored revision being extended, exactly as signed. Every
              grant in it is kept unchanged.
  --families  comma list of command families to add (default: the HQ S6 set).

Added on top of the base, each only if the ceiling allows it (otherwise the
build refuses; it never widens past the ceiling):
  * the HQ Stage A feed: cfmeet.source_sync -> hq.events.read, hq.events.ack
    (purpose event-sync);
  * HQ's credential-rotation probe: cfmeet.viewer -> bridge.health.read
    (ops-incident), bridge.capabilities.read (admin-ui-capabilities);
  * every COMMAND permission of the chosen families, for every role and
    purpose the ceiling allows for it.
The summary on stderr lists what was added (names only).
"""
import argparse
import json
import re
import sys

POLICY_KIND_KEYS = {"policy", "revision", "issued_at", "roles"}
FEED = {"cfmeet.source_sync": {"hq.events.read": ["event-sync"], "hq.events.ack": ["event-sync"]}}
PROBE = {"cfmeet.viewer": {"bridge.health.read": ["ops-incident"], "bridge.capabilities.read": ["admin-ui-capabilities"]}}
# HQ S6: partner go-live decisions and verification cases, Partner Portal operations,
# channel verification and moderation (contract 2.1.0 / 2.2.0).
DEFAULT_FAMILIES = ("verification.", "partners.", "messaging.channel")
# Not commands although their permission is not a `.read`.
NON_COMMANDS = {"hq.events.ack"}
ISSUED_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


class BuildError(Exception):
    pass


def grants_of(doc, what):
    if not isinstance(doc, dict) or set(doc) != POLICY_KIND_KEYS or not isinstance(doc.get("roles"), dict):
        raise BuildError(what + " is not an admin-bridge policy document")
    out = {}
    for role, body in doc["roles"].items():
        if not isinstance(body, dict) or set(body) != {"grants"} or not isinstance(body["grants"], dict):
            raise BuildError("%s: role %s is malformed" % (what, role))
        for perm, purposes in body["grants"].items():
            if not isinstance(purposes, list) or not purposes or not all(isinstance(p, str) for p in purposes):
                raise BuildError("%s: %s/%s purposes are malformed" % (what, role, perm))
            out.setdefault(role, {})[perm] = sorted(set(purposes))
    return out


def is_command(perm):
    return not perm.endswith(".read") and perm not in NON_COMMANDS


def build(ceiling_doc, base_doc, revision, issued_at, families=DEFAULT_FAMILIES):
    ceiling = grants_of(ceiling_doc, "ceiling")
    base = grants_of(base_doc, "base")
    if not isinstance(base_doc["revision"], int) or revision != base_doc["revision"] + 1:
        raise BuildError("revision must be the base revision + 1 (%r + 1)" % base_doc["revision"])
    if not ISSUED_AT.fullmatch(issued_at):
        raise BuildError("issued_at must be RFC 3339 UTC, e.g. 2026-12-06T12:00:00Z")
    for role, grants in base.items():
        for perm, purposes in grants.items():
            if not set(purposes) <= set(ceiling.get(role, {}).get(perm, [])):
                raise BuildError("the base grants %s/%s outside the ceiling" % (role, perm))
    wanted = {}
    for extra in (FEED, PROBE):
        for role, grants in extra.items():
            for perm, purposes in grants.items():
                allowed = set(ceiling.get(role, {}).get(perm, []))
                if not set(purposes) <= allowed:
                    raise BuildError("the ceiling does not allow %s/%s for %s" % (role, perm, ",".join(purposes)))
                wanted.setdefault(role, {})[perm] = set(purposes)
    commands = 0
    for role, grants in ceiling.items():
        for perm, purposes in grants.items():
            if is_command(perm) and perm.startswith(tuple(families)):
                wanted.setdefault(role, {})[perm] = set(purposes)
    if not any(is_command(p) for g in wanted.values() for p in g):
        raise BuildError("no command of the families %s is in the ceiling" % ",".join(families))
    added = []
    merged = {role: {perm: set(p) for perm, p in grants.items()} for role, grants in base.items()}
    for role, grants in wanted.items():
        for perm, purposes in grants.items():
            have = merged.setdefault(role, {}).setdefault(perm, set())
            new = purposes - have
            if new:
                have |= new
                added.append((role, perm, sorted(new)))
                commands += is_command(perm)
    doc = {
        "policy": base_doc["policy"],
        "revision": revision,
        "issued_at": issued_at,
        "roles": {role: {"grants": {perm: sorted(p) for perm, p in sorted(grants.items())}} for role, grants in sorted(merged.items())},
    }
    if doc["policy"] != ceiling_doc["policy"]:
        raise BuildError("the base and the ceiling are different policy kinds")
    return doc, sorted(added), commands


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ceiling", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--revision", type=int, required=True)
    ap.add_argument("--issued-at", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--families", default=",".join(DEFAULT_FAMILIES))
    a = ap.parse_args(argv)
    try:
        with open(a.ceiling, encoding="utf-8") as f:
            ceiling = json.load(f)
        with open(a.base, encoding="utf-8") as f:
            base = json.load(f)
        families = tuple(x.strip() for x in a.families.split(",") if x.strip())
        doc, added, commands = build(ceiling, base, a.revision, a.issued_at, families)
    except (OSError, ValueError, BuildError) as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 1
    try:
        with open(a.out, "x", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, sort_keys=True)
            f.write("\n")
    except FileExistsError:
        print("REFUSED: %s already exists (never overwritten)" % a.out, file=sys.stderr)
        return 1
    for role, perm, purposes in added:
        print("added %s %s [%s]" % (role, perm, ",".join(purposes)), file=sys.stderr)
    roles = len(doc["roles"])
    grants = sum(len(r["grants"]) for r in doc["roles"].values())
    print("revision %d: %d roles, %d grants (%d added, %d of them commands) -> %s; sign it offline"
          % (a.revision, roles, grants, len(added), commands, a.out), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
