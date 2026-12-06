import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_policy_revision as B  # noqa: E402

KIND = "cfmeet-admin-bridge-access-policy"


def doc(revision, roles):
    return {"policy": KIND, "revision": revision, "issued_at": "2026-12-01T00:00:00Z",
            "roles": {r: {"grants": g} for r, g in roles.items()}}


CEILING = doc(2, {
    "cfmeet.viewer": {"bridge.health.read": ["metrics-read", "ops-incident"], "bridge.capabilities.read": ["admin-ui-capabilities"],
                      "partners.accounts.read": ["support-review"]},
    "cfmeet.source_sync": {"hq.events.read": ["event-sync"], "hq.events.ack": ["event-sync"], "bridge.datasets.read": ["metrics-read"]},
    "cfmeet.verification.reviewer": {"verification.cases.read": ["verification-review"],
                                     "verification.partner-go-live.approve": ["verification-review"],
                                     "verification.case.request-info": ["verification-review"],
                                     "messaging.channel-verification.decide": ["verification-review"]},
    "cfmeet.trust_safety": {"messaging.channel.moderate": ["abuse-review"], "messaging.member.mute": ["abuse-review"]},
    "cfmeet.support": {"partners.account.state.change": ["support-review"], "accounts.user.status.change": ["support-review"]},
})
BASE = doc(1, {
    "cfmeet.viewer": {"bridge.health.read": ["ops-incident"], "bridge.capabilities.read": ["admin-ui-capabilities"]},
    "cfmeet.verification.reviewer": {"verification.cases.read": ["verification-review"]},
})


class Build(unittest.TestCase):
    def test_keeps_the_base_and_adds_feed_and_s6_commands_only(self):
        out, added, commands = B.build(CEILING, BASE, 2, "2026-12-06T12:00:00Z")
        g = {r: b["grants"] for r, b in out["roles"].items()}
        self.assertEqual(out["revision"], 2)
        self.assertEqual(out["policy"], KIND)
        self.assertEqual(g["cfmeet.viewer"]["bridge.health.read"], ["ops-incident"], "base kept, not widened to the ceiling")
        self.assertEqual(g["cfmeet.source_sync"], {"hq.events.ack": ["event-sync"], "hq.events.read": ["event-sync"]})
        self.assertIn("verification.partner-go-live.approve", g["cfmeet.verification.reviewer"])
        self.assertIn("verification.case.request-info", g["cfmeet.verification.reviewer"])
        self.assertIn("messaging.channel-verification.decide", g["cfmeet.verification.reviewer"])
        self.assertIn("messaging.channel.moderate", g["cfmeet.trust_safety"])
        self.assertIn("partners.account.state.change", g["cfmeet.support"])
        # Outside the families or reads not in the base: never added.
        self.assertNotIn("messaging.member.mute", g["cfmeet.trust_safety"])
        self.assertNotIn("accounts.user.status.change", g["cfmeet.support"])
        self.assertNotIn("partners.accounts.read", g["cfmeet.viewer"])
        self.assertNotIn("bridge.datasets.read", g["cfmeet.source_sync"])
        self.assertEqual(commands, 5)
        self.assertEqual(len(added), 7)

    def test_refusals(self):
        with self.assertRaisesRegex(B.BuildError, "base revision"):
            B.build(CEILING, BASE, 3, "2026-12-06T12:00:00Z")
        with self.assertRaisesRegex(B.BuildError, "issued_at"):
            B.build(CEILING, BASE, 2, "yesterday")
        wide = json.loads(json.dumps(BASE))
        wide["roles"]["cfmeet.viewer"]["grants"]["accounts.users.read"] = ["support-review"]
        with self.assertRaisesRegex(B.BuildError, "outside the ceiling"):
            B.build(CEILING, wide, 2, "2026-12-06T12:00:00Z")
        no_feed = json.loads(json.dumps(CEILING))
        del no_feed["roles"]["cfmeet.source_sync"]["grants"]["hq.events.ack"]
        with self.assertRaisesRegex(B.BuildError, "does not allow"):
            B.build(no_feed, BASE, 2, "2026-12-06T12:00:00Z")
        with self.assertRaisesRegex(B.BuildError, "no command"):
            B.build(CEILING, BASE, 2, "2026-12-06T12:00:00Z", families=("meetings.",))
        bad = dict(BASE, extra=1)
        with self.assertRaisesRegex(B.BuildError, "not an admin-bridge policy"):
            B.build(CEILING, bad, 2, "2026-12-06T12:00:00Z")

    def test_cli_writes_once_and_reports_names_only(self):
        d = tempfile.mkdtemp()
        for name, body in (("c.json", CEILING), ("b.json", BASE)):
            with open(os.path.join(d, name), "w") as f:
                json.dump(body, f)
        args = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "build_policy_revision.py"),
                "--ceiling", os.path.join(d, "c.json"), "--base", os.path.join(d, "b.json"), "--revision", "2",
                "--issued-at", "2026-12-06T12:00:00Z", "--out", os.path.join(d, "p2.json")]
        r = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("added cfmeet.source_sync hq.events.read [event-sync]", r.stderr)
        self.assertIn("sign it offline", r.stderr)
        with open(os.path.join(d, "p2.json")) as f:
            self.assertEqual(json.load(f)["revision"], 2)
        again = subprocess.run(args, capture_output=True, text=True)
        self.assertNotEqual(again.returncode, 0, "never overwrites an existing output")


class Shipping(unittest.TestCase):
    def test_every_coordinated_release_ships_the_builder_and_ci_runs_these_tests(self):
        repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        with open(os.path.join(repo, ".github/workflows/cfmeet-coordinated-release.yml"), encoding="utf-8") as f:
            workflow = f.read()
        self.assertIn("cp infra/admin-bridge-policy/build_policy_revision.py infra/calling/production/admin-bridge-policy/", workflow)
        with open(os.path.join(repo, ".github/workflows/production-operation-tests.yml"), encoding="utf-8") as f:
            tests = f.read()
        self.assertIn("discover -s infra/admin-bridge-policy -p 'test_*.py'", tests)
        self.assertIn('"infra/admin-bridge-policy/**"', tests)


if __name__ == "__main__":
    unittest.main()
