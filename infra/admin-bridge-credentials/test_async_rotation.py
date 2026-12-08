"""Run both production protocol agents with independent locks and a real shared spool."""

from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import io
import json
import os
from pathlib import Path
import sys
import threading
import time
import unittest

import test_cfmeet_bridge_credentials as cf


@unittest.skipUnless(os.environ.get("HQ_BRIDGE_CREDENTIALS_CHECKOUT") and cf.HAVE_OPENSSL,
                     "requires the HQ checkout and OpenSSL")
class AsyncAgents(unittest.TestCase):
    def setUp(self):
        peer = (Path(os.environ["HQ_BRIDGE_CREDENTIALS_CHECKOUT"])
                / "infrastructure/product-admin/staging/bridge-credentials")
        sys.path[:0] = [str(peer), str(peer / "tests")]
        import test_hq_cfmeet_bridge_credentials as hq

        self.hq = hq
        self.source = cf.Lifecycle()
        self.addCleanup(self.source.doCleanups)
        self.source.setUp()
        self.source.clock.hq = None
        self.source.clock.t = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=1)
        self.source.init()
        self.world = hq.World(self)
        self.world.hooks.now = self.source.clock.now
        p = self.world.paths
        p.inbox, p.outbox = str(self.source.cfg.outbox), str(self.source.cfg.inbox)
        p.rotation_root = str(self.source.cfg.spool)
        p.spool_secrets = str(self.source.cfg.secrets)
        p.status_dir = str(self.source.cfg.status_dir)
        cert_path = os.path.join(p.secrets_dir, "bridge-ca.pem")
        self.world.agent().atomic_write(cert_path, self.source.root_pem.read_bytes(), (0, hq.A.SECRET_GID, 0o440))
        hq.wr(p.env_file, hq.ENV_TEMPLATE.format(pins=self.source.legacy_fp).encode(), 0o600)
        self.probe_count = 0

        def probe():
            self.probe_count += 1
            env = hq.A.env_parse(hq.rd(p.env_file).decode())
            blocks = self.source.server_blocks()
            chain = self.source.work / "hq-probe-chain.pem"
            chain.write_bytes(b"".join(blocks[1:]) or blocks[0])
            ok = (cf.cbc.fingerprint(blocks[0]) in hq.A.pin_list(env[hq.A.ENV_PINS])
                  and cf.cbc.openssl_ok("verify", "-CAfile", cert_path, "-untrusted", chain, input=blocks[0]))
            return ok, "OK" if ok else "TLS_PROBE_FAILED"

        self.world.hooks.probe = probe

    def source_pass(self):
        output, error = io.StringIO(), io.StringIO()
        rc = cf.cbc.main(["run"], cfg=self.source.cfg, hooks=self.source.bridge, now=self.source.clock.now,
                         sleep=self.source.clock.sleep, out=output, err=error)
        self.assertEqual(rc, 0, error.getvalue())

    def hq_pass(self):
        self.assertEqual(self.world.agent().cmd_run(), 0)

    def serve_until(self, condition, hq_online=True):
        stop = threading.Event()

        def run(step, interval):
            while not stop.is_set():
                step()
                stop.wait(interval)

        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(run, self.source_pass, 0.07)]
            if hq_online:
                jobs.append(pool.submit(run, self.hq_pass, 0.11))
            try:
                until = time.monotonic() + 30
                while not condition():
                    for job in jobs:
                        if job.done():
                            job.result()
                    if time.monotonic() >= until:
                        self.fail("independent agents failed to converge: %s / %s" %
                                  (self.flow(), self.world.out.getvalue().splitlines()[-1:]))
                    stop.wait(0.03)
            finally:
                stop.set()
            for job in jobs:
                job.result()

    def flow(self):
        try:
            return self.source.flows("server-cert")[0]
        except (FileNotFoundError, IndexError):
            return {}

    def pins(self):
        env = self.hq.A.env_parse(self.hq.rd(self.world.paths.env_file).decode())
        return set(self.hq.A.pin_list(env[self.hq.A.ENV_PINS]))

    def test_independent_agents_restart_and_complete_overlap(self):
        self.serve_until(lambda: self.flow().get("state") == "swapped")
        f = self.flow()
        self.assertEqual(self.pins(), {f["old_fingerprint"], f["new_fingerprint"]})
        self.assertGreaterEqual(self.probe_count, 2)
        self.source.clock.advance(hours=23)
        self.source_pass()
        self.assertEqual(self.flow()["state"], "swapped")
        self.source.clock.advance(hours=2)
        self.serve_until(lambda: self.flow().get("state") == "done")
        self.assertEqual(self.pins(), {f["new_fingerprint"]})

    def test_missing_peer_and_late_answer_restore_and_reconcile(self):
        self.source_pass()
        self.hq_pass()
        self.serve_until(lambda: self.flow().get("state") == "verifying", hq_online=False)
        f = self.flow()
        self.assertEqual(self.pins(), {f["old_fingerprint"], f["new_fingerprint"]})
        self.source.clock.advance(minutes=11)
        self.hq_pass()  # a genuine, but now late, reply to the visible candidate
        self.serve_until(lambda: self.flow().get("cleanup_result") == "removed")
        self.assertEqual(self.flow()["state"], "rolled-back")
        self.assertEqual(self.pins(), {f["old_fingerprint"]})
        self.assertEqual(cf.cbc.fingerprint(self.source.server_blocks()[0]), f["old_fingerprint"])
        # The late answer was archived even though it could not validate the expired swap.
        receipts = (self.source.cfg.inbox / "processed").glob("*.verify.ok*.json")
        self.assertTrue(any(json.loads(path.read_text())["id"] == f["verify_id"] for path in receipts))
