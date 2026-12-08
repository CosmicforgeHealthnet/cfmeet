"""cfmeet_bridge_credentials: the CF Meet side of the HQ <-> CF Meet bridge credential rotation
protocol v1, end to end through the spool with throwaway CAs (openssl), a fake bridge (the
admin-bridge-admin / docker hooks) and a fake HQ agent answering from the other side.

Run: python3 -m unittest discover -s infra/admin-bridge-credentials -p 'test_*.py'
Ownership and mode checks run on POSIX only (Windows cannot express them).
"""
import base64
import datetime as dt
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cfmeet_bridge_credentials as cbc  # noqa: E402

POSIX = os.name == 'posix'
HAVE_OPENSSL = shutil.which('openssl') is not None
LEGACY_HMAC = 'hq-cfmeet-hmac-2026-11'
LEGACY_STAFF = 'hq-cfmeet-staff-2026-11'
T0 = dt.datetime(2026, 12, 6, 9, 0, 0, tzinfo=dt.timezone.utc)


def sh(*args, input=None):
    return subprocess.run(('openssl',) + tuple(str(a) for a in args), input=input, capture_output=True, check=True).stdout


def make_root(d):
    key = d / 'ca.key'
    key.write_bytes(cbc.generate_key())
    sh('req', '-x509', '-new', '-key', key, '-subj', '/CN=Test admin bridge root', '-days', '3650', '-sha256',
       '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
       '-out', d / 'ca.pem')
    return key, d / 'ca.pem'


def legacy_leaf(d, root_key, root_pem, ext, cn, days=365):
    key = cbc.generate_key()
    csr = cbc.make_csr(d, key, '/CN=' + cn)
    return key, cbc.sign(d, csr, root_pem, root_key, days, ext)


class Clock:
    def __init__(self):
        self.t = T0
        self.hq = None

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += dt.timedelta(seconds=seconds)
        if self.hq:
            self.hq.step()

    def advance(self, **kw):
        self.t += dt.timedelta(**kw)


class FakeBridge:
    """admin-bridge-admin and docker, faithfully enough: enrolments overlap per kind and key id,
    revocation is one-way, and a restart loads tls/ (a key that does not match the leaf, or an
    empty CA file, keeps the bridge down)."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.calls, self.restarts, self.fail, self.ready_ok = [], 0, set(), True
        self.enrolments = {}
        self.up = True
        self.env = {'ADMIN_BRIDGE_ENABLED': 'true', 'ADMIN_BRIDGE_POLICY_KEY_ID': 'cfmeet-policy-2026-11'}

    def bridge_env(self):
        return dict(self.env)

    def live(self, kind):
        return sorted(k for (kd, k), v in self.enrolments.items() if kd == kind and not v['revoked'])

    def admin(self, args, mounts=()):
        self.calls.append(list(args))
        cmd = args[0]
        if cmd in self.fail:
            raise cbc.AdminError('admin-bridge-admin %s failed (admin-bridge-admin: the database refused the change)' % cmd)
        flags = dict(zip(args[1::2], args[2::2]))
        if cmd == 'revoke-principal':
            key = (flags['--kind'], flags['--key-id'])
            if key not in self.enrolments or self.enrolments[key]['revoked']:
                raise cbc.AdminError('admin-bridge-admin revoke-principal failed (admin-bridge-admin: no live '
                                     'enrolment with that kind and key id)')
            self.enrolments[key]['revoked'] = True
            return '{"revoked":"%s"}' % key[0]
        if cmd == 'enroll-cert':
            key, material = ('CLIENT_CERT', flags['--fingerprint']), flags['--fingerprint']
        elif cmd == 'enroll-hmac':
            host = {t: h for h, t in mounts}[flags['--key-file']]
            raw = cbc.hmac_key_bytes(Path(host).read_text())
            assert raw is not None
            key, material = ('HMAC_KEY', flags['--kid']), cbc.hashlib.sha256(raw).hexdigest()
        elif cmd == 'enroll-staff-key':
            assert flags['--issuer'] == 'cosmicforge-hq' and flags['--audience'] == 'cfmeet-admin-bridge'
            key, material = ('STAFF_KEY', flags['--kid']), flags['--public-key-hex']
        else:
            raise AssertionError(cmd)
        if key in self.enrolments:
            raise cbc.AdminError('admin-bridge-admin %s failed (duplicate)' % cmd)
        self.enrolments[key] = {'revoked': False, 'material': material, 'expires': flags['--expires']}
        return '{}'

    def restart(self):
        self.restarts += 1
        tls = self.cfg.bridge / 'tls'
        try:
            leaf = cbc.cert_blocks((tls / 'server.crt').read_bytes())[0]
            matches = cbc.public_of_key(tls / 'server.key') == cbc.public_of_cert(leaf)
            cas = cbc.cert_blocks((tls / 'hq-client-ca.pem').read_bytes())
            self.up = matches and bool(cas) and self.ready_ok
        except Exception:
            self.up = False

    def ready(self):
        if not self.up:
            raise cbc.RotationError('docker run failed')
        return {'ready': True, 'enabled': True, 'policy_revision': 1}

    def chown(self, path, uid):
        if POSIX:
            os.chown(path, uid, -1)


class FakeHQ:
    """The HQ agent: requests flows 1-3, answers flows 4-5 and verification. `verify` is
    'ok', 'failed' or None (never answers); HQ's probe checks that the bridge presents a
    pinned leaf that chains to HQ's CA bundle."""

    def __init__(self, cfg, work, clock):
        self.cfg, self.work, self.clock = cfg, work, clock
        self.verify, self.pin, self.commit, self.remove_pin = 'ok', 'ok', True, 'ok'
        self.received, self.secrets = [], []
        self.pins, self.bundle = set(), b''
        self.current = {'client-cert': None, 'hmac': LEGACY_HMAC, 'staff-key': LEGACY_STAFF}

    def write(self, kind, flow_id, **fields):
        msg = dict(fields, v=1, id=flow_id, type=kind, created_at=cbc.rfc3339(self.clock.now()), **{'from': 'hq'})
        cbc.atomic_write(self.cfg.inbox / ('%s.%s.json' % (flow_id, kind)), json.dumps(msg).encode())
        return flow_id

    def request_client_cert(self, csr=None):
        key = cbc.generate_key()
        csr = csr or cbc.make_csr(self.work, key, '/CN=cfmeet-admin').decode()
        return self.write('client-cert.request', str(uuid.uuid4()), csr_pem=csr)

    def request_hmac(self, kid, secret=True, newline=False):
        flow_id = str(uuid.uuid4())
        text = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')
        self.secrets.append(text)
        if secret:
            path = self.cfg.secrets / (flow_id + '.hmac')
            cbc.atomic_write(path, (text + ('\n' if newline else '')).encode(), 0o400 if POSIX else 0o600)
        return self.write('hmac.request', flow_id, kid=kid)

    def request_staff(self, kid):
        return self.write('staff-key.request', str(uuid.uuid4()), kid=kid, public_key_hex=os.urandom(32).hex())

    def probe(self):
        tls = self.cfg.bridge / 'tls'
        blocks = cbc.cert_blocks((tls / 'server.crt').read_bytes())
        if cbc.fingerprint(blocks[0]) not in self.pins:
            return False
        bundle_path, chain = self.work / 'hq-bundle.pem', self.work / 'chain.pem'
        bundle_path.write_bytes(self.bundle)
        chain.write_bytes(b''.join(blocks[1:]) or blocks[0])
        return cbc.openssl_ok('verify', '-CAfile', bundle_path, '-untrusted', chain, input=blocks[0])

    def step(self):
        for path in sorted(self.cfg.outbox.glob('*.json')):
            msg = json.loads(path.read_text())
            os.replace(path, self.cfg.outbox / 'processed' / path.name)
            self.received.append(msg)
            kind, flow_id = msg['type'], msg['id']
            if kind == 'server-pin.add':
                if self.pin == 'ok':
                    self.pins.add(msg['fingerprint_sha256'])
                    self.bundle = cbc.bundle(cbc.cert_blocks(self.bundle) + cbc.cert_blocks(msg['ca_bundle_pem'].encode()))
                    self.write('server-pin.added', flow_id)
                else:
                    self.write('server-pin.failed', flow_id, reason='recreate failed')
            elif kind == 'verify.request':
                if self.verify is not None:
                    ok = self.verify == 'ok' and (msg.get('ref_type') == 'policy-key' or self.probe())
                    self.write('verify.ok' if ok else 'verify.failed', flow_id)
            elif kind == 'server-pin.remove':
                if self.remove_pin == 'ok':
                    self.pins.discard(msg['fingerprint_sha256'])
                    self.write('server-pin.removed', flow_id)
                else:
                    self.write('server-pin.failed', flow_id, reason='LAST_PIN_REFUSED')
            elif kind == 'ca-bundle.add':
                self.bundle = cbc.bundle(cbc.cert_blocks(self.bundle) + cbc.cert_blocks(msg['ca_bundle_pem'].encode()))
                self.write('ca-bundle.added', flow_id)
            elif kind == 'ca-bundle.remove':
                drop = msg['fingerprint_sha256']
                self.bundle = b''.join(b for b in cbc.cert_blocks(self.bundle) if cbc.fingerprint(b) != drop)
                self.write('ca-bundle.removed', flow_id)
            elif kind in ('client-cert.issued', 'hmac.enrolled', 'staff-key.enrolled'):
                ref = kind.split('.')[0]
                if kind == 'client-cert.issued':
                    (self.work / 'b.pem').write_bytes(msg['ca_bundle_pem'].encode())
                    (self.work / 'c.pem').write_bytes(msg['chain_pem'].encode())
                    assert cbc.openssl_ok('verify', '-CAfile', self.work / 'b.pem', '-untrusted', self.work / 'c.pem',
                                          '-purpose', 'sslclient', input=msg['cert_pem'].encode())
                    new = msg['fingerprint_sha256']
                else:
                    new = msg['kid']
                kind_of = {'client-cert': 'CLIENT_CERT', 'hmac': 'HMAC_KEY', 'staff-key': 'STAFF_KEY'}[ref]
                if self.commit:
                    old = self.current[ref]
                    self.write('rotation.commit', flow_id, ref_type=ref, new={'kind': kind_of, 'key_id': new},
                               old={'kind': kind_of, 'key_id': old} if old else None)
                    self.current[ref] = new
                else:
                    self.write('rotation.abort', flow_id, ref_type=ref, new={'kind': kind_of, 'key_id': new},
                               reason='verification probe failed')

    def types(self):
        return [m['type'] for m in self.received]


@unittest.skipUnless(HAVE_OPENSSL, 'openssl CLI unavailable')
class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = {'ROTATION_ROOT': str(self.tmp / 'spool'), 'CFMEET_BRIDGE_CA_DIR': str(self.tmp / 'ca'),
               'CFMEET_BRIDGE_ROOT': str(self.tmp / 'bridge'), 'CFMEET_ROTATION_STATE': str(self.tmp / 'state'),
               'CFMEET_ROTATION_LOG': str(self.tmp / 'log'), 'CFMEET_ROTATION_BACKUPS': str(self.tmp / 'backups')}
        uid = os.getuid() if POSIX else cbc.BRIDGE_UID
        self.cfg = cbc.Config(env, bridge_uid=uid, spool_uid=os.getuid() if POSIX else 0, ready_attempts=2)
        self.work = self.tmp / 'work'
        self.work.mkdir()
        self.offline = self.tmp / 'offline-root'
        self.offline.mkdir()
        self.root_key, self.root_pem = make_root(self.offline)
        self.root_key_bytes = self.root_key.read_bytes()
        # The bridge as activate-admin-bridge-hq left it: a root-signed server leaf, the root as
        # HQ's client CA, one enrolled HMAC file; HQ's 2026-11 credentials enrolled.
        bridge = self.tmp / 'bridge'
        (bridge / 'tls').mkdir(parents=True)
        (bridge / 'hmac').mkdir()
        key, leaf = legacy_leaf(self.work, self.root_key, self.root_pem, cbc.EXT_SERVER, cbc.SERVER_NAME)
        self.legacy_server_key = key
        (bridge / 'tls' / 'server.key').write_bytes(key)
        (bridge / 'tls' / 'server.crt').write_bytes(leaf)
        (bridge / 'tls' / 'hq-client-ca.pem').write_bytes(self.root_pem.read_bytes())
        self.legacy_hmac = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')
        (bridge / 'hmac' / (LEGACY_HMAC + '.key')).write_text(self.legacy_hmac)
        (bridge / 'enable.json').write_text(json.dumps({'hq_workload_uri': 'cf://staging/product-admin/cfmeet'}))
        if POSIX:
            for d in ('tls', 'hmac'):
                os.chmod(bridge / d, 0o755)
            for f in ('tls/server.crt', 'tls/hq-client-ca.pem'):
                os.chmod(bridge / f, 0o444)
            os.chmod(bridge / 'tls/server.key', 0o400)
            os.chmod(bridge / 'hmac' / (LEGACY_HMAC + '.key'), 0o400)
        self.clock = Clock()
        self.bridge = FakeBridge(self.cfg)
        self.legacy_fp = cbc.fingerprint(leaf)
        _, client = legacy_leaf(self.work, self.root_key, self.root_pem, cbc.EXT_CLIENT % cbc.DEFAULT_WORKLOAD, 'hq')
        self.bridge.enrolments = {('CLIENT_CERT', cbc.fingerprint(client)): {'revoked': False},
                                  ('HMAC_KEY', LEGACY_HMAC): {'revoked': False},
                                  ('STAFF_KEY', LEGACY_STAFF): {'revoked': False}}
        self.hq = FakeHQ(self.cfg, self.work, self.clock)
        self.hq.pins.add(self.legacy_fp)
        self.hq.bundle = self.root_pem.read_bytes()
        self.hq.current['client-cert'] = cbc.fingerprint(client)
        self.clock.hq = self.hq
        self.out, self.err = io.StringIO(), io.StringIO()
        for sub in cbc.SPOOL_DIRS:
            (self.tmp / 'spool' / sub).mkdir(parents=True, exist_ok=True)

    # helpers ------------------------------------------------------------------------------------

    def cli(self, *argv, code=0):
        rc = cbc.main(list(argv), cfg=self.cfg, hooks=self.bridge, now=self.clock.now, sleep=self.clock.sleep,
                      out=self.out, err=self.err)
        self.assertEqual(rc, code, self.err.getvalue())
        lines = self.out.getvalue().strip().splitlines()
        return json.loads(lines[-1]) if lines and rc == 0 else None

    def run_agent(self):
        return self.cli('run')['run']

    def answer_verification(self):
        self.run_agent()
        self.hq.step()
        return self.run_agent()

    def init(self):
        return self.cli('init-intermediate', '--root-key', str(self.root_key), '--root-cert', str(self.root_pem))

    def agent(self):
        a = cbc.Agent(self.cfg, self.bridge, now=self.clock.now, sleep=self.clock.sleep)
        a.load_state()
        return a

    def state(self):
        return json.loads((self.tmp / 'state' / 'state.json').read_text())

    def flows(self, kind):
        return sorted((f for f in self.state()['flows'].values() if f['type'] == kind), key=lambda f: f['created_at'])

    def status(self):
        return json.loads((self.tmp / 'spool' / 'status' / 'cfmeet.json').read_text())

    def cred(self, name, doc=None):
        return next(c for c in (doc or self.status())['credentials'] if c['name'] == name)

    def server_blocks(self):
        return cbc.cert_blocks((self.tmp / 'bridge' / 'tls' / 'server.crt').read_bytes())

    def assert_sealed(self):
        self.agent().check_sealed()
        bridge = self.tmp / 'bridge'
        self.assertEqual(sorted(os.listdir(bridge / 'tls')), ['hq-client-ca.pem', 'server.crt', 'server.key'])
        self.assertFalse((bridge / '.rotation-tmp').exists())
        if POSIX:
            self.assertEqual(stat.S_IMODE(os.stat(bridge / 'tls' / 'server.key').st_mode), 0o400)
            for f in (bridge / 'hmac').iterdir():
                self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o400)
                self.assertEqual(os.stat(f).st_uid, self.cfg.bridge_uid)

    def complete_server_rotation(self):
        """Runs until the pending server rotation is swapped and verified."""
        self.run_agent()      # sends server-pin.add (if due)
        self.hq.step()        # HQ adds the pin
        self.answer_verification()   # CF sends, HQ independently answers, a new CF pass collects

    def no_secret_anywhere(self):
        texts = [self.out.getvalue(), self.err.getvalue(), (self.tmp / 'log' / 'audit.jsonl').read_text()]
        texts += [p.read_text() for p in (self.tmp / 'spool').rglob('*.json')]
        secrets_ = [self.legacy_hmac, self.root_key_bytes.decode(), self.legacy_server_key.decode()] + self.hq.secrets
        for key in (self.tmp / 'ca').glob('*.key'):
            secrets_.append(key.read_text().strip())
        for text in texts:
            self.assertNotIn('PRIVATE KEY', text)
            for s in secrets_:
                self.assertNotIn(s.strip().splitlines()[1] if 'BEGIN' in s else s, text)

    # tests --------------------------------------------------------------------------------------

    def test_init_intermediate_once_and_force_makes_the_next(self):
        summary = self.init()['init-intermediate']
        ca = self.tmp / 'ca'
        self.assertEqual(sorted(os.listdir(ca)), ['backup.key', 'intermediate.key', 'intermediate.pem', 'root.pem'])
        self.assertEqual(summary['root_fingerprint'], cbc.fingerprint(self.root_pem.read_bytes()))
        text = sh('x509', '-noout', '-text', '-in', ca / 'intermediate.pem').decode()
        self.assertIn('CA:TRUE, pathlen:0', text)
        self.assertNotIn('ca.key', ' '.join(os.listdir(ca)), 'the root key is never copied')
        if POSIX:
            self.assertEqual(stat.S_IMODE(os.stat(ca / 'intermediate.key').st_mode), 0o400)
            self.assertEqual(stat.S_IMODE(os.stat(ca).st_mode), 0o700)
        self.cli('init-intermediate', '--root-key', str(self.root_key), '--root-cert', str(self.root_pem), code=1)
        self.assertIn('already exists', self.err.getvalue())
        self.cli('init-intermediate', '--root-key', str(self.root_key), '--root-cert', str(self.root_pem), '--force')
        self.assertTrue((ca / 'intermediate-next.key').is_file())
        other_key, other_pem = make_root(self.work)
        self.cli('init-intermediate', '--root-key', str(other_key), '--root-cert', str(other_pem), '--force', code=1)
        self.no_secret_anywhere()

    def test_init_refuses_a_key_that_is_not_the_roots(self):
        other_key, _ = make_root(self.work)
        self.cli('init-intermediate', '--root-key', str(other_key), '--root-cert', str(self.root_pem), code=1)
        self.assertIn('does not match', self.err.getvalue())
        self.assertFalse((self.tmp / 'ca' / 'intermediate.key').exists())

    def test_server_certificate_flow_4_end_to_end_with_overlap_and_removal(self):
        self.init()
        result = self.run_agent()
        self.assertEqual(result['started'], ['server-cert'], 'the intermediate changed: the root-signed leaf is replaced')
        self.hq.step()
        self.assertEqual(self.hq.types(), ['server-pin.add'])
        self.assertEqual(self.bridge.restarts, 0, 'nothing is swapped before HQ pinned the new leaf')
        self.answer_verification()
        self.assertEqual(self.hq.types(), ['server-pin.add', 'verify.request'])
        self.assertEqual(self.bridge.restarts, 1)
        blocks = self.server_blocks()
        inter = (self.tmp / 'ca' / 'intermediate.pem').read_bytes()
        self.assertEqual(len(blocks), 2, 'server.crt carries leaf + intermediate')
        self.assertEqual(blocks[1], cbc.cert_blocks(inter)[0])
        client_ca = cbc.cert_blocks((self.tmp / 'bridge' / 'tls' / 'hq-client-ca.pem').read_bytes())
        self.assertEqual({cbc.fingerprint(b) for b in client_ca},
                         {cbc.fingerprint(self.root_pem.read_bytes()), cbc.fingerprint(inter)})
        self.assertIn('DNS:admin-bridge.cfmeet.internal', sh('x509', '-noout', '-text', input=blocks[0]).decode())
        (flow,) = self.flows('server-cert')
        self.assertEqual(flow['state'], 'swapped')
        self.assertEqual(self.cred('server-cert')['state'], 'ROTATING')
        self.assert_sealed()
        self.assertIn(self.legacy_fp, self.hq.pins, 'the old pin stays during the overlap')
        self.clock.advance(hours=23)
        self.run_agent()
        self.assertNotIn('server-pin.remove', self.hq.types())
        self.clock.advance(hours=2)
        self.run_agent()
        self.hq.step()
        self.assertEqual(self.hq.received[-1], dict(self.hq.received[-1], type='server-pin.remove',
                                                     fingerprint_sha256=self.legacy_fp))
        self.run_agent()
        (flow,) = self.flows('server-cert')
        self.assertEqual(flow['state'], 'done')
        self.assertEqual(self.hq.pins, {cbc.fingerprint(blocks[0])})
        self.assertEqual(self.cred('server-cert')['state'], 'OK')
        self.assertFalse((self.tmp / 'state' / 'flows' / flow['id']).exists(), 'the old server key is deleted')
        # Idempotent: nothing more to do, nothing sent, no restart.
        sent, restarts = len(self.hq.received), self.bridge.restarts
        self.run_agent()
        self.run_agent()
        self.hq.step()
        self.assertEqual((len(self.hq.received), self.bridge.restarts), (sent, restarts))
        self.no_secret_anywhere()

    def test_verify_failed_after_the_swap_restores_the_old_server_files(self):
        self.init()
        before = {n: (self.tmp / 'bridge' / 'tls' / n).read_bytes() for n in cbc.TLS_FILES}
        self.hq.verify = 'failed'
        self.complete_server_rotation()
        self.hq.step()
        self.assertIn('server-cert.rolled-back', self.hq.types())
        self.assertEqual({n: (self.tmp / 'bridge' / 'tls' / n).read_bytes() for n in cbc.TLS_FILES}, before)
        self.assertEqual(self.bridge.restarts, 2, 'restart with the new files, restart with the old')
        self.assertEqual(self.flows('server-cert')[0]['state'], 'rolled-back')
        self.assertEqual(self.cred('server-cert')['state'], 'FAILED')
        self.assertTrue(any('FAILED' in a for a in self.status()['alerts']))
        self.assert_sealed()
        # Backoff: no automatic retry the next day; a manual trigger is allowed.
        self.clock.advance(days=1)
        self.assertEqual(self.run_agent()['started'], [])
        self.hq.verify = 'ok'
        self.assertEqual(self.cli('rotate-now', '--kind', 'server-cert')['rotate-now']['started'], ['server-cert'])
        self.hq.step()
        self.answer_verification()
        self.assertEqual(self.flows('server-cert')[-1]['state'], 'swapped')
        self.assertEqual(self.cred('server-cert')['state'], 'ROTATING', 'the failure is cleared by the success')
        self.no_secret_anywhere()

    def test_no_verify_answer_within_ten_minutes_rolls_back(self):
        self.init()
        before = (self.tmp / 'bridge' / 'tls' / 'server.crt').read_bytes()
        self.hq.verify = None
        start = self.clock.now()
        self.complete_server_rotation()
        flow = self.flows('server-cert')[0]
        self.assertEqual(flow['state'], 'verifying')
        self.assertEqual(self.clock.now(), start, 'a pending verification holds no lock while waiting for HQ')
        self.clock.advance(minutes=10, seconds=1)
        self.hq.write('verify.ok', flow['verify_id'])
        self.run_agent()
        self.assertEqual((self.tmp / 'bridge' / 'tls' / 'server.crt').read_bytes(), before)
        self.assertEqual(self.flows('server-cert')[0]['state'], 'rolled-back')
        self.hq.step()
        self.run_agent()
        self.assertEqual(self.hq.pins, {self.legacy_fp})
        self.assertEqual(self.flows('server-cert')[0]['cleanup_result'], 'removed')

    def test_a_bridge_that_does_not_come_back_is_rolled_back(self):
        self.init()
        before = (self.tmp / 'bridge' / 'tls' / 'server.key').read_bytes()
        self.run_agent()
        self.hq.step()
        real_restart = self.bridge.restart
        calls = []

        def flaky():
            calls.append(1)
            real_restart()
            if len(calls) == 1:
                self.bridge.up = False   # the new files do not start
        self.bridge.restart = flaky
        self.run_agent()
        self.assertEqual((self.tmp / 'bridge' / 'tls' / 'server.key').read_bytes(), before)
        self.assertEqual(len(calls), 2)
        self.hq.step()
        self.assertIn('server-cert.rolled-back', self.hq.types())
        self.assertNotIn('verify.request', self.hq.types())
        self.assert_sealed()

    def test_hq_refusing_the_pin_discards_the_staged_certificate(self):
        self.init()
        self.hq.pin = 'failed'
        self.run_agent()
        self.hq.step()
        self.run_agent()
        (flow,) = self.flows('server-cert')
        self.assertEqual(flow['state'], 'failed')
        self.assertEqual(self.bridge.restarts, 0)
        self.assertFalse((self.tmp / 'state' / 'flows' / flow['id']).exists())

    def test_flows_1_to_3_overlap_then_retire_after_24_hours(self):
        self.init()
        self.complete_server_rotation()
        old_client = self.hq.current['client-cert']
        c = self.hq.request_client_cert()
        h = self.hq.request_hmac('hq-cfmeet-hmac-20261206')
        s = self.hq.request_staff('hq-cfmeet-staff-20261206')
        self.run_agent()
        self.hq.step()
        types = self.hq.types()
        for t in ('client-cert.issued', 'hmac.enrolled', 'staff-key.enrolled'):
            self.assertIn(t, types)
        issued = next(m for m in self.hq.received if m['type'] == 'client-cert.issued')
        self.assertIn('URI:cf://staging/product-admin/cfmeet', sh('x509', '-noout', '-text', input=issued['cert_pem'].encode()).decode())
        self.assertIn('TLS Web Client Authentication', sh('x509', '-noout', '-text', input=issued['cert_pem'].encode()).decode())
        enrolled = next(m for m in self.hq.received if m['type'] == 'hmac.enrolled')
        staged = (self.tmp / 'bridge' / 'hmac' / 'hq-cfmeet-hmac-20261206.key').read_bytes()
        self.assertEqual(enrolled['sha256'], cbc.hashlib.sha256(staged).hexdigest())
        self.assertEqual(self.bridge.enrolments[('HMAC_KEY', 'hq-cfmeet-hmac-20261206')]['material'],
                         cbc.hashlib.sha256(cbc.hmac_key_bytes(staged.decode())).hexdigest())
        self.assertFalse((self.cfg.secrets / (h + '.hmac')).exists(), 'the spool secret is deleted after staging')
        self.assertTrue((self.tmp / 'bridge' / 'hmac' / 'hq-cfmeet-hmac-20261206.key').is_file())
        self.assert_sealed()
        # Overlap: old and new are both live.
        self.assertEqual(self.bridge.live('HMAC_KEY'), [LEGACY_HMAC, 'hq-cfmeet-hmac-20261206'])
        self.run_agent()   # the commits
        for f in (c, h, s):
            self.assertEqual(self.state()['flows'][f]['state'], 'committed')
        self.clock.advance(hours=23, minutes=59)
        self.run_agent()
        self.assertEqual(len(self.bridge.live('STAFF_KEY')), 2)
        self.clock.advance(minutes=2)
        self.run_agent()
        self.hq.step()
        self.assertEqual(self.bridge.live('HMAC_KEY'), ['hq-cfmeet-hmac-20261206'])
        self.assertEqual(self.bridge.live('STAFF_KEY'), ['hq-cfmeet-staff-20261206'])
        self.assertNotIn(old_client, self.bridge.live('CLIENT_CERT'))
        self.assertEqual(self.bridge.live('CLIENT_CERT'), [issued['fingerprint_sha256']])
        self.assertFalse((self.tmp / 'bridge' / 'hmac' / (LEGACY_HMAC + '.key')).exists(), 'old HMAC file removed')
        self.assertEqual(self.hq.types().count('rotation.retired'), 3)
        self.assert_sealed()
        doc = self.status()
        self.assertEqual(self.cred('hmac', doc)['key_id'], 'hq-cfmeet-hmac-20261206')
        self.assertEqual(self.cred('client-cert', doc)['key_id'], issued['fingerprint_sha256'])
        self.assertEqual(self.cred('policy-key', doc)['key_id'], 'cfmeet-policy-2026-11')
        # A replayed request is ignored.
        calls = len(self.bridge.calls)
        self.hq.write('staff-key.request', s, kid='hq-cfmeet-staff-20261206', public_key_hex='0' * 64)
        self.run_agent()
        self.assertEqual(len(self.bridge.calls), calls)
        self.no_secret_anywhere()

    def test_a_bad_csr_is_refused_and_nothing_is_enrolled(self):
        self.init()
        self.complete_server_rotation()
        c = self.hq.request_client_cert(csr='-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n')
        calls = len(self.bridge.calls)
        self.run_agent()
        self.hq.step()
        self.assertEqual(self.hq.received[-1]['type'], 'client-cert.failed')
        self.assertIn('CSR', self.hq.received[-1]['reason'])
        self.assertEqual(len(self.bridge.calls), calls)
        self.assertEqual(self.state()['flows'][c]['state'], 'failed')
        self.assertEqual(self.cred('client-cert')['state'], 'FAILED')

    def test_enrolment_failure_unstages_the_hmac_file_and_deletes_the_secret(self):
        self.init()
        self.bridge.fail.add('enroll-hmac')
        h = self.hq.request_hmac('hq-cfmeet-hmac-20261206')
        self.run_agent()
        self.hq.step()
        self.assertEqual([m['type'] for m in self.hq.received if m['id'] == h], ['hmac.failed'])
        self.assertFalse((self.tmp / 'bridge' / 'hmac' / 'hq-cfmeet-hmac-20261206.key').exists())
        self.assertFalse((self.cfg.secrets / (h + '.hmac')).exists())
        self.assertEqual(self.state()['flows'][h]['state'], 'failed')
        self.assert_sealed()
        self.bridge.fail.add('enroll-cert')
        c = self.hq.request_client_cert()
        self.run_agent()
        self.hq.step()
        self.assertEqual(self.state()['flows'][c]['state'], 'failed')
        self.assertEqual(self.cred('hmac')['state'], 'FAILED')
        self.assertEqual(self.cred('client-cert')['state'], 'FAILED')

    def test_bad_kids_and_missing_secrets_are_refused(self):
        self.init()
        bad = self.hq.request_hmac('../../etc/passwd')
        missing = self.hq.request_hmac('hq-cfmeet-hmac-20261207', secret=False)
        staff = self.hq.write('staff-key.request', str(uuid.uuid4()), kid='hq-cfmeet-staff-20261206', public_key_hex='XYZ')
        self.run_agent()
        for f in (bad, missing, staff):
            self.assertEqual(self.state()['flows'][f]['state'], 'failed')
        self.assertEqual(self.bridge.calls, [])
        self.assertFalse((self.cfg.secrets / (bad + '.hmac')).exists())
        self.assert_sealed()

    def test_hq_abort_revokes_the_new_principal_and_removes_its_file(self):
        self.init()
        self.hq.commit = False
        h = self.hq.request_hmac('hq-cfmeet-hmac-20261206')
        s = self.hq.request_staff('hq-cfmeet-staff-20261206')
        self.run_agent()
        self.hq.step()
        self.run_agent()
        self.hq.step()
        self.assertEqual(self.state()['flows'][h]['state'], 'aborted')
        self.assertEqual(self.bridge.live('HMAC_KEY'), [LEGACY_HMAC])
        self.assertEqual(self.bridge.live('STAFF_KEY'), [LEGACY_STAFF])
        self.assertFalse((self.tmp / 'bridge' / 'hmac' / 'hq-cfmeet-hmac-20261206.key').exists())
        self.assertTrue((self.tmp / 'bridge' / 'hmac' / (LEGACY_HMAC + '.key')).exists())
        self.assertEqual([m['type'] for m in self.hq.received if m['id'] == s][-1], 'rotation.aborted')
        self.assertEqual(self.cred('hmac')['state'], 'FAILED')
        self.assert_sealed()

    def test_an_uncommitted_enrolment_is_only_alerted_hq_aborts_its_own_flows(self):
        self.init()
        s = self.hq.request_staff('hq-cfmeet-staff-20261206')
        self.run_agent()
        for path in self.cfg.outbox.glob('*.json'):
            path.unlink()     # HQ never answers
        self.clock.advance(days=8)
        self.run_agent()
        self.assertEqual(self.state()['flows'][s]['state'], 'enrolled', 'the initiator (HQ) aborts on timeout')
        self.assertEqual(self.cred('staff-key')['state'], 'FAILED')
        self.assertIn('hq-cfmeet-staff-20261206', self.bridge.live('STAFF_KEY'))
        self.hq.write('rotation.abort', s, ref_type='staff-key', reason='RESPONSE_TIMEOUT',
                      new={'kind': 'STAFF_KEY', 'key_id': 'hq-cfmeet-staff-20261206'})
        self.run_agent()
        self.assertEqual(self.bridge.live('STAFF_KEY'), [LEGACY_STAFF])

    def test_a_cf_initiated_request_hq_never_takes_is_withdrawn_after_seven_days(self):
        self.init()
        self.run_agent()                               # server-pin.add, HQ inactive (Changes 9)
        self.clock.advance(days=3)
        self.run_agent()
        self.assertEqual(len(list(self.cfg.outbox.glob('*.json'))), 1, 'long waits are tolerated')
        self.clock.advance(days=5)
        self.run_agent()
        self.assertEqual(self.flows('server-cert')[0]['state'], 'expired')
        self.assertEqual(list(self.cfg.outbox.glob('*.json')), [], 'the unread request is withdrawn')
        self.clock.advance(days=2)
        self.assertEqual(self.run_agent()['started'], [], 'automatic retries back off 3 days')
        self.clock.advance(days=2)
        self.assertEqual(self.run_agent()['started'], ['server-cert'])

    def test_kids_take_a_suffix_and_are_never_reused(self):
        self.init()
        self.hq.commit = False
        a = self.hq.request_hmac('hq-cfmeet-hmac-20261206')
        self.run_agent()
        self.hq.step()
        self.run_agent()                               # aborted: the kid is revoked
        again = self.hq.request_hmac('hq-cfmeet-hmac-20261206')
        second = self.hq.request_hmac('hq-cfmeet-hmac-20261206-2', newline=True)
        self.run_agent()
        self.hq.step()
        self.assertEqual(self.state()['flows'][a]['state'], 'aborted')
        self.assertEqual(self.state()['flows'][again]['state'], 'failed')
        self.assertIn('used before', self.state()['flows'][again]['reason'])
        self.assertEqual(self.state()['flows'][second]['state'], 'enrolled')
        enrolled = next(m for m in self.hq.received if m['id'] == second and m['type'] == 'hmac.enrolled')
        staged = (self.tmp / 'bridge' / 'hmac' / 'hq-cfmeet-hmac-20261206-2.key').read_bytes()
        self.assertTrue(staged.endswith(b'\n'), 'the exact spool bytes are staged')
        self.assertEqual(enrolled['sha256'], cbc.hashlib.sha256(staged).hexdigest(), 'sha256 of the exact file bytes')
        self.assert_sealed()

    def test_a_commit_naming_another_credential_is_refused(self):
        self.init()
        s = self.hq.request_staff('hq-cfmeet-staff-20261206')
        self.run_agent()
        for path in self.cfg.outbox.glob('*.json'):
            path.unlink()
        self.hq.write('rotation.commit', s, ref_type='staff-key', new={'kind': 'STAFF_KEY', 'key_id': 'other'},
                      old={'kind': 'STAFF_KEY', 'key_id': LEGACY_STAFF})
        self.run_agent()
        self.assertEqual(self.state()['flows'][s]['state'], 'enrolled')
        self.hq.write('rotation.commit', s, ref_type='staff-key', old={'kind': 'STAFF_KEY', 'key_id': LEGACY_STAFF})
        self.run_agent()
        self.assertEqual(self.state()['flows'][s]['state'], 'enrolled', 'a repeated (id, type) is not processed')

    def test_hq_refusing_to_remove_its_last_pin_ends_the_rotation_with_an_alert(self):
        self.init()
        self.complete_server_rotation()
        self.hq.remove_pin = 'refused'
        self.clock.advance(days=2)
        self.run_agent()
        self.hq.step()
        self.run_agent()
        self.assertEqual(self.flows('server-cert')[0]['state'], 'done')
        self.assertIn('LAST_PIN_REFUSED', self.state()['failures']['server-cert']['reason'])

    def test_status_is_readable_by_hq_and_policy_dates_follow_the_period(self):
        self.init()
        self.complete_server_rotation()
        self.hq.request_hmac('hq-cfmeet-hmac-20261206')
        self.hq.request_staff('hq-cfmeet-staff-20261206')
        self.run_agent()
        self.hq.step()
        self.run_agent()
        committed = self.clock.now()
        doc = self.status()
        self.assertEqual(cbc.parse_time(self.cred('hmac', doc)['not_after']) - committed, dt.timedelta(days=180))
        self.assertEqual(cbc.parse_time(self.cred('staff-key', doc)['not_after']) - committed, dt.timedelta(days=270))
        self.assertEqual(self.cred('hmac', doc)['last_rotation']['key_id'], 'hq-cfmeet-hmac-20261206')
        self.assertEqual(doc['agent'], 'cfmeet-bridge-credentials')
        if POSIX:
            status = self.tmp / 'spool' / 'status'
            self.assertEqual(stat.S_IMODE(os.stat(status).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(status / 'cfmeet.json').st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(os.stat(self.tmp / 'spool' / 'hq-to-cfmeet').st_mode), 0o700)

    def test_flow_5_intermediate_rotation_then_retirement_of_the_old_intermediate(self):
        self.init()
        self.complete_server_rotation()
        self.clock.advance(days=2)
        self.run_agent()
        self.hq.step()
        self.run_agent()               # server rotation done
        c = self.hq.request_client_cert()
        self.run_agent()
        self.hq.step()
        self.run_agent()
        old_inter = (self.tmp / 'ca' / 'intermediate.pem').read_bytes()
        self.cli('init-intermediate', '--root-key', str(self.root_key), '--root-cert', str(self.root_pem), '--force')
        new_inter = (self.tmp / 'ca' / 'intermediate-next.pem').read_bytes()
        result = self.run_agent()
        self.assertEqual(result['started'], ['ca'])
        self.hq.step()
        self.assertEqual(self.hq.received[-1]['type'], 'ca-bundle.add')
        self.assertEqual(len(cbc.cert_blocks(self.hq.received[-1]['ca_bundle_pem'].encode())), 3)
        result = self.answer_verification()  # verify the client CA addition, promote, then start flow 4
        self.assertEqual(result['started'], ['server-cert'])
        self.assertEqual((self.tmp / 'ca' / 'intermediate.pem').read_bytes(), new_inter)
        self.assertEqual((self.tmp / 'ca' / 'intermediate-prev.pem').read_bytes(), old_inter)
        self.hq.step()
        self.answer_verification()      # server swapped to a leaf from the new intermediate
        self.assertEqual(self.server_blocks()[1], cbc.cert_blocks(new_inter)[0])
        self.clock.advance(days=2)
        self.run_agent()
        self.hq.step()
        self.run_agent()               # old server pin removed
        # HQ's client certificate still chains to the old intermediate: it is kept.
        self.assertNotIn('ca-bundle.remove', self.hq.types())
        self.hq.request_client_cert()
        self.run_agent()
        self.hq.step()
        self.run_agent()
        self.hq.step()
        self.assertIn('ca-bundle.remove', self.hq.types())
        self.answer_verification()
        requests = [m for m in self.hq.received if m['type'] == 'verify.request' and m['ref_type'] == 'ca-bundle']
        self.assertEqual(len({m['id'] for m in requests}), 2)
        ca_files = cbc.cert_blocks((self.tmp / 'bridge' / 'tls' / 'hq-client-ca.pem').read_bytes())
        self.assertNotIn(cbc.fingerprint(old_inter), {cbc.fingerprint(b) for b in ca_files})
        self.assertFalse((self.tmp / 'ca' / 'intermediate-prev.key').exists())
        self.assertEqual(self.flows('ca-bundle')[0]['state'], 'done')
        self.assertTrue(self.hq.probe())
        self.assert_sealed()
        self.no_secret_anywhere()
        del c

    def test_status_bands_at_90_60_30_and_7_days(self):
        self.init()
        self.complete_server_rotation()
        not_after = cbc.parse_time(self.cred('server-cert')['not_after'])
        agent = self.agent()
        expected = {100: None, 89: 90, 59: 60, 29: 30, 6: 7}
        for days, b in expected.items():
            self.clock.t = not_after - dt.timedelta(days=days, hours=1)
            doc = agent.status_document()
            server = self.cred('server-cert', doc)
            self.assertEqual(server['days_left'], days)
            self.assertEqual(cbc.band(server['days_left']), b)
            alerts = [a for a in doc['alerts'] if a.startswith('server-cert:')]
            self.assertEqual(alerts, [] if b is None else ['server-cert: %d days left (band %d)' % (days, b)])
        self.assertEqual(self.cred('server-cert', doc)['state'], 'ROTATING')
        doc = agent.status_document()
        self.assertEqual(sorted(doc), ['agent', 'alerts', 'checked_at', 'credentials', 'last_rotation', 'side', 'v'])
        self.assertEqual((doc['v'], doc['side']), (1, 'cfmeet'))
        for c in doc['credentials']:
            self.assertEqual(sorted(c), ['days_left', 'key_id', 'last_rotation', 'name', 'next_rotation_due', 'not_after',
                                         'state'])
            self.assertIn(c['state'], ('OK', 'DUE', 'ROTATING', 'FAILED'))

    def test_a_due_server_certificate_is_rotated_90_days_before_expiry(self):
        self.init()
        self.complete_server_rotation()
        self.clock.advance(days=2)
        self.run_agent()
        self.hq.step()
        self.run_agent()
        not_after = cbc.parse_time(self.cred('server-cert')['not_after'])
        self.clock.t = not_after - dt.timedelta(days=91)
        self.assertEqual(self.run_agent()['started'], [])
        self.clock.t = not_after - dt.timedelta(days=89)
        self.assertEqual(self.agent().server_due(), 'expires in 89 days')
        self.assertEqual(self.run_agent()['started'], ['server-cert'])

    def test_backup_and_restore_round_trip(self):
        self.init()
        self.complete_server_rotation()
        result = self.cli('backup')['backup']
        path = self.tmp / 'backups' / result['backup']
        blob = path.read_bytes()
        self.assertTrue(blob.startswith(cbc.BACKUP_MAGIC))
        key = (self.tmp / 'ca' / 'intermediate.key').read_bytes()
        self.assertNotIn(key.splitlines()[1], blob)
        if POSIX:
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        originals = {p.name: p.read_bytes() for p in (self.tmp / 'ca').iterdir()}
        state = (self.tmp / 'state' / 'state.json').read_text()
        self.cli('restore', '--file', str(path), code=1)
        self.assertIn('--force', self.err.getvalue())
        for p in (self.tmp / 'ca').iterdir():
            if p.name != 'backup.key':
                cbc.remove_file(p)
        cbc.remove_file(self.tmp / 'state' / 'state.json')
        self.cli('restore', '--file', str(path))
        self.assertEqual({p.name: p.read_bytes() for p in (self.tmp / 'ca').iterdir()}, originals)
        self.assertEqual(json.loads((self.tmp / 'state' / 'state.json').read_text())['flows'],
                         json.loads(state)['flows'])
        tampered = self.tmp / 'tampered.bak'
        tampered.write_bytes(blob[:-5] + b'xxxxx')
        self.cli('restore', '--file', str(tampered), '--force', code=1)
        self.assertIn('damaged', self.err.getvalue())
        # Retention: backups older than 30 days are pruned.
        self.clock.advance(days=31)
        self.cli('backup')
        self.assertFalse(path.exists())
        self.no_secret_anywhere()

    def test_run_takes_a_backup_and_dry_run_changes_nothing(self):
        self.init()
        self.cli('run', '--dry-run')
        self.assertFalse((self.tmp / 'state' / 'state.json').exists())
        self.assertEqual(list(self.cfg.outbox.glob('*.json')), [])
        self.run_agent()
        self.assertEqual(len(list((self.tmp / 'backups').glob('*.bak'))), 1)
        self.bridge.env['ADMIN_BRIDGE_ENABLED'] = 'false'
        self.cli('run', '--dry-run', code=1)
        self.assertIn('not enabled', self.err.getvalue())

    def test_dry_run_fails_without_an_intermediate(self):
        self.cli('run', '--dry-run', code=1)
        self.assertIn('not initialised', self.err.getvalue())

    def test_a_broken_seal_stops_all_work_and_alerts(self):
        self.init()
        (self.tmp / 'bridge' / 'tls' / 'extra.pem').write_text('x')
        h = self.hq.request_hmac('hq-cfmeet-hmac-20261206')
        self.run_agent()
        self.assertTrue((self.cfg.inbox / ('%s.hmac.request.json' % h)).exists(), 'nothing is processed')
        self.assertTrue(any(a.startswith('bridge-files:') for a in self.status()['alerts']))
        self.assertEqual(self.bridge.calls, [])

    def test_the_lock_prevents_overlapping_runs(self):
        self.init()
        with cbc.agent_lock(self.cfg):
            self.assertEqual(self.cli('run'), {'busy': 'another credential rotation run holds the lock'})
        self.assertEqual(list(self.cfg.outbox.glob('*.json')), [])

    def test_invalid_messages_are_archived_unprocessed(self):
        self.init()
        (self.cfg.inbox / 'junk.json').write_text('{not json')
        (self.cfg.inbox / 'spoof.json').write_text(json.dumps({'v': 1, 'id': str(uuid.uuid4()), 'type': 'hmac.request',
                                                               'from': 'cfmeet', 'created_at': '2026-12-06T00:00:00Z'}))
        self.run_agent()
        self.assertEqual(sorted(p.name for p in (self.cfg.inbox / 'rejected').iterdir()), ['junk.json', 'spoof.json'])
        audit = (self.tmp / 'log' / 'audit.jsonl').read_text()
        self.assertEqual(audit.count('"event": "rejected"'), 2)

    def test_policy_verification_round_trip_through_the_spool(self):
        self.init()
        flow_id, ok = cbc.request_verification(self.cfg, 'policy-key', timeout=600, now=self.clock.now,
                                               sleep=self.clock.sleep)
        self.assertTrue(ok)
        self.assertEqual(self.hq.received[-1], dict(self.hq.received[-1], type='verify.request', id=flow_id,
                                                     ref_type='policy-key'))
        self.hq.verify = None
        _, ok = cbc.request_verification(self.cfg, 'policy-key', timeout=600, now=self.clock.now, sleep=self.clock.sleep)
        self.assertIsNone(ok)


class Units(unittest.TestCase):
    def test_bands(self):
        self.assertEqual([cbc.band(d) for d in (None, 400, 91, 90, 61, 60, 31, 30, 8, 7, 0, -3)],
                         [None, None, None, 90, 90, 60, 60, 30, 30, 7, 7, 7])

    def test_hmac_key_decoding_matches_the_bridge(self):
        good = base64.urlsafe_b64encode(bytes(range(32))).decode()
        self.assertEqual(cbc.hmac_key_bytes(good), bytes(range(32)))
        self.assertEqual(cbc.hmac_key_bytes(good.rstrip('=') + '\n'), bytes(range(32)))
        self.assertIsNone(cbc.hmac_key_bytes(base64.urlsafe_b64encode(bytes(31)).decode()))
        self.assertIsNone(cbc.hmac_key_bytes('not base64!'))

    def test_safe_detail_never_echoes_material(self):
        self.assertEqual(cbc._detail('-----BEGIN PRIVATE KEY-----'), '')
        self.assertEqual(cbc._detail('x' * 10 + 'A' * 50), '')
        self.assertEqual(cbc._detail('postgres://u:p@h/db'), '')
        self.assertEqual(cbc._detail('error: unable to load key'), ' (error: unable to load key)')

    def test_kid_formats(self):
        self.assertTrue(cbc.HMAC_KID.fullmatch('hq-cfmeet-hmac-20261206'))
        self.assertFalse(cbc.HMAC_KID.fullmatch('hq-cfmeet-hmac-2026120'))
        self.assertTrue(cbc.STAFF_KID.fullmatch('hq-cfmeet-staff-20261206'))
        self.assertTrue(cbc.POLICY_KID.fullmatch('cfmeet-policy-2026-12'))

    def test_messages_are_written_as_id_dot_type(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        cfg = cbc.Config({'ROTATION_ROOT': str(tmp / 's'), 'CFMEET_ROTATION_STATE': str(tmp / 'st'),
                          'CFMEET_ROTATION_LOG': str(tmp / 'l')})
        a = cbc.Agent(cfg, cbc.NoHooks())
        a.ensure_dirs()
        a.send('verify.request', 'f' * 8 + '-0000-0000-0000-' + '0' * 12, ref_type='policy-key')
        (path,) = cfg.outbox.glob('*.json')
        self.assertTrue(path.name.endswith('.verify.request.json'))
        msg = json.loads(path.read_text())
        self.assertEqual((msg['v'], msg['from'], msg['type']), (1, 'cfmeet', 'verify.request'))
        cbc.parse_time(msg['created_at'])


if __name__ == '__main__':
    unittest.main()
