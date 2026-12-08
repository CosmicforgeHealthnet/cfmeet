"""install-bridge-credential-rotation and rotate-admin-bridge-policy-key (bridge_credential_operations):
order, refusals before any change, installed files and units, journal, rollback, policy env and the
HQ verification through the spool."""
import contextlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bridge_credential_operations as bro
import coordinated_release as cr
import production as p

REPO = Path(__file__).resolve().parents[3]
SHA = 'a' * 40
OLD_KEY, NEW_KEY = '1' * 64, '2' * 64
TENANT = '0f2c1d3e-4b5a-4c6d-8e9f-a0b1c2d3e4f5'


@contextlib.contextmanager
def isolated(intermediate=True):
    """Every path the operations touch, inside one temporary directory."""
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        ca = root / 'etc-cfmeet-bridge-ca'
        if intermediate:
            ca.mkdir()
            for name in ('intermediate.key', 'intermediate.pem', 'root.pem'):
                (ca / name).write_text('x')
        paths = {'INSTALL_DIR': root / 'opt' / 'admin-bridge-credentials', 'SYSTEMD': root / 'systemd',
                 'SPOOL': root / 'spool', 'CA_DIR': ca, 'STATE': root / 'state', 'LOG': root / 'log',
                 'BACKUPS': root / 'backups'}
        (root / 'systemd').mkdir()
        with contextlib.ExitStack() as stack:
            for name, value in paths.items():
                stack.enter_context(patch.object(bro, name, value))
            stack.enter_context(patch.object(cr, 'WORK', root / 'coordinated'))
            stack.enter_context(patch.object(cr, 'JOURNAL', root / 'coordinated' / 'journal.json'))
            stack.enter_context(patch.object(cr, 'emit', lambda *a: None))
            stack.enter_context(patch.object(p, 'regression', lambda: None))
            yield root


class Recorder:
    def __init__(self, dry=None):
        self.calls, self.dry = [], dry

    def systemctl(self, *args):
        self.calls.append(('systemctl',) + args)
        return 0, 'disabled' if args[0] == 'is-enabled' else ''

    def run(self, *args, input=None):
        self.calls.append(args)
        return ''

    def dry_run(self):
        self.calls.append(('dry-run',))
        if isinstance(self.dry, Exception):
            raise self.dry
        return {'run': {'dryRun': True, 'problems': [], 'inbox': 0, 'serverRotationDue': 'issuing intermediate changed'}}

    @contextlib.contextmanager
    def active(self):
        with patch.object(bro, 'systemctl', self.systemctl), patch.object(bro.p, 'run', self.run), \
                patch.object(bro, 'dry_run', self.dry_run), patch.object(bro.subprocess, 'run', lambda *a, **k: None):
            yield self


class Install(unittest.TestCase):
    def test_it_is_ordered_after_the_hq_enablement_and_offered_last(self):
        self.assertEqual(cr.OPERATIONS[-2:], ('install-bridge-credential-rotation', 'rotate-admin-bridge-policy-key'))
        self.assertEqual(cr.BRIDGE_ROTATION['install-bridge-credential-rotation'][0], ('activate-admin-bridge-hq',))
        self.assertEqual(cr.BRIDGE_ROTATION['rotate-admin-bridge-policy-key'][0],
                         ('activate-admin-bridge-hq', 'install-bridge-credential-rotation'))
        with isolated(), patch.object(cr, 'done', lambda op: False), \
                patch.object(bro, 'install', side_effect=AssertionError('must not run')):
            with self.assertRaisesRegex(RuntimeError, 'complete activate-admin-bridge-hq first'):
                cr.run('install-bridge-credential-rotation', SHA, '1-1')
            with self.assertRaisesRegex(RuntimeError, 'install-bridge-credential-rotation'):
                cr.run('rotate-admin-bridge-policy-key', SHA, '1-1', 'policy-key-rotated')

    def test_it_refuses_without_the_intermediate_or_with_a_confirmation_changing_nothing(self):
        with isolated(intermediate=False) as root, Recorder().active() as rec:
            with self.assertRaisesRegex(RuntimeError, 'init-intermediate'):
                bro.install(cr, SHA, '1-1', '')
            with self.assertRaisesRegex(RuntimeError, 'no confirmation'):
                bro.install(cr, SHA, '1-1', 'yes')
            self.assertEqual(rec.calls, [])
            self.assertFalse((root / 'coordinated' / 'journal.json').exists())
            self.assertFalse((root / 'spool').exists())

    def test_it_refuses_to_replace_an_unowned_unit(self):
        with isolated() as root, Recorder().active() as rec:
            (root / 'systemd' / 'cfmeet-bridge-credentials.timer').write_text('[Timer]\nOnCalendar=hourly\n')
            with self.assertRaisesRegex(RuntimeError, 'unowned systemd unit'):
                bro.install(cr, SHA, '1-1', '')
            self.assertEqual(rec.calls, [])

    def test_it_installs_the_agent_units_and_spool_then_dry_runs_before_enabling(self):
        with isolated() as root, Recorder().active() as rec:
            bro.install(cr, SHA, '1-1', '')
            tool = root / 'opt' / 'admin-bridge-credentials' / 'cfmeet_bridge_credentials.py'
            self.assertEqual(tool.read_text(encoding='utf-8'),
                             (REPO / 'infra/admin-bridge-credentials/cfmeet_bridge_credentials.py').read_text(encoding='utf-8'))
            service = (root / 'systemd' / 'cfmeet-bridge-credentials.service').read_text()
            timer = (root / 'systemd' / 'cfmeet-bridge-credentials.timer').read_text()
            path = (root / 'systemd' / 'cfmeet-bridge-credentials.path').read_text()
            self.assertIn('Type=oneshot', service)
            self.assertIn('ExecStart=/usr/bin/python3 %s run' % tool, service)
            self.assertIn('ReadWritePaths=%s' % (root / 'etc-cfmeet-bridge-ca'), service)
            for line in ('OnCalendar=daily', 'RandomizedDelaySec=1h', 'Persistent=true'):
                self.assertIn(line, timer)
            fallback = (root / 'systemd' / 'cfmeet-bridge-credentials-poll.timer').read_text()
            for line in ('OnBootSec=45s', 'OnUnitInactiveSec=45s', 'AccuracySec=1s'):
                self.assertIn(line, fallback)
            self.assertIn('PathChanged=%s' % (root / 'spool' / 'hq-to-cfmeet'), path)
            for sub in bro.SPOOL_DIRS:
                d = root / 'spool' / sub
                self.assertTrue(d.is_dir(), sub)
                if os.name == 'posix':
                    self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o755 if sub == 'status' else 0o700)
            self.assertTrue((root / 'log' / 'audit.jsonl').exists())
            order = [c for c in rec.calls if c[0] in ('systemctl', 'dry-run') and c[1:2] != ('is-enabled',)]
            self.assertEqual(order, [('systemctl', 'daemon-reload'), ('dry-run',),
                                     ('systemctl', 'enable', '--now', 'cfmeet-bridge-credentials.timer',
                                      'cfmeet-bridge-credentials.path', 'cfmeet-bridge-credentials-poll.timer')])
            (entry,) = cr.load_journal()
            self.assertEqual((entry['operation'], entry['status']), ('install-bridge-credential-rotation', 'done'))
            self.assertEqual(set(entry['bridgeRotation']['files']), bro.owned_paths())
            self.assertTrue(all(v is None for v in entry['bridgeRotation']['files'].values()))

    def test_a_failing_dry_run_restores_everything_and_enables_nothing(self):
        with isolated() as root, Recorder(dry=RuntimeError('The agent dry run failed: x')).active() as rec:
            with self.assertRaisesRegex(RuntimeError, 'dry run failed'):
                bro.install(cr, SHA, '1-1', '')
            self.assertFalse(any(c[1:3] == ('enable', '--now') for c in rec.calls))
            self.assertFalse((root / 'systemd' / 'cfmeet-bridge-credentials.service').exists())
            self.assertFalse((root / 'opt' / 'admin-bridge-credentials').exists())
            self.assertFalse((root / 'spool' / 'hq-to-cfmeet').exists())
            self.assertTrue((root / 'log' / 'audit.jsonl').exists(), 'the audit log is never removed')
            (entry,) = cr.load_journal()
            self.assertEqual(entry['status'], 'failed')

    def test_rollback_restores_the_previous_units_and_keeps_the_spool(self):
        with isolated() as root, Recorder().active() as rec:
            bro.install(cr, SHA, '1-1', '')
            (root / 'spool' / 'hq-to-cfmeet' / 'x.json').write_text('{}')
            rec.calls.clear()
            cr.rollback(SHA, '2-1')
            self.assertIn(('systemctl', 'disable', '--now', 'cfmeet-bridge-credentials.timer'), rec.calls)
            self.assertIn(('systemctl', 'disable', '--now', 'cfmeet-bridge-credentials.path'), rec.calls)
            self.assertFalse((root / 'systemd' / 'cfmeet-bridge-credentials.timer').exists())
            self.assertTrue((root / 'spool' / 'hq-to-cfmeet' / 'x.json').exists())
            self.assertEqual(cr.load_journal()[-1]['status'], 'rolled-back')

    def test_undo_refuses_unexpected_paths(self):
        with isolated(), Recorder().active() as rec:
            with self.assertRaisesRegex(RuntimeError, 'unexpected'):
                bro.undo({'files': {'/etc/passwd': None}, 'enabled': {}, 'createdDirs': []})
            files = {name: None for name in bro.owned_paths()}
            with self.assertRaisesRegex(RuntimeError, 'unexpected'):
                bro.undo({'files': files, 'enabled': {}, 'createdDirs': ['/etc']})
            self.assertEqual(rec.calls, [])


class FakeTool:
    def __init__(self, inbox, result=True):
        self.inbox, self.result, self.calls = inbox, result, []

    def Config(self):
        return type('Cfg', (), {'inbox': self.inbox})()

    @contextlib.contextmanager
    def agent_lock(self, cfg, wait=0):
        self.calls.append(('lock', wait))
        yield

    def request_verification(self, cfg, ref_type, timeout):
        self.calls.append(('verify', ref_type, timeout))
        return 'id-1', self.result


def policy_record(**changes):
    record = {'policy_revision': 2, 'policy_key_id': 'cfmeet-policy-2026-12', 'policy_public_key_hex': NEW_KEY,
              'hq_workload_uri': 'cf://staging/product-admin/cfmeet', 'enrolled_markets': ['GLOBAL'],
              'enrolled_tenants': [TENANT], 'transport': 'same-host'}
    record.update(changes)
    return record


class PolicyKey(unittest.TestCase):
    running = {'CF_RUNTIME_ENVIRONMENT': 'production', 'CF_SERVICE_AUTH_KEY_ID': 'k', 'CF_SERVICE_AUTH_PRIVATE_KEY_FILE': '/f',
               'ADMIN_BRIDGE_ENABLED': 'true', 'ADMIN_BRIDGE_POLICY_REVISION': '1',
               'ADMIN_BRIDGE_POLICY_KEY_ID': 'cfmeet-policy-2026-11', 'ADMIN_BRIDGE_POLICY_PUBLIC_KEY_HEX': OLD_KEY}

    @contextlib.contextmanager
    def setting(self, record, running=None, policies=None, result=True, ready=None):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'enable.json').write_text(json.dumps(record))
            (root / 'inbox').mkdir()
            digest = 'd' * 64
            state = {'certs': 1, 'staffKeys': 1, 'hmac': {'hq-cfmeet-hmac-2026-11': digest},
                     'policies': policies if policies is not None else {'1': 'cfmeet-policy-2026-11',
                                                                         '2': 'cfmeet-policy-2026-12'}}
            tool = FakeTool(root / 'inbox', result)
            applied = []

            def apply(op, sha, run_id, changes, post=None, **kw):
                applied.append((op, changes))
                post()

            with patch.object(cr, 'env_of', lambda name: dict(running or self.running)), \
                    patch.object(cr, 'ADMIN_BRIDGE_ROOT', root), \
                    patch.object(cr, 'admin_bridge_material', lambda: {'hq-cfmeet-hmac-2026-11': digest}), \
                    patch.object(cr.release, 'db_sql', lambda db, sql: json.dumps(state)), \
                    patch.object(cr, 'apply_activation', apply), patch.object(cr, 'emit', lambda *a: None), \
                    patch.object(cr, 'admin_bridge_ready_document',
                                 lambda: ready or {'enabled': True, 'policy_revision': 2}), \
                    patch.object(bro, 'load_tool', lambda: tool):
                yield applied, tool

    def test_it_recreates_the_bridge_with_the_three_policy_values_and_waits_for_hq(self):
        with self.setting(policy_record()) as (applied, tool):
            bro.rotate_policy_key(cr, SHA, '1-1', 'policy-key-rotated')
        ((op, [(service, env)]),) = applied
        self.assertEqual((op, service), ('rotate-admin-bridge-policy-key', 'admin-bridge'))
        self.assertEqual(env, {'ADMIN_BRIDGE_POLICY_REVISION': '2', 'ADMIN_BRIDGE_POLICY_KEY_ID': 'cfmeet-policy-2026-12',
                               'ADMIN_BRIDGE_POLICY_PUBLIC_KEY_HEX': NEW_KEY})
        self.assertEqual(tool.calls, [('lock', 900), ('verify', 'policy-key', 600)])

    def test_no_hq_verification_or_a_wrong_revision_fails_the_step_so_it_is_restored(self):
        for result in (False, None):
            with self.setting(policy_record(), result=result):
                with self.assertRaisesRegex(RuntimeError, 'did not verify'):
                    bro.rotate_policy_key(cr, SHA, '1-1', 'policy-key-rotated')
        with self.setting(policy_record(), ready={'enabled': True, 'policy_revision': 1}) as (_, tool):
            with self.assertRaisesRegex(RuntimeError, 'policy revision 2'):
                bro.rotate_policy_key(cr, SHA, '1-1', 'policy-key-rotated')
            self.assertNotIn('verify', [c[0] for c in tool.calls])

    def test_refusals_change_nothing(self):
        cases = [
            (policy_record(), {}, 'confirm=policy-key-rotated', ''),
            (policy_record(), {'ADMIN_BRIDGE_ENABLED': 'false'}, 'not enabled', 'policy-key-rotated'),
            (policy_record(policy_key_id='cfmeet-policy-2026-11', policy_public_key_hex=OLD_KEY), {},
             'still names the running policy key', 'policy-key-rotated'),
            (policy_record(policy_key_id='policy-new'), {}, 'cfmeet-policy-YYYY-MM', 'policy-key-rotated'),
            (policy_record(policy_revision=1), {}, 'not newer', 'policy-key-rotated'),
        ]
        for record, running, message, confirm in cases:
            with self.setting(record, running=dict(self.running, **running)) as (applied, tool):
                with self.assertRaisesRegex(RuntimeError, message):
                    bro.rotate_policy_key(cr, SHA, '1-1', confirm)
                self.assertEqual((applied, tool.calls), ([], []))
        with self.setting(policy_record(), policies={'1': 'cfmeet-policy-2026-11', '2': 'cfmeet-policy-2026-11'}) \
                as (applied, _):
            with self.assertRaisesRegex(RuntimeError, 'signed by another key id'):
                bro.rotate_policy_key(cr, SHA, '1-1', 'policy-key-rotated')
            self.assertEqual(applied, [])


class Workflow(unittest.TestCase):
    def test_the_workflow_offers_transfers_and_tests_the_agent(self):
        workflow = (REPO / '.github/workflows/cfmeet-coordinated-release.yml').read_text(encoding='utf-8')
        self.assertIn('platform-acceptance, install-bridge-credential-rotation, rotate-admin-bridge-policy-key]', workflow)
        self.assertIn('rotate-admin-bridge-policy-key: policy-key-rotated', workflow)
        self.assertIn('cp infra/admin-bridge-credentials/cfmeet_bridge_credentials.py '
                      'infra/calling/production/admin-bridge-credentials/', workflow)
        self.assertIn("discover -s infra/admin-bridge-credentials -p 'test_*.py'", workflow)
        self.assertIn("inputs.operation == 'install-bridge-credential-rotation'", workflow)
        tests = (REPO / '.github/workflows/production-operation-tests.yml').read_text(encoding='utf-8')
        self.assertIn("discover -s infra/admin-bridge-credentials -p 'test_*.py'", tests)
        self.assertIn('"infra/admin-bridge-credentials/**"', tests)

    def test_the_tool_is_found_in_the_repository_layout(self):
        self.assertEqual(bro.tool_source(), REPO / 'infra/admin-bridge-credentials/cfmeet_bridge_credentials.py')
        self.assertTrue(hasattr(bro.load_tool(), 'request_verification'))


if __name__ == '__main__':
    unittest.main()
