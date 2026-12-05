"""Offline tests: CF Meet Partner Portal activations (partner_operations.py, ADR 0075)."""
import contextlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import coordinated_release as cr
import partner_operations as pp
from test_coordinated_release import REPO, isolated_work, permission_registry
from test_platform_operations import Capture, journal

SHA = 'a' * 40
PUBLIC_KEY = 'nk-1:' + 'A' * 43
SEALING_CHANGE = ('notifications', {'NOTIFICATIONS_HPKE_PRIVATE_KEY_FILE': '/run/secrets/x', 'NOTIFICATIONS_HPKE_KEY_ID': 'nk-1'},
                  {'mounts': [('/s/hpke', '/run/secrets/x')]})


def envs(**overrides):
    base = {
        'developer-platform': {'DEVELOPER_PLATFORM_GATEWAY_API_ENABLED': 'true', 'CF_NOTIFICATIONS_BASE_URL': 'https://x:8456'},
        'developer-platform-worker': {'CF_NOTIFICATIONS_BASE_URL': 'https://x:8456'},
        'api-gateway': {'API_GATEWAY_PUBLIC_ROUTING_ENABLED': 'true', 'CF_DEVELOPER_PLATFORM_BASE_URL': 'https://x:8455'},
        'admin-bridge': {'ADMIN_BRIDGE_WRITES_ENABLED': 'true'},
        'meeting-service': {'DEVELOPER_SESSION_BRIDGE_ENABLED': 'true'},
    }
    for name, values in overrides.items():
        base[name.replace('_', '-')].update(values)
    return base


@contextlib.contextmanager
def portal_env(values=None, status=200, email_codes=400, pepper=None):
    """Everything activate_portal touches on the VPS, faked: env, edge files, secrets, probes."""
    values = values or envs()
    with tempfile.TemporaryDirectory() as folder, isolated_work() as work:
        folder = Path(folder)
        site, snippet = folder / 'site', folder / 'snippet.conf'
        site.write_text('server { %s }' % cr.GATEWAY_INCLUDE)
        snippet.write_text('# the previous snippet\n')
        reloads, generated = [], []

        def secret_file(path, factory, uid=None, mode=0o400):
            if not path.exists():
                path.write_text(factory())
                generated.append((path.name, uid, mode))
            return path.read_text().strip()

        if pepper is not None:
            (folder / pp.PEPPER).write_text(pepper)
        stamped = {'x-correlation-id': 'c'}
        with patch.object(cr, 'env_of', lambda name: values[name]), \
                patch.object(cr, 'tls_route_present', lambda port: None), \
                patch.object(cr, 'has_signing_identity', lambda name: None), \
                patch.object(cr, 'require_publisher', lambda *a: None), \
                patch.object(cr, 'notification_sealing', lambda producer: (PUBLIC_KEY, [SEALING_CHANGE])), \
                patch.object(cr, 'secret_file', secret_file), \
                patch.object(cr.p, 'SECRETS', folder), \
                patch.object(cr, 'SITE', site), patch.object(cr, 'GATEWAY_SNIPPET', snippet), \
                patch.object(cr.p, 'reload_host_nginx', lambda: reloads.append(snippet.read_text())), \
                patch.object(cr, 'health', lambda name, attempts=45: None), \
                patch.object(cr, 'http_status', lambda url, method='GET', headers=None: (status, stamped)), \
                patch.object(pp, 'post_status', lambda cr_, path, body: (email_codes, stamped)), \
                patch.object(cr, 'public_smoke', lambda: {}), \
                patch.object(cr, 'emit', lambda kind, value: None):
            yield dict(work=work, snippet=snippet, reloads=reloads, generated=generated, folder=folder)


class Registration(unittest.TestCase):
    def test_every_operation_is_registered_with_its_prerequisites(self):
        for op in pp.OPERATIONS:
            self.assertIn(op, cr.ACTIVATIONS)
            self.assertEqual(cr.ACTIVATIONS[op][0], pp.REQUIRES[op])
            self.assertIn(op, cr.OPERATIONS)
            self.assertRegex(op, r'^[a-z][a-z-]{1,40}$')  # the workflow's input rule
            for required in pp.REQUIRES[op]:
                self.assertIn(required, cr.ACTIVATIONS, required)
        for word in (pp.DECISIONS_CONFIRM, pp.LEGACY_OFF_CONFIRM):
            self.assertRegex(word, r'^[a-z0-9,=-]{0,120}$')
        self.assertEqual(pp.LEGACY_OFF_CONFIRM, 'partner-memberships-moved')
        portal = pp.REQUIRES[pp.PORTAL]
        for required in ('activate-developer-platform', 'activate-gateway-routing', 'activate-notifications-email'):
            self.assertIn(required, portal)
        # HQ decides through the admin bridge: its partners family and HQ commands.
        self.assertEqual(pp.REQUIRES[pp.DECISIONS],
                         (pp.PORTAL, 'activate-admin-bridge-partners', 'activate-admin-bridge-hq-commands'))
        self.assertEqual(pp.REQUIRES[pp.LEGACY_OFF], (pp.PORTAL,))

    def test_the_workflow_offers_every_partner_operation(self):
        workflow = (REPO / '.github/workflows/cfmeet-coordinated-release.yml').read_text()
        options = [o.strip() for o in re.search(r'options: \[([^\]]+)\]', workflow).group(1).split(',')]
        for op in pp.OPERATIONS:
            self.assertIn(op, options)

    def test_the_runbook_documents_every_partner_operation(self):
        runbook = (REPO / 'docs/operations/coordinated-production-release.md').read_text(encoding='utf-8')
        for op in pp.OPERATIONS:
            self.assertIn('`%s`' % op, runbook)
        for word in (pp.DECISIONS_CONFIRM, pp.LEGACY_OFF_CONFIRM):
            self.assertIn(word, runbook)

    def test_the_grant_matches_the_permission_registry(self):
        self.assertEqual(pp.GRANTS, ((pp.PORTAL, 'developer-platform', 'api-gateway', ('developer-request-log.ingest',)),))
        self.assertEqual(cr.validate_grants(permission_registry(), pp.GRANTS), [])
        for row in pp.GRANTS:
            self.assertIn(row, cr.GRANTS)
        self.assertFalse([g for g in cr.GRANTS if g[0] in (pp.DECISIONS, pp.LEGACY_OFF)])

    def test_every_flag_is_a_known_service_setting_shown_by_inspect(self):
        config = (REPO / 'services/developer-platform/src/config/mod.rs').read_text(encoding='utf-8')
        gateway = (REPO / 'services/api-gateway/src/config/mod.rs').read_text(encoding='utf-8')
        for service, flag, op in pp.PARTNER_FLAGS:
            self.assertIn(service, cr.SERVICES)
            self.assertIn(op, pp.OPERATIONS)
            self.assertIn(flag, cr.FLAGS)
            self.assertIn('`%s`' % flag, gateway if service == 'api-gateway' else config, flag)
        for (service, var), _ in pp.PARTNER_SETTINGS.items():
            self.assertIn(var, cr.FLAGS)
            self.assertIn(var, gateway if service == 'api-gateway' else config, var)
        flags = cr.safe_flags({pp.PEPPER_VAR: pp.PEPPER_TARGET, 'API_GATEWAY_CLIENT_IP_HEADER': 'x-real-ip',
                               'DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED': 'true'})
        self.assertEqual(flags[pp.PEPPER_VAR], 'present')
        self.assertEqual(flags['API_GATEWAY_CLIENT_IP_HEADER'], 'x-real-ip')
        self.assertEqual(flags['DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED'], 'true')


class SafeDefaults(unittest.TestCase):
    RUNNING = {
        'developer-platform': {'DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED': 'true', pp.PEPPER_VAR: pp.PEPPER_TARGET,
                               'CF_NOTIFICATIONS_SEALING_KEY': PUBLIC_KEY},
        'developer-platform-worker': {'DEVELOPER_PLATFORM_INSIGHTS_ENABLED': 'true'},
        'api-gateway': {'API_GATEWAY_REQUEST_LOGS_ENABLED': 'true', 'API_GATEWAY_CLIENT_IP_HEADER': 'x-real-ip'},
    }

    def test_partner_switches_are_refused_until_the_portal_is_recorded(self):
        with isolated_work() as work:
            self.assertEqual(sorted(cr.safe_default_violations(self.RUNNING)), [
                'api-gateway API_GATEWAY_CLIENT_IP_HEADER', 'api-gateway API_GATEWAY_REQUEST_LOGS_ENABLED',
                'developer-platform CF_NOTIFICATIONS_SEALING_KEY',
                'developer-platform DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED',
                'developer-platform ' + pp.PEPPER_VAR,
                'developer-platform-worker DEVELOPER_PLATFORM_INSIGHTS_ENABLED'])
            journal(work, pp.PORTAL)
            self.assertEqual(cr.safe_default_violations(self.RUNNING), [])
            # Exact values only: another pepper path or client header is a hand edit.
            edited = {'developer-platform': {pp.PEPPER_VAR: '/tmp/other'},
                      'api-gateway': {'API_GATEWAY_CLIENT_IP_HEADER': 'x-forwarded-for', 'API_GATEWAY_TRUSTED_PROXY_HOPS': '3'}}
            self.assertEqual(sorted(cr.safe_default_violations(edited)), [
                'api-gateway API_GATEWAY_CLIENT_IP_HEADER', 'api-gateway API_GATEWAY_TRUSTED_PROXY_HOPS',
                'developer-platform ' + pp.PEPPER_VAR])

    def test_hq_only_decisions_need_their_own_owner_step(self):
        running = {'developer-platform': {'DEVELOPER_PLATFORM_DECISIONS_VIA_HQ_ONLY': 'true'}}
        with isolated_work() as work:
            journal(work, pp.PORTAL)
            self.assertEqual(cr.safe_default_violations(running),
                             ['developer-platform DEVELOPER_PLATFORM_DECISIONS_VIA_HQ_ONLY'])
            journal(work, pp.PORTAL, pp.DECISIONS)
            self.assertEqual(cr.safe_default_violations(running), [])

    def test_the_legacy_session_bridge_stays_off_once_recorded_and_rollback_lifts_it(self):
        running = {'meeting-service': {'DEVELOPER_SESSION_BRIDGE_ENABLED': 'true'}}
        with isolated_work() as work:
            self.assertEqual(cr.safe_default_violations(running), [])
            journal(work, pp.PORTAL, pp.LEGACY_OFF)
            self.assertEqual(cr.safe_default_violations(running), ['meeting-service DEVELOPER_SESSION_BRIDGE_ENABLED'])
            self.assertEqual(cr.safe_default_violations({'meeting-service': {'DEVELOPER_SESSION_BRIDGE_ENABLED': 'false'}}), [])
            journal(work, pp.PORTAL, pp.LEGACY_OFF, status='rolled-back')
            self.assertEqual(cr.safe_default_violations(running), [])

    def test_a_plain_release_template_is_dark(self):
        with isolated_work(), patch.object(cr, 'runtime_url', lambda name: 'postgres://r@db/' + name):
            envs_ = {name: cr.template_env(name) for name in ('developer-platform', 'developer-platform-worker', 'api-gateway')}
        with isolated_work():
            self.assertEqual(cr.safe_default_violations(envs_), [])


class Edge(unittest.TestCase):
    def test_partner_families_are_exactly_the_new_manifest_families(self):
        manifest = json.loads((REPO / 'infra/api-gateway/route-manifest.json').read_text())
        families = {'/'.join(r['pattern'].split('/')[:3]) for r in manifest['routes']
                    if r['upstream'] == 'cfmeet.developer-platform'}
        self.assertLessEqual(set(pp.PARTNER_EDGE), families)
        self.assertFalse(set(pp.PARTNER_EDGE) & set(cr.GATEWAY_PREFIXES))
        anonymous = {(r['method'], r['pattern']) for r in manifest['routes'] if r['auth'] == ['ANONYMOUS']}
        self.assertIn(pp.STATUS_PROBE, anonymous)
        self.assertIn(pp.EMAIL_CODES_PROBE, anonymous)
        self.assertEqual(pp.EDGE, {pp.PORTAL: pp.PARTNER_EDGE})

    def test_rollback_removes_only_the_partner_prefixes(self):
        with tempfile.TemporaryDirectory() as folder, isolated_work() as work:
            snippet = Path(folder) / 'snippet.conf'
            journal(work, pp.PORTAL)
            snippet.write_text(cr.gateway_snippet(cr.edge_prefixes()))
            reloads = []
            with patch.object(cr, 'GATEWAY_SNIPPET', snippet), \
                    patch.object(cr.p, 'reload_host_nginx', lambda: reloads.append(1)), \
                    patch.object(cr, 'emit', lambda kind, value: None):
                pp.undo_edge(cr, {'operation': pp.PORTAL})
            text = snippet.read_text()
            for prefix in pp.PARTNER_EDGE:
                self.assertNotIn(prefix, text)
            for prefix in cr.GATEWAY_PREFIXES:
                self.assertIn('location = %s {' % prefix, text)
            self.assertIn('proxy_set_header X-Real-IP $remote_addr;', text)
            self.assertEqual(reloads, [1])


class Portal(unittest.TestCase):
    def test_plan_pepper_sealing_flags_mounts_and_gateway_client_address(self):
        capture = Capture()
        with portal_env() as ctx, patch.object(cr, 'apply_activation', capture):
            pp.activate_portal(cr, SHA, '1', '')
            pepper = ctx['folder'] / pp.PEPPER
            self.assertEqual(ctx['generated'], [(pp.PEPPER, 10001, 0o400)])
            self.assertGreaterEqual(len(pepper.read_text().strip()), 43)
            # X-Real-IP is on every gateway location before the gateway trusts the header.
            self.assertIn('proxy_set_header X-Real-IP $remote_addr;', ctx['reloads'][0])
            self.assertNotIn('/v1/partner-auth', ctx['reloads'][0])
        call = capture.calls[0]
        self.assertEqual(call['operation'], pp.PORTAL)
        self.assertEqual(call['changes'][0], SEALING_CHANGE)  # replicas first (they open what is sealed)
        plan = capture.plan
        self.assertEqual(list(plan), ['notifications', 'developer-platform', 'developer-platform-worker', 'api-gateway'])
        for name in pp.DEVELOPER:
            _, overrides, extra = plan[name]
            self.assertEqual(overrides, {
                'DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED': 'true', 'DEVELOPER_PLATFORM_INSIGHTS_ENABLED': 'true',
                'DEVELOPER_PLATFORM_SUPPORT_TICKETS_ENABLED': 'true', 'DEVELOPER_PLATFORM_PLATFORM_STATUS_ENABLED': 'true',
                pp.PEPPER_VAR: '/run/secrets/partner-pepper.key', 'CF_NOTIFICATIONS_SEALING_KEY': PUBLIC_KEY})
            self.assertEqual(extra, {'mounts': [(pepper, '/run/secrets/partner-pepper.key')]})
        self.assertEqual(plan['api-gateway'][1], {
            'API_GATEWAY_PARTNER_ACCOUNTS_ENABLED': 'true', 'API_GATEWAY_REQUEST_LOGS_ENABLED': 'true',
            'API_GATEWAY_CLIENT_IP_HEADER': 'x-real-ip', 'API_GATEWAY_TRUSTED_PROXY_HOPS': '1'})
        self.assertNotIn('DEVELOPER_PLATFORM_DECISIONS_VIA_HQ_ONLY', json.dumps(capture.calls[0]['changes'], default=str))

    def test_an_existing_pepper_is_never_regenerated(self):
        capture = Capture()
        with portal_env(pepper='B' * 43 + '\n') as ctx, patch.object(cr, 'apply_activation', capture):
            pp.activate_portal(cr, SHA, '1', '')
            self.assertEqual(ctx['generated'], [])
            self.assertEqual((ctx['folder'] / pp.PEPPER).read_text(), 'B' * 43 + '\n')

    def test_post_routes_the_partner_edge_and_checks_it_through_the_gateway(self):
        with portal_env() as ctx, patch.object(cr, 'apply_activation', Capture(run_post=True)):
            pp.activate_portal(cr, SHA, '1', '')
            text = ctx['snippet'].read_text()
        for prefix in pp.PARTNER_EDGE + cr.GATEWAY_PREFIXES:
            self.assertIn('location = %s {' % prefix, text)
            self.assertIn('location ^~ %s/ {' % prefix, text)
        self.assertEqual(text.count('proxy_set_header X-Real-IP $remote_addr;'),
                         2 * len(pp.PARTNER_EDGE + cr.GATEWAY_PREFIXES))

    def test_a_failed_edge_check_restores_the_previous_snippet(self):
        for status, email_codes in ((200, 404), (404, 400), (503, 400)):
            with portal_env(status=status, email_codes=email_codes) as ctx, \
                    patch.object(cr, 'apply_activation', Capture(run_post=True)):
                with self.assertRaisesRegex(RuntimeError, 'Partner Portal checks failed'):
                    pp.activate_portal(cr, SHA, '1', '')
                self.assertEqual(ctx['snippet'].read_text(), '# the previous snippet\n')
                self.assertEqual(ctx['reloads'][-1], '# the previous snippet\n')

    def test_refusals_change_nothing(self):
        cases = (
            (envs(api_gateway={'API_GATEWAY_PUBLIC_ROUTING_ENABLED': 'false'}), 'activate-gateway-routing'),
            (envs(developer_platform={'DEVELOPER_PLATFORM_GATEWAY_API_ENABLED': 'false'}), 'activate-developer-platform'),
            (envs(api_gateway={'CF_DEVELOPER_PLATFORM_BASE_URL': ''}), 'Developer Platform upstream'),
            (envs(developer_platform_worker={'CF_NOTIFICATIONS_SEALING_KEY': 'nk-0:' + 'Z' * 43}), 'another sealing key'),
        )
        for values, message in cases:
            with portal_env(values) as ctx, patch.object(cr, 'apply_activation', side_effect=AssertionError('applied')):
                with self.assertRaisesRegex(RuntimeError, message):
                    pp.activate_portal(cr, SHA, '1', '')
                self.assertEqual(ctx['snippet'].read_text(), '# the previous snippet\n')

    def test_a_collision_with_an_existing_route_is_refused(self):
        with portal_env() as ctx, patch.object(cr, 'apply_activation', side_effect=AssertionError('applied')):
            cr.SITE.write_text('server { %s location ^~ /v1/changelog/ { } }' % cr.GATEWAY_INCLUDE)
            with self.assertRaisesRegex(RuntimeError, '/v1/changelog'):
                pp.activate_portal(cr, SHA, '1', '')
            self.assertEqual(ctx['generated'], [])


class OwnerSteps(unittest.TestCase):
    def test_hq_decisions_switch_api_and_worker_after_the_owner_confirms(self):
        capture = Capture()
        with patch.object(cr, 'env_of', lambda name: envs()[name]), patch.object(cr, 'apply_activation', capture):
            with self.assertRaisesRegex(RuntimeError, 'confirm=' + pp.DECISIONS_CONFIRM):
                pp.activate_decisions(cr, SHA, '1', '')
            pp.activate_decisions(cr, SHA, '1', pp.DECISIONS_CONFIRM)
        self.assertEqual(capture.calls[0]['operation'], pp.DECISIONS)
        self.assertEqual(capture.calls[0]['changes'], [
            ('developer-platform', {'DEVELOPER_PLATFORM_DECISIONS_VIA_HQ_ONLY': 'true'}),
            ('developer-platform-worker', {'DEVELOPER_PLATFORM_DECISIONS_VIA_HQ_ONLY': 'true'})])
        with patch.object(cr, 'env_of', lambda name: envs(admin_bridge={'ADMIN_BRIDGE_WRITES_ENABLED': 'false'})[name]), \
                patch.object(cr, 'apply_activation', side_effect=AssertionError('applied')):
            with self.assertRaisesRegex(RuntimeError, 'activate-admin-bridge-hq-commands'):
                pp.activate_decisions(cr, SHA, '1', pp.DECISIONS_CONFIRM)

    def test_legacy_login_off_switches_only_the_meeting_session_bridge(self):
        capture = Capture(run_post=True)
        on = envs(developer_platform={'DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED': 'true'})
        with patch.object(cr, 'env_of', lambda name: on[name]), patch.object(cr, 'apply_activation', capture), \
                patch.object(cr, 'public_smoke', lambda: {'smoke': 'PASS'}), patch.object(cr, 'emit', lambda k, v: None):
            with self.assertRaisesRegex(RuntimeError, 'confirm=partner-memberships-moved'):
                pp.activate_legacy_login_off(cr, SHA, '1', 'yes')
            pp.activate_legacy_login_off(cr, SHA, '1', 'partner-memberships-moved')
        self.assertEqual(capture.calls[0]['operation'], pp.LEGACY_OFF)
        self.assertEqual(capture.calls[0]['changes'], [('meeting-service', {'DEVELOPER_SESSION_BRIDGE_ENABLED': 'false'})])
        self.assertEqual(cr.SERVICES['meeting-service']['container'], 'cfmeet-production-backend')
        with patch.object(cr, 'env_of', lambda name: envs()[name]), \
                patch.object(cr, 'apply_activation', side_effect=AssertionError('applied')):
            with self.assertRaisesRegex(RuntimeError, 'activate-partner-portal'):
                pp.activate_legacy_login_off(cr, SHA, '1', 'partner-memberships-moved')


class Journal(unittest.TestCase):
    def test_run_enforces_the_order_and_journals_through_apply_activation(self):
        with isolated_work() as work:
            with patch.object(cr.p, 'identity', side_effect=AssertionError('must refuse before anything')):
                for op in pp.OPERATIONS:
                    with self.assertRaisesRegex(RuntimeError, 'Activation order'):
                        cr.run(op, SHA, '1', pp.LEGACY_OFF_CONFIRM)
            journal(work, *pp.REQUIRES[pp.PORTAL])
            applied = []
            with patch.object(cr.p, 'identity', lambda: None), patch.object(cr, 'require_release', lambda sha: sha), \
                    patch.dict(cr.ACTIVATIONS, {pp.PORTAL: (pp.REQUIRES[pp.PORTAL],
                                                            lambda sha, run_id, confirm: applied.append(run_id))}), \
                    patch.object(cr, 'emit', lambda k, v: None):
                cr.run(pp.PORTAL, SHA, '7')
            self.assertEqual(applied, ['7'])

    def test_a_failed_post_check_restores_every_container_and_records_failed(self):
        restored = []
        with isolated_work() as work, patch.object(cr, 'bundles_for', lambda op, run_id: {}), \
                patch.object(cr, 'recreate', lambda name, o, b, r, entry, extra=None: entry['components'].append(
                    {'service': name})), \
                patch.object(cr, 'restore', lambda component, run_id: restored.append(component['service'])), \
                patch.object(cr, 'emit', lambda k, v: None):
            def post():
                raise RuntimeError('edge check failed')
            with self.assertRaisesRegex(RuntimeError, 'edge check failed'):
                cr.apply_activation(pp.PORTAL, SHA, '1', [('developer-platform', {}), ('api-gateway', {})], post=post)
            entries = json.loads((work / 'journal.json').read_text())
        self.assertEqual(restored, ['api-gateway', 'developer-platform'])
        self.assertEqual([(e['operation'], e['status']) for e in entries], [(pp.PORTAL, 'failed')])


if __name__ == '__main__':
    unittest.main()
