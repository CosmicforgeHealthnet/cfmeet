"""certificate_notify: when operators are told, and that delivery is verified."""
import unittest

import certificate_notify as n

FP = 'a' * 64
OK = {'status': 'WARN', 'band': 45, 'managedFingerprint': FP, 'presentedMatchesManaged': True, 'remainingDays': 45,
      'expiresAt': '2026-12-21T19:28:18+00:00', 'problem': None, 'checkedAt': 'now',
      'targets': [{'name': 'private-proxy', 'matchesManaged': True, 'stable': True, 'handshakes': 5, 'reloadAttempts': 0, 'recovered': None}]}
PUBLIC = {'fingerprint': FP, 'matchesManaged': True}


class FakeGitHub:
    def __init__(self, comments=(), drop=False):
        self.issue = {'number': 40, 'html_url': 'https://github.com/o/r/issues/40'}
        self.store = list(comments); self.drop = drop; self.created = None

    def tracking_issue(self, owner):
        return self.issue

    def comments(self, number):
        return self.store

    def post(self, number, body):
        self.created = {'id': 900 + len(self.store), 'html_url': 'https://github.com/o/r/issues/40#c', 'body': body}
        self.store.append(self.created); return self.created

    def read_comment(self, comment_id):
        return {} if self.drop else next(c for c in self.store if c.get('id') == comment_id)


class Notify(unittest.TestCase):
    def test_first_report_posts_and_is_read_back(self):
        gh = FakeGitHub()
        r = n.notify(gh, OK, PUBLIC, False, 'run', 'owner')
        self.assertEqual((r['posted'], r['delivered'], r['status'], r['reason']), (True, True, 'WARN', 'state changed'))
        self.assertIn('band: 45', gh.created['body'])

    def test_an_unchanged_state_is_not_reposted_but_alerts_repeat_daily(self):
        gh = FakeGitHub()
        n.notify(gh, OK, PUBLIC, False, 'run', 'owner')
        self.assertFalse(n.notify(gh, OK, PUBLIC, False, 'run', 'owner')['posted'])
        alert = dict(OK, status='ALERT', band=14)
        self.assertTrue(n.notify(gh, alert, PUBLIC, False, 'run', 'owner')['posted'])
        self.assertTrue(n.notify(gh, alert, PUBLIC, False, 'run', 'owner')['posted'])

    def test_a_public_certificate_other_than_the_managed_one_is_an_alert(self):
        r = n.notify(FakeGitHub(), OK, {'fingerprint': 'b' * 64, 'matchesManaged': False}, False, 'run', 'owner')
        self.assertEqual(r['status'], 'ALERT')
        self.assertEqual(n.effective_status({}, PUBLIC), 'ALERT', 'a missing monitor status is never OK')

    def test_delivery_is_only_reported_when_the_comment_reads_back(self):
        r = n.notify(FakeGitHub(drop=True), OK, PUBLIC, True, 'run', 'owner')
        self.assertTrue(r['posted'])
        self.assertFalse(r['delivered'])

    def test_comments_carry_no_secret_material(self):
        body = n.comment_body(OK, PUBLIC, 'delivery test', 'run')
        for word in ('PRIVATE KEY', 'BEGIN CERTIFICATE', 'token', 'password'):
            self.assertNotIn(word, body)


def bridge_doc(side, days, state='OK', checked='2099-01-01T00:00:00Z', alerts=()):
    return {'v': 1, 'side': side, 'checked_at': checked, 'last_rotation': None, 'alerts': list(alerts),
            'credentials': [{'name': 'server-cert' if side == 'cfmeet' else 'client-cert', 'key_id': 'c' * 64,
                             'not_after': '2027-01-01T00:00:00Z', 'days_left': days,
                             'next_rotation_due': '2026-10-01T00:00:00Z', 'state': state},
                            {'name': 'policy-key', 'key_id': 'cfmeet-policy-2026-11', 'not_after': None,
                             'days_left': None, 'next_rotation_due': None, 'state': 'OK'}]}


class AdminBridgeCredentials(unittest.TestCase):
    """The rotation agents' status files: warn at 90/60, alert at 30/7, FAILED, stale."""
    TLS_OK = dict(OK, status='OK', band=None)

    def test_without_the_bridge_argument_nothing_changes(self):
        self.assertEqual(n.state_key(OK, PUBLIC), n.state_key(OK, PUBLIC, None))
        self.assertEqual(n.state_key(OK, PUBLIC), n.state_key(OK, PUBLIC, {}))
        self.assertEqual(n.comment_body(OK, PUBLIC, 'r', 'run'), n.comment_body(OK, PUBLIC, 'r', 'run', None))
        self.assertNotIn('Admin bridge', n.comment_body(OK, PUBLIC, 'r', 'run'))

    def test_bands_and_failures(self):
        expected = {120: 'OK', 90: 'WARN', 61: 'WARN', 60: 'WARN', 31: 'WARN', 30: 'ALERT', 8: 'ALERT', 7: 'ALERT', 0: 'ALERT'}
        for days, level in expected.items():
            bridge = {'cfmeet': bridge_doc('cfmeet', days), 'hq': bridge_doc('hq', 200)}
            self.assertEqual(n.bridge_summary(bridge)[0], level, days)
            self.assertEqual(n.effective_status(self.TLS_OK, PUBLIC, bridge), level, days)
        failed = {'cfmeet': bridge_doc('cfmeet', 200), 'hq': bridge_doc('hq', 200, state='FAILED')}
        self.assertEqual(n.effective_status(self.TLS_OK, PUBLIC, failed), 'ALERT')
        stale = {'cfmeet': bridge_doc('cfmeet', 200, checked='2020-01-01T00:00:00Z'), 'hq': None}
        self.assertEqual(n.bridge_summary(stale)[0], 'ALERT')
        self.assertEqual(n.bridge_summary({'cfmeet': {'unreadable': True}, 'hq': None})[0], 'ALERT')
        self.assertEqual(n.bridge_summary({'cfmeet': None, 'hq': None})[0], 'OK', 'not installed is not an alert')
        alert = {'cfmeet': bridge_doc('cfmeet', 200, alerts=['intermediate-ca: create the next intermediate']), 'hq': None}
        self.assertEqual(n.bridge_summary(alert)[0], 'WARN')
        # The TLS status still wins when it is worse.
        self.assertEqual(n.effective_status(dict(OK, status='ALERT'), PUBLIC, failed), 'ALERT')

    def test_alerts_post_daily_and_band_changes_post_once(self):
        gh = FakeGitHub()
        warn = {'cfmeet': bridge_doc('cfmeet', 80), 'hq': bridge_doc('hq', 200)}
        r = n.notify(gh, self.TLS_OK, PUBLIC, False, 'run', 'owner', warn)
        self.assertEqual((r['posted'], r['delivered'], r['status']), (True, True, 'WARN'))
        self.assertIn('Admin bridge credentials', gh.created['body'])
        self.assertIn('| cfmeet | server-cert |', gh.created['body'])
        self.assertFalse(n.notify(gh, self.TLS_OK, PUBLIC, False, 'run', 'owner', warn)['posted'])
        nearer = {'cfmeet': bridge_doc('cfmeet', 59), 'hq': bridge_doc('hq', 200)}
        self.assertTrue(n.notify(gh, self.TLS_OK, PUBLIC, False, 'run', 'owner', nearer)['posted'])
        failed = {'cfmeet': bridge_doc('cfmeet', 200, state='FAILED'), 'hq': None}
        for _ in range(2):
            r = n.notify(gh, self.TLS_OK, PUBLIC, False, 'run', 'owner', failed)
            self.assertEqual((r['posted'], r['status']), (True, 'ALERT'))
        self.assertIn('admin-bridge-credential-rotation.md', gh.created['body'])
        for word in ('PRIVATE KEY', 'BEGIN CERTIFICATE'):
            self.assertNotIn(word, gh.created['body'])

    def test_the_workflow_reads_both_status_files_and_passes_them_on(self):
        from pathlib import Path
        workflow = (Path(__file__).resolve().parents[3] / '.github/workflows/cfmeet-certificate-monitor.yml').read_text()
        self.assertIn('/var/lib/cfmeet-bridge-rotation/status/', workflow)
        self.assertIn('certificate_notify.py status.json external.json bridge.json', workflow)


if __name__ == '__main__':
    unittest.main()
