"""Operator notifications for the CF Meet TLS certificate monitor (GitHub Actions runner).

Input: the status the installed monitor printed on the VPS (`certificate_monitor.py
--check`) and the certificate that api.cfmeet.com presents publicly, as seen from the
runner. Destination: one tracking issue in this repository. Its body mentions the
owner account, so GitHub notifies them of every comment. A comment is posted when the
state changes (status, band, certificate, presentation), every day while ALERT, and on
a requested delivery test. Each comment is read back by id before delivery is
reported. Nothing secret is posted: fingerprints, dates and status words only.

Optionally (third argument) the admin bridge credential rotation status files that the CF Meet
and HQ agents write on the VPS (/var/lib/cfmeet-bridge-rotation/status/{cfmeet,hq}.json,
docs/operations/admin-bridge-credential-rotation.md): WARN at 90/60 days left, ALERT at 30/7
days, on FAILED, on an agent alert or on a status older than 72 hours. A side whose file does not
exist yet (agent not installed) is reported, not alerted. Without that argument the TLS
notifications are exactly as before.
"""
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

TITLE = 'Operations: api.cfmeet.com TLS certificate monitoring'
MARKER = '<!-- cfmeet-cert-state: %s -->'
BRIDGE_BANDS = (7, 30, 60, 90)
BRIDGE_ALERT_BANDS = (7, 30)
BRIDGE_STALE = datetime.timedelta(hours=72)
SEVERITY = {'OK': 0, 'WARN': 1, 'ALERT': 2}


def bridge_band(days_left):
    if not isinstance(days_left, int):
        return None
    return next((b for b in BRIDGE_BANDS if days_left <= b), None)


def bridge_summary(bridge, now=None):
    """(status, rows, key) for the two rotation agents' status documents. `bridge` is
    {"cfmeet": doc | null, "hq": doc | null}; empty when not read."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    level, rows, parts = 'OK', [], []
    for side in ('cfmeet', 'hq'):
        doc = (bridge or {}).get(side)
        if doc is None:
            rows.append({'side': side, 'name': '-', 'state': 'not installed', 'band': None, 'days': None, 'key': None,
                         'level': 'OK'})
            continue
        try:
            assert isinstance(doc, dict) and doc.get('v') == 1 and isinstance(doc.get('credentials'), list)
            checked = datetime.datetime.fromisoformat(str(doc['checked_at']).replace('Z', '+00:00'))
            stale = now - checked > BRIDGE_STALE
        except (AssertionError, KeyError, ValueError, TypeError):
            rows.append({'side': side, 'name': '-', 'state': 'unreadable', 'band': None, 'days': None, 'key': None,
                         'level': 'ALERT'})
            parts.append('%s:unreadable' % side)
            level = 'ALERT'
            continue
        if stale:
            rows.append({'side': side, 'name': '-', 'state': 'stale (checked %s)' % doc['checked_at'], 'band': None,
                         'days': None, 'key': None, 'level': 'ALERT'})
            parts.append('%s:stale' % side)
            level = 'ALERT'
        for c in doc['credentials']:
            if not isinstance(c, dict):
                continue
            band = bridge_band(c.get('days_left'))
            row_level = 'ALERT' if c.get('state') == 'FAILED' or band in BRIDGE_ALERT_BANDS else \
                'WARN' if band is not None else 'OK'
            rows.append({'side': side, 'name': str(c.get('name')), 'state': str(c.get('state')), 'band': band,
                         'days': c.get('days_left'), 'key': c.get('key_id'), 'level': row_level})
            parts.append('%s:%s:%s:%s' % (side, c.get('name'), c.get('state'), band))
            if SEVERITY[row_level] > SEVERITY[level]:
                level = row_level
        for alert in doc.get('alerts') or []:
            parts.append('%s:alert:%s' % (side, str(alert)[:80]))
        if doc.get('alerts') and level == 'OK':
            level = 'WARN'
    return level, rows, '|'.join(parts)


def state_key(status, external, bridge=None):
    key = '|'.join(str(x) for x in (status.get('status'), status.get('band'), status.get('managedFingerprint'),
                                    status.get('presentedMatchesManaged'), external.get('matchesManaged')))
    extra = bridge_summary(bridge)[2] if bridge else ''
    return key + ('|bridge:' + extra if extra else '')


def effective_status(status, external, bridge=None):
    """ALERT also when the public certificate is not the managed one or unreadable, or when the
    admin bridge credentials need attention."""
    if status.get('status') not in ('OK', 'WARN', 'ALERT'):
        return 'ALERT'
    if not external.get('matchesManaged'):
        return 'ALERT'
    if bridge:
        level = bridge_summary(bridge)[0]
        if SEVERITY[level] > SEVERITY[status['status']]:
            return level
    return status['status']


def last_state(comments):
    for c in reversed(comments):
        body = c.get('body') or ''
        start = body.find('<!-- cfmeet-cert-state: ')
        if start >= 0:
            return body[start + len('<!-- cfmeet-cert-state: '):body.find(' -->', start)]
    return None


def should_post(status, external, comments, delivery_test, bridge=None):
    if delivery_test:
        return True, 'delivery test'
    if effective_status(status, external, bridge) == 'ALERT':
        return True, 'alert (repeated daily while it lasts)'
    if last_state(comments) != state_key(status, external, bridge):
        return True, 'state changed'
    return False, 'unchanged'


def bridge_lines(bridge):
    level, rows, _ = bridge_summary(bridge)
    lines = ['', '**Admin bridge credentials (HQ <-> CF Meet rotation): %s** (warn at 90/60 days, alert at 30/7 days '
             'or FAILED)' % level, '', '| Agent | Credential | Key id | Days left | Band | State |', '|---|---|---|---|---|---|']
    for r in rows:
        key = r['key'] if isinstance(r['key'], str) and len(r['key']) <= 80 else '-'
        state = r['state'] if r['level'] == 'OK' else '**%s**' % r['state']
        lines.append('| %s | %s | `%s` | %s | %s | %s |' % (r['side'], r['name'], key, r['days'] if r['days'] is not None
                                                           else '-', r['band'] or '-', state))
    for side in ('cfmeet', 'hq'):
        doc = (bridge or {}).get(side)
        for alert in (doc.get('alerts') or [] if isinstance(doc, dict) else []):
            lines.append('- %s: %s' % (side, str(alert)[:200].replace('`', "'")))
    if level != 'OK':
        lines += ['', 'Runbook: docs/operations/admin-bridge-credential-rotation.md (alerts, manual triggers, recovery).']
    return lines


def comment_body(status, external, reason, run_url, bridge=None):
    eff = effective_status(status, external, bridge)
    rows = ['| Target | Presents managed certificate | Stable handshakes | Reload attempts | Recovered |', '|---|---|---|---|---|']
    for t in status.get('targets', []):
        rows.append('| %s | %s | %s | %s | %s |' % (t['name'], 'yes' if t['matchesManaged'] else '**no**',
                                                     t['handshakes'] if t['stable'] else 'unstable', t['reloadAttempts'],
                                                     t['recovered'] or '-'))
    rows.append('| public api.cfmeet.com:443 (from GitHub) | %s | - | - | - |' % ('yes' if external.get('matchesManaged') else '**no**'))
    lines = ['**%s** — %s' % (eff, reason), '',
             '- Certificate: `%s`' % (status.get('managedFingerprint') or 'unreadable'),
             '- Expires: %s (%s days left, band: %s; warn at 45/30, alert at 14/7)' % (
                 status.get('expiresAt'), status.get('remainingDays'), status.get('band') or 'none'),
             '- Lineage problem: %s' % (status.get('problem') or 'none'),
             '- Checked: %s · run: %s' % (status.get('checkedAt'), run_url), ''] + rows
    if eff == 'ALERT':
        lines += ['', 'Runbook: docs/operations/tls-certificate-automation.md (renewal, activation, rollback).']
    if bridge:
        lines += bridge_lines(bridge)
    return ('\n'.join(lines) + '\n\n' + MARKER % state_key(status, external, bridge) +
            '\n\n---\n_Generated by [Claude Code](https://claude.ai/code)_\n')


class GitHub:
    def __init__(self, repo, token, api='https://api.github.com'):
        self.repo, self.token, self.api = repo, token, api

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.api + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={'Authorization': 'Bearer ' + self.token, 'Accept': 'application/vnd.github+json',
                                              'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'cfmeet-certificate-monitor'})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b'null')

    def tracking_issue(self, owner_login):
        for page in range(1, 6):
            for issue in self.call('GET', '/repos/%s/issues?state=open&per_page=100&page=%d' % (self.repo, page)):
                if issue.get('title') == TITLE and 'pull_request' not in issue:
                    return issue
        body = ('Automated TLS certificate monitoring for `api.cfmeet.com` (private proxy and host nginx), posted by '
                'the scheduled workflow `cfmeet-certificate-monitor.yml`.\n\nOperator: @%s. Comments arrive on state changes, '
                'daily while ALERT, and for delivery tests. Warn at 45/30 days, alert at 14/7 days, expiry, an invalid '
                'lineage, or a proxy not presenting the managed certificate.\n\nKeep this issue open: it is the delivery '
                'destination.\n\n---\n_Generated by [Claude Code](https://claude.ai/code)_' % owner_login)
        return self.call('POST', '/repos/%s/issues' % self.repo, {'title': TITLE, 'body': body})

    def comments(self, number):
        return self.call('GET', '/repos/%s/issues/%d/comments?per_page=100' % (self.repo, number))

    def post(self, number, body):
        return self.call('POST', '/repos/%s/issues/%d/comments' % (self.repo, number), {'body': body})

    def read_comment(self, comment_id):
        return self.call('GET', '/repos/%s/issues/comments/%d' % (self.repo, comment_id))


def notify(gh, status, external, delivery_test, run_url, owner_login, bridge=None):
    issue = gh.tracking_issue(owner_login)
    comments = gh.comments(issue['number'])
    post, reason = should_post(status, external, comments, delivery_test, bridge)
    result = {'issue': issue['html_url'], 'status': effective_status(status, external, bridge), 'posted': False,
              'reason': reason}
    if bridge:
        result['adminBridgeCredentials'] = bridge_summary(bridge)[0]
    if post:
        body = comment_body(status, external, reason, run_url, bridge)
        created = gh.post(issue['number'], body)
        echoed = gh.read_comment(created['id'])
        marker = MARKER % state_key(status, external, bridge)
        result.update(posted=True, comment=created['html_url'],
                      delivered=echoed.get('id') == created['id'] and marker in echoed.get('body', ''))
    return result


def main(argv):
    status = json.loads(open(argv[0]).read() or '{}')
    external = json.loads(open(argv[1]).read() or '{}')
    external['matchesManaged'] = bool(external.get('fingerprint')) and external.get('fingerprint') == status.get('managedFingerprint')
    bridge = None
    if len(argv) > 2:
        try:
            bridge = json.loads(open(argv[2]).read() or '{}')
        except ValueError:
            bridge = {'cfmeet': {'unreadable': True}}
        bridge = bridge if isinstance(bridge, dict) and bridge else {'cfmeet': {'unreadable': True}}
    gh = GitHub(os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_TOKEN'])
    run_url = '%s/%s/actions/runs/%s' % (os.environ.get('GITHUB_SERVER_URL', 'https://github.com'),
                                         os.environ['GITHUB_REPOSITORY'], os.environ.get('GITHUB_RUN_ID', ''))
    result = notify(gh, status, external, os.environ.get('DELIVERY_TEST') == 'true', run_url,
                    os.environ.get('OPERATOR_LOGIN', os.environ['GITHUB_REPOSITORY'].split('/')[0]), bridge)
    print(json.dumps(result))
    if result['posted'] and not result.get('delivered'):
        print('NOTIFICATION_NOT_DELIVERED'); return 2
    if result['posted']:
        print('NOTIFICATION_DELIVERED:', result['comment'])
    # A red scheduled run is a second, independent signal while the certificate needs attention.
    return 1 if result['status'] == 'ALERT' else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
