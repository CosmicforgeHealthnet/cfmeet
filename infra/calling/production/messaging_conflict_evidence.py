"""Summarize recent relay conflicts without exporting raw logs or customer data."""

from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess


ACCESS = re.compile(r'\[([^]]+)\] "POST /api/v2/messaging/relay/v1/([^? "\s]+)(?:\?[^" ]*)? HTTP/[0-9.]+" 409\b')
LOGS = (Path('/var/log/nginx/access.log'), Path('/var/log/nginx/access.log.1'))
STATIC = frozenset('conversations messaging devices welcomes consume mls commits key-package-claims messages members '
                   'attachments finalize history-transfers complete cancel status rings media parts publish posts '
                   'events communities channels invitation invitation-links invite-links join choices view '
                   'forward forwards client-sessions revoke registration-challenges reports backups download-grants'.split())
CODES = re.compile(r'\b(EPOCH_MISMATCH|MLS_REKEY_REQUIRED|KEY_PACKAGE_LIMIT_REACHED|DEVICE_LIMIT_REACHED|'
                   r'DEVICE_REVOKED|INVALID_TRANSITION|CONVERSATION_NOT_ACTIVE|E2EE_NOT_AVAILABLE|'
                   r'SECURITY_PROFILE_IMMUTABLE|VERSION_CONFLICT|CHALLENGE_INVALID|IDEMPOTENCY_KEY_REUSED)\b')


def access_summary(lines, since):
    counts = Counter()
    for line in lines:
        match = ACCESS.search(line)
        if not match:
            continue
        time, path = match.groups()
        try:
            timestamp = datetime.strptime(time, '%d/%b/%Y:%H:%M:%S %z')
        except ValueError:
            continue
        if timestamp < since:
            continue
        route = '/'.join(part if part in STATIC else '{value}' for part in path.split('/')[:10])
        counts[route] += 1
    return counts


def access_tail(path):
    with path.open('rb') as file:
        offset = max(0, file.seek(0, 2) - 12 * 1024 * 1024)
        file.seek(offset)
        if offset:
            file.readline()
        return (line.decode(errors='replace') for line in file.readlines())


def report():
    since = datetime.now(timezone.utc) - timedelta(hours=12)
    conflicts = Counter()
    access_sources = []
    for path in LOGS:
        try:
            conflicts.update(access_summary(access_tail(path), since))
            access_sources.append(path.name)
        except OSError:
            continue
    services = {}
    for name in ('cfmeet-production-backend', 'cfmeet-messaging'):
        try:
            logs = subprocess.run(
                ['docker', 'logs', '--since', '12h', '--tail', '16000', name],
                capture_output=True, check=True, text=True, errors='replace', timeout=20,
            )
            services[name] = dict(Counter(CODES.findall(logs.stdout + logs.stderr)))
        except (OSError, subprocess.SubprocessError):
            services[name] = None
    print(json.dumps({'messagingRelayConflicts': {
        'windowHours': 12, 'accessSources': access_sources,
        'post409ByRoute': dict(conflicts.most_common(24)), 'serviceCodeCounts': services,
    }}, sort_keys=True), flush=True)
