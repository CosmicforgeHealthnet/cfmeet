"""Admin bridge credential rotation (HQ <-> CF Meet protocol v1): install the CF Meet agent and
rotate the access-policy signing key. Imported by coordinated_release.py.

Contract: docs/operations/admin-bridge-credential-rotation-protocol.md. Operator guide:
docs/operations/admin-bridge-credential-rotation.md. Two journaled operations:

1. `install-bridge-credential-rotation` (no confirmation; after activate-admin-bridge-hq and the
   operator's one-time `init-intermediate`): copies this release's agent
   (admin-bridge-credentials/cfmeet_bridge_credentials.py) to
   /opt/cfmeet-core/admin-bridge-credentials/, creates the shared spool
   /var/lib/cfmeet-bridge-rotation (root 0700, with its subdirectories; status/ 0755), the agent's state and
   audit directories, writes the systemd units (oneshot service, daily timer with
   RandomizedDelaySec=1h and Persistent=true, and an inbox path unit), runs one
   `run --dry-run` and only then enables the timer and the path unit. Any failure (and
   `rollback`) restores the previous files and unit states; the spool, audit log and CA are kept.
2. `rotate-admin-bridge-policy-key` (confirm=policy-key-rotated; controlled, never automatic):
   the policy signer has stored revision N+1 signed by the NEW key (policy-put) and the operator
   has put the new policy_key_id (cfmeet-policy-YYYY-MM), policy_public_key_hex and
   policy_revision in enable.json. Recreates the bridge with the three policy values together,
   checks /ready on the new revision and asks HQ to verify through the spool (verify.request,
   ref_type policy-key; up to 10 minutes for verify.ok). Anything else restores the previous
   bridge (apply_activation), as does `rollback`. The policy private key is never on the host.
"""
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

import production as p

INSTALL_OPERATION = 'install-bridge-credential-rotation'
POLICY_OPERATION = 'rotate-admin-bridge-policy-key'
POLICY_CONFIRM = 'policy-key-rotated'
OPERATIONS = (INSTALL_OPERATION, POLICY_OPERATION)
REQUIRES = {INSTALL_OPERATION: ('activate-admin-bridge-hq',),
            POLICY_OPERATION: ('activate-admin-bridge-hq', INSTALL_OPERATION)}

TOOL = 'cfmeet_bridge_credentials.py'
UNIT = 'cfmeet-bridge-credentials'
INSTALL_DIR = p.ROOT / 'admin-bridge-credentials'
SYSTEMD = Path('/etc/systemd/system')
SPOOL = Path('/var/lib/cfmeet-bridge-rotation')
SPOOL_DIRS = ('hq-to-cfmeet', 'hq-to-cfmeet/processed', 'hq-to-cfmeet/rejected', 'cfmeet-to-hq', 'cfmeet-to-hq/processed',
              'cfmeet-to-hq/rejected', 'secrets', 'status')
CA_DIR = Path('/etc/cfmeet-bridge-ca')
STATE = Path('/var/lib/' + UNIT)
LOG = Path('/var/log/' + UNIT)
BACKUPS = Path('/var/backups/' + UNIT)
MARKER = '# CF Meet owned: %s (install-bridge-credential-rotation)' % UNIT
POLICY_KID = re.compile(r'cfmeet-policy-[0-9]{4}-(0[1-9]|1[0-2])')
POLICY_VERIFY_SECONDS = 600
POLICY_ENV = ('ADMIN_BRIDGE_POLICY_REVISION', 'ADMIN_BRIDGE_POLICY_KEY_ID', 'ADMIN_BRIDGE_POLICY_PUBLIC_KEY_HEX')


def tool_source():
    """This release's agent: copied next to this file by the workflow, or the repository copy."""
    here = Path(__file__).resolve().parent
    for candidate in (here / 'admin-bridge-credentials' / TOOL, here.parents[1] / 'admin-bridge-credentials' / TOOL):
        if candidate.is_file():
            return candidate
    raise RuntimeError('The credential rotation agent (%s) was not transferred with this release' % TOOL)


def load_tool():
    spec = importlib.util.spec_from_file_location('cfmeet_bridge_credentials', tool_source())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def trigger_units():
    return (UNIT + '.timer', UNIT + '.path', UNIT + '-poll.timer')


def unit_files():
    tool = INSTALL_DIR / TOOL
    service = (MARKER + '\n[Unit]\nDescription=CF Meet admin bridge credential rotation (HQ protocol v1)\n'
               'After=docker.service\nWants=docker.service\n[Service]\nType=oneshot\nUMask=0077\n'
               # The agent takes its own flock; a busy run exits 0 and the running one rescans the inbox.
               'ExecStart=/usr/bin/python3 %s run\nTimeoutStartSec=45min\nNoNewPrivileges=true\nPrivateTmp=true\n'
               'ProtectHome=true\nProtectSystem=full\nReadWritePaths=%s\n' % (tool, CA_DIR))
    timer = (MARKER + '\n[Unit]\nDescription=Run the CF Meet admin bridge credential rotation daily\n[Timer]\n'
             'OnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n[Install]\nWantedBy=timers.target\n')
    path = (MARKER + '\n[Unit]\nDescription=Run the CF Meet admin bridge credential rotation when HQ writes\n'
            '[Path]\nPathChanged=%s\nUnit=%s.service\n[Install]\nWantedBy=paths.target\n' % (SPOOL / 'hq-to-cfmeet', UNIT))
    poll = (MARKER + '\n[Unit]\nDescription=Reconcile the credential spool if a path wakeup is missed\n'
            '[Timer]\nOnBootSec=45s\nOnUnitInactiveSec=45s\nAccuracySec=1s\nUnit=%s.service\n'
            '[Install]\nWantedBy=timers.target\n' % UNIT)
    return {SYSTEMD / (UNIT + '.service'): service, SYSTEMD / (UNIT + '.timer'): timer,
            SYSTEMD / (UNIT + '.path'): path, SYSTEMD / (UNIT + '-poll.timer'): poll}


def owned_paths():
    return {str(INSTALL_DIR / TOOL)} | {str(path) for path in unit_files()}


def owned_dirs():
    return [SPOOL] + [SPOOL / sub for sub in SPOOL_DIRS] + [STATE, LOG, BACKUPS, INSTALL_DIR]


def systemctl(*args):
    """(exit code, stdout) without raising: is-enabled answers non-zero for disabled units."""
    r = subprocess.run(('systemctl',) + args, capture_output=True, text=True)
    return r.returncode, r.stdout.strip()


def dry_run():
    """The installed agent's own preflight; its messages carry no secret."""
    r = subprocess.run(('/usr/bin/python3', str(INSTALL_DIR / TOOL), 'run', '--dry-run'), capture_output=True, text=True,
                       timeout=600)
    if r.returncode:
        lines = [x for x in r.stderr.splitlines() if x.strip()]
        raise RuntimeError('The agent dry run failed: %s' % (lines[-1][-400:] if lines else 'exit %d' % r.returncode))
    lines = [x for x in r.stdout.splitlines() if x.strip()]
    return json.loads(lines[-1]) if lines else {}


def install(cr, sha, run_id, confirm):
    if confirm:
        raise RuntimeError('%s takes no confirmation' % INSTALL_OPERATION)
    for name in ('intermediate.key', 'intermediate.pem', 'root.pem'):
        if not (CA_DIR / name).is_file():
            raise RuntimeError('%s is missing: run the one-time init-intermediate with the root CA key first '
                               '(docs/operations/admin-bridge-credential-rotation.md)' % (CA_DIR / name))
    files = dict(unit_files())
    files[INSTALL_DIR / TOOL] = tool_source().read_text(encoding='utf-8')
    for path in list(files) + owned_dirs():
        if path.is_symlink():
            raise RuntimeError('Refusing a symbolic link at %s' % path)
    for path in unit_files():
        if path.exists() and MARKER not in path.read_text():
            raise RuntimeError('Refusing to replace an unowned systemd unit %s' % path.name)
    record = {'files': {str(path): path.read_text() if path.exists() else None for path in files},
              'enabled': {u: systemctl('is-enabled', u)[1] == 'enabled' for u in trigger_units()},
              'createdDirs': [str(d) for d in owned_dirs() if not d.exists()]}
    entry = cr.begin(INSTALL_OPERATION, sha, run_id)
    entry['bridgeRotation'] = record
    cr.commit(entry)
    try:
        for d in owned_dirs():
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            # status/ is 0755 so HQ's cfmeet-admin (uid 10003) reads the status files (protocol Changes 2).
            os.chmod(d, 0o755 if d == SPOOL / 'status' else 0o700)
        for path, text in files.items():
            p.write_private(path, text)
        os.chmod(INSTALL_DIR / TOOL, 0o700)
        audit = LOG / 'audit.jsonl'
        if not audit.exists():
            os.close(os.open(str(audit), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600))
        try:  # append-only where the filesystem supports it (best effort)
            subprocess.run(('chattr', '+a', str(audit)), capture_output=True)
        except OSError:
            pass
        p.run('systemctl', 'daemon-reload')
        checked = dry_run()
        p.run('systemctl', 'enable', '--now', *trigger_units())
    except Exception:
        undo(record)
        entry['status'] = 'failed'
        cr.commit(entry)
        raise
    entry['status'] = 'done'
    cr.commit(entry)
    cr.emit('bridgeCredentialRotation', {'installed': str(INSTALL_DIR / TOOL), 'timer': UNIT + '.timer',
                                         'pathUnit': UNIT + '.path', 'pollTimer': UNIT + '-poll.timer', 'spool': str(SPOOL),
                                         'serverRotationDue': checked.get('run', {}).get('serverRotationDue'),
                                         'inbox': checked.get('run', {}).get('inbox')})


def undo(record):
    """Restores the previous agent and unit files and unit states. Never touches the spool's
    messages, the agent's state, the audit log or the CA: only directories this install
    created and that are still empty are removed."""
    paths = set(record.get('files', {}))
    if paths not in (owned_paths(), owned_paths() - {str(SYSTEMD / (UNIT + '-poll.timer'))}):
        raise RuntimeError('Refusing an unexpected credential rotation rollback path')
    allowed = {str(d) for d in owned_dirs()}
    if any(d not in allowed for d in record.get('createdDirs', ())):
        raise RuntimeError('Refusing an unexpected credential rotation rollback directory')
    for unit in trigger_units():
        if unit in record['enabled'] and not record['enabled'][unit]:
            systemctl('disable', '--now', unit)
    for name, text in record['files'].items():
        path = Path(name)
        if text is None:
            path.unlink(missing_ok=True)
        else:
            p.write_private(path, text)
            if path == INSTALL_DIR / TOOL:
                os.chmod(path, 0o700)
    systemctl('daemon-reload')
    for name in sorted(record.get('createdDirs', ()), key=len, reverse=True):
        try:
            os.rmdir(name)
        except OSError:
            pass  # not empty (or already gone): kept


def rotate_policy_key(cr, sha, run_id, confirm):
    if confirm != POLICY_CONFIRM:
        raise RuntimeError('%s needs confirm=%s (revision N+1 signed by the new key stored with policy-put, '
                           'enable.json updated)' % (POLICY_OPERATION, POLICY_CONFIRM))
    cr.has_signing_identity('admin-bridge')
    running = cr.env_of('admin-bridge')
    if running.get('ADMIN_BRIDGE_ENABLED') != 'true':
        raise RuntimeError('The bridge is not enabled for HQ: run activate-admin-bridge-hq first')
    record = json.loads((cr.ADMIN_BRIDGE_ROOT / 'enable.json').read_text())
    cr.admin_bridge_enable_settings(record)  # the same validation as at enablement
    kid, public, revision = record['policy_key_id'], record['policy_public_key_hex'], record['policy_revision']
    if not POLICY_KID.fullmatch(kid):
        raise RuntimeError('policy_key_id must be cfmeet-policy-YYYY-MM')
    if kid == running.get('ADMIN_BRIDGE_POLICY_KEY_ID') or public == running.get('ADMIN_BRIDGE_POLICY_PUBLIC_KEY_HEX'):
        raise RuntimeError('enable.json still names the running policy key: stage the new key id and public key first')
    current = int(running.get('ADMIN_BRIDGE_POLICY_REVISION') or 0)
    if revision <= current:
        raise RuntimeError('enable.json policy_revision %d is not newer than the running revision %d: store revision '
                           'N+1 signed by the new key (policy-put) first' % (revision, current))
    db = cr.SERVICES['admin-bridge']['db']
    digests = cr.admin_bridge_material()
    state = json.loads(cr.release.db_sql(db, cr.ADMIN_BRIDGE_ENROLMENT_SQL))
    problems = cr.admin_bridge_enrolment_problems(state, digests, revision, kid)
    if problems:
        raise RuntimeError('Not ready to switch the policy key: ' + '; '.join(problems))
    tool = load_tool()
    cfg = tool.Config()
    if not cfg.inbox.is_dir():
        raise RuntimeError('The rotation spool is missing: run %s first' % INSTALL_OPERATION)
    cr.emit('adminBridgePolicyKey', {'from': running.get('ADMIN_BRIDGE_POLICY_KEY_ID'), 'to': kid,
                                     'revision': revision, 'previousRevision': current})

    def verified():
        ready = cr.admin_bridge_ready_document()
        if ready.get('enabled') is not True or ready.get('policy_revision') != revision:
            raise RuntimeError('The bridge did not come up on policy revision %d' % revision)
        flow_id, ok = tool.request_verification(cfg, 'policy-key', timeout=POLICY_VERIFY_SECONDS)
        result = {True: 'ok', False: 'failed', None: 'no answer'}[ok]
        cr.emit('adminBridgePolicyVerification', {'id': flow_id, 'result': result})
        if ok is not True:
            raise RuntimeError('HQ did not verify the bridge on the new policy key (%s): restoring the previous key'
                               % result)

    # The agent's lock: it must not consume HQ's answer meanwhile (it waits for a running pass).
    with tool.agent_lock(cfg, wait=900):
        cr.apply_activation(POLICY_OPERATION, sha, run_id, [
            ('admin-bridge', dict(zip(POLICY_ENV, (str(revision), kid, public))))], post=verified)
