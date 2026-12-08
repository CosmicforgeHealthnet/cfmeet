#!/usr/bin/env python3
"""CF Meet agent of the HQ <-> CF Meet Admin Bridge credential rotation protocol v1.

Shared contract: docs/operations/admin-bridge-credential-rotation-protocol.md (the HQ agent
`hq-cfmeet-bridge-credentials` implements the other side). Operator guide:
docs/operations/admin-bridge-credential-rotation.md.

  run [--dry-run]           one scheduled pass (systemd timer and inbox path unit): process
                            HQ's messages, resume flows, start due CF Meet-initiated rotations,
                            retire old principals after the 24 h overlap, write status, back up
  status                    print the status document (changes nothing)
  init-intermediate --root-key PATH --root-cert PATH [--force]
                            one time: create the issuing intermediate CA from the offline root;
                            with --force when one exists: create the NEXT one (flow 5)
  backup                    take an encrypted backup now
  restore --file PATH [--force]
  rotate-now --kind server-cert|ca

The agent owns the issuing CA (/etc/cfmeet-bridge-ca), the bridge's tls/ and hmac/ files under
/opt/cfmeet-core/admin-bridge, the bridge enrolments (admin-bridge-admin) and the bridge restart.
It keeps the sealing that activate-admin-bridge-hq checks (tls/ holds exactly server.crt,
server.key and hq-client-ca.pem; hmac/ only <kid>.key; uid 10001; keys 0400; no symlinks).
Every failure rolls back. Python 3 standard library and the openssl CLI only. Nothing it
prints, logs, audits or sends contains key material: fingerprints, key ids, dates, digests.
"""
import argparse
import base64
import contextlib
import datetime as dt
import hashlib
import hmac as hmac_mod
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows (offline tests only)
    fcntl = None

AGENT = 'cfmeet-bridge-credentials'
PROTOCOL = 1
BRIDGE_CONTAINER = 'cfmeet-admin-bridge'
BRIDGE_NETWORK = 'cfmeet-core-private'
BRIDGE_ADMIN = '/app/admin-bridge-admin'
PROBE_IMAGE = 'curlimages/curl:8.12.1'
READY_URL = 'http://127.0.0.1:8190/ready'
SERVER_NAME = 'admin-bridge.cfmeet.internal'
DEFAULT_WORKLOAD = 'cf://staging/product-admin/cfmeet'
STAFF_ISSUER = 'cosmicforge-hq'
STAFF_AUDIENCE = 'cfmeet-admin-bridge'
BRIDGE_UID = 10001
HMAC_MOUNT = '/run/rotation/hmac.key'

HMAC_KID = re.compile(r'hq-cfmeet-hmac-[0-9]{8}(-[0-9]{1,3})?')   # -2, -3 for a second rotation that day
STAFF_KID = re.compile(r'hq-cfmeet-staff-[0-9]{8}(-[0-9]{1,3})?')
POLICY_KID = re.compile(r'cfmeet-policy-[0-9]{4}-[0-9]{2}')
ANY_KID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}')
UUID_RE = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
TYPE_RE = re.compile(r'[a-z][a-z.-]{1,63}')
HEX64 = re.compile(r'[0-9a-f]{64}')
B64URL = re.compile(r'[A-Za-z0-9_-]+={0,2}')

TLS_FILES = {'server.crt': 0o022, 'server.key': 0o077, 'hq-client-ca.pem': 0o022}
PRINCIPAL = {'client-cert': 'CLIENT_CERT', 'hmac': 'HMAC_KEY', 'staff-key': 'STAFF_KEY'}
CREDENTIAL_OF_FLOW = {'server-cert': 'server-cert', 'ca-bundle': 'intermediate-ca', 'client-cert': 'client-cert',
                      'hmac': 'hmac', 'staff-key': 'staff-key'}
TERMINAL = frozenset({'retired', 'aborted', 'failed', 'done', 'rolled-back', 'expired'})
SPOOL_DIRS = ('hq-to-cfmeet', 'hq-to-cfmeet/processed', 'hq-to-cfmeet/rejected', 'cfmeet-to-hq', 'cfmeet-to-hq/processed',
              'cfmeet-to-hq/rejected', 'secrets', 'status')

DAY = dt.timedelta(days=1)
OVERLAP = dt.timedelta(hours=24)
ROTATE_BEFORE = dt.timedelta(days=90)
RESPONSE_TIMEOUT = dt.timedelta(days=7)
RETRY_BACKOFF = dt.timedelta(days=3)
PROCESSED_RETENTION = dt.timedelta(days=400)
BACKUP_RETENTION = dt.timedelta(days=30)
BACKUP_EVERY = dt.timedelta(hours=20)
VERIFY_TIMEOUT = 600          # seconds HQ has to answer a verify.request
READY_ATTEMPTS = 30           # x 3 s after a bridge restart
POLL_SECONDS = 5
DELIVERY_RETRIES = (0, 30, 90, 210)
CLEANUP_RETRIES = (0, 60, 300, 1800, 7200)
SERVER_DAYS = CLIENT_DAYS = 365
INTERMEDIATE_DAYS = 1095
HMAC_PERIOD, STAFF_PERIOD = dt.timedelta(days=90), dt.timedelta(days=180)
HMAC_ENROL, STAFF_ENROL = dt.timedelta(days=180), dt.timedelta(days=365)
BANDS = (7, 30, 60, 90)
MAX_MESSAGE = 256 * 1024
BACKUP_MAGIC = b'CFMEET-BRIDGE-BACKUP-1\n'


class RotationError(RuntimeError):
    """A refusal or failure with this tool's own, secret-free message."""


class AdminError(RotationError):
    """admin-bridge-admin refused (its messages never echo a supplied value)."""


class Busy(RotationError):
    """Another run holds the agent lock."""


# --- time, PEM, openssl ------------------------------------------------------------------------

def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def rfc3339(t):
    return t.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_time(value):
    t = dt.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    if t.tzinfo is None:
        raise ValueError('naive time')
    return t.astimezone(dt.timezone.utc)


_MONTHS = {m: i + 1 for i, m in enumerate('Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split())}


def openssl_time(value):
    m = re.fullmatch(r'([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT', value.strip())
    if not m or m.group(1) not in _MONTHS:
        raise RotationError('unexpected certificate date')
    return dt.datetime(int(m.group(6)), _MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                       int(m.group(5)), tzinfo=dt.timezone.utc)


_PEM_CERT = re.compile(rb'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----')


def cert_blocks(data):
    """Every PEM certificate in `data` (bytes), normalised (LF, trailing newline)."""
    return [m.group(0).replace(b'\r\n', b'\n') + b'\n' for m in _PEM_CERT.finditer(data)]


def der_of(block):
    lines = block.strip().splitlines()
    return base64.b64decode(b''.join(line.strip() for line in lines[1:-1]))


def fingerprint(block):
    """SHA-256 of the certificate's DER, 64 lowercase hex (what HQ pins and enroll-cert stores)."""
    return hashlib.sha256(der_of(block)).hexdigest()


def bundle(blocks):
    """Concatenated PEM, duplicates (by fingerprint) dropped, order kept."""
    seen, out = set(), []
    for b in blocks:
        fp = fingerprint(b)
        if fp not in seen:
            seen.add(fp)
            out.append(b)
    return b''.join(out)


def _detail(stderr):
    """A short, safe hint from a tool's stderr: never PEM, base64 runs or URLs."""
    lines = [x.strip() for x in (stderr or '').splitlines() if x.strip()]
    if not lines:
        return ''
    line = lines[-1][:160]
    if 'BEGIN' in line or re.search(r'[A-Za-z0-9+/_=-]{40,}', line) or '://' in line:
        return ''
    return ' (%s)' % line


def openssl(*args, input=None):
    try:
        r = subprocess.run(('openssl',) + tuple(str(a) for a in args), input=input, capture_output=True, timeout=120)
    except FileNotFoundError:
        raise RotationError('openssl is not installed')
    except subprocess.TimeoutExpired:
        raise RotationError('openssl %s timed out' % args[0])
    if r.returncode:
        raise RotationError('openssl %s failed%s' % (args[0], _detail(r.stderr.decode('utf-8', 'replace'))))
    return r.stdout


def openssl_ok(*args, input=None):
    try:
        openssl(*args, input=input)
        return True
    except RotationError:
        return False


def cert_facts(block):
    out = openssl('x509', '-noout', '-startdate', '-enddate', '-subject', '-issuer', '-nameopt', 'RFC2253',
                  input=block).decode('utf-8', 'replace')
    facts = {'fingerprint': fingerprint(block)}
    for line in out.splitlines():
        key, _, value = line.partition('=')
        if key == 'notBefore':
            facts['not_before'] = openssl_time(value)
        elif key == 'notAfter':
            facts['not_after'] = openssl_time(value)
        elif key in ('subject', 'issuer'):
            facts[key] = value.strip()
    if 'not_after' not in facts or 'not_before' not in facts:
        raise RotationError('cannot read the certificate dates')
    return facts


def generate_key():
    """A new P-256 private key (PKCS#8 PEM), held in memory only."""
    return openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256')


def public_of_key(path):
    return openssl('pkey', '-in', path, '-pubout')


def public_of_cert(block):
    return openssl('x509', '-noout', '-pubkey', input=block)


def write_new(path, data, mode=0o600):
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def make_csr(work, key, subject):
    key_path = work / ('csr-%s.key' % secrets.token_hex(4))
    write_new(key_path, key)
    try:
        return openssl('req', '-new', '-key', key_path, '-subj', subject, '-sha256')
    finally:
        key_path.unlink()


EXT_CA = ('[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'
          'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n')
EXT_SERVER = ('[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
              'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\nsubjectKeyIdentifier=hash\n'
              'authorityKeyIdentifier=keyid,issuer\n' % SERVER_NAME)
EXT_CLIENT = ('[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
              'extendedKeyUsage=clientAuth\nsubjectAltName=URI:%s\nsubjectKeyIdentifier=hash\n'
              'authorityKeyIdentifier=keyid,issuer\n')


def sign(work, csr, ca_cert, ca_key, days, ext):
    """Signs `csr` with the CA; extensions come ONLY from `ext` (never copied from the CSR)."""
    tag = secrets.token_hex(4)
    csr_path, ext_path = work / ('%s.csr' % tag), work / ('%s.ext' % tag)
    write_new(csr_path, csr)
    write_new(ext_path, ext.encode('ascii'))
    serial = str(secrets.randbits(126) + 1)
    return openssl('x509', '-req', '-in', csr_path, '-CA', ca_cert, '-CAkey', ca_key, '-set_serial', serial,
                   '-days', str(int(days)), '-sha256', '-extfile', ext_path, '-extensions', 'v3')


def check_csr(csr):
    """The CSR's self-signature and an acceptable key (EC >= 256, Ed25519, RSA >= 2048)."""
    if not isinstance(csr, str) or len(csr) > 16384 or '-----BEGIN CERTIFICATE REQUEST-----' not in csr:
        raise RotationError('csr_pem is not a PEM certificate request')
    data = csr.encode('ascii', 'replace')
    if not openssl_ok('req', '-noout', '-verify', input=data):
        raise RotationError('the CSR signature does not verify')
    text = openssl('pkey', '-pubin', '-noout', '-text', input=openssl('req', '-noout', '-pubkey', input=data))
    text = text.decode('utf-8', 'replace')
    bits = re.search(r'\((\d+) bit\)', text)
    if 'ED25519' in text.upper():
        return data
    if 'Modulus' in text and bits and int(bits.group(1)) >= 2048:
        return data
    if ('ASN1 OID' in text or 'NIST CURVE' in text) and bits and int(bits.group(1)) >= 256:
        return data
    raise RotationError('the CSR key type or size is not accepted')


def hmac_key_bytes(text):
    """The bridge's decode_hmac_key_file: base64url (padding optional) of >= 32 bytes."""
    v = (text or '').strip()
    if not B64URL.fullmatch(v):
        return None
    try:
        key = base64.urlsafe_b64decode(v.rstrip('=') + '=' * (-len(v.rstrip('=')) % 4))
    except ValueError:
        return None
    return key if len(key) >= 32 else None


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix='.' + path.name + '.', suffix='.tmp')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, str(path))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def free_name(directory, stem):
    """<stem>.json, or <stem>-2.json, -3, ... if that exists (Changes 1)."""
    path, n = Path(directory) / (stem + '.json'), 2
    while path.exists():
        path, n = Path(directory) / ('%s-%d.json' % (stem, n)), n + 1
    return path


def remove_file(path):
    path = Path(path)
    if path.exists() or path.is_symlink():
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)  # Windows refuses to delete read-only files
        path.unlink()


def scrub(text):
    return re.sub(r'[^A-Za-z0-9 ._:/()-]', '', str(text or ''))[:200]


def describe(exc):
    return str(exc) if isinstance(exc, RotationError) else type(exc).__name__


# --- configuration, lock, hooks ------------------------------------------------------------------

class Config:
    """Every path comes from the environment (ROTATION_ROOT etc.); uids and strictness only
    from the constructor (tests), never from the environment."""

    def __init__(self, env=None, *, bridge_uid=BRIDGE_UID, spool_uid=0, strict=None,
                 verify_timeout=VERIFY_TIMEOUT, ready_attempts=READY_ATTEMPTS):
        env = os.environ if env is None else env
        self.spool = Path(env.get('ROTATION_ROOT') or '/var/lib/cfmeet-bridge-rotation')
        self.ca = Path(env.get('CFMEET_BRIDGE_CA_DIR') or '/etc/cfmeet-bridge-ca')
        self.bridge = Path(env.get('CFMEET_BRIDGE_ROOT') or '/opt/cfmeet-core/admin-bridge')
        self.state = Path(env.get('CFMEET_ROTATION_STATE') or '/var/lib/' + AGENT)
        self.log = Path(env.get('CFMEET_ROTATION_LOG') or '/var/log/' + AGENT)
        self.backups = Path(env.get('CFMEET_ROTATION_BACKUPS') or '/var/backups/' + AGENT)
        self.bridge_uid, self.spool_uid = bridge_uid, spool_uid
        # Ownership and mode bits are enforced on POSIX; Windows (offline tests) cannot express them.
        self.strict = (os.name == 'posix') if strict is None else strict
        self.verify_timeout, self.ready_attempts = verify_timeout, ready_attempts

    @property
    def inbox(self):
        return self.spool / 'hq-to-cfmeet'

    @property
    def outbox(self):
        return self.spool / 'cfmeet-to-hq'

    @property
    def secrets(self):
        return self.spool / 'secrets'

    @property
    def status_dir(self):
        return self.spool / 'status'


@contextlib.contextmanager
def agent_lock(cfg, wait=0, sleep=time.sleep):
    """The agent's exclusive lock (flock). The coordinated policy-key operation holds it too,
    so the agent never consumes that operation's verify answer."""
    cfg.state.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(cfg.state / 'lock'), os.O_RDWR | os.O_CREAT, 0o600)
    locked = False
    try:
        deadline = time.monotonic() + wait
        while not locked:
            try:
                if fcntl:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:  # pragma: no cover - Windows
                    import msvcrt
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                locked = True
            except OSError:
                if time.monotonic() >= deadline:
                    raise Busy('another credential rotation run holds the lock')
                sleep(1)
        yield
    finally:
        if locked and not fcntl:  # pragma: no cover - Windows
            import msvcrt
            with contextlib.suppress(OSError):
                os.lseek(fd, 0, 0)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


class DockerHooks:
    """The real external effects. Tests replace this object; nothing else touches Docker."""

    def __init__(self, cfg, docker=None):
        self.cfg = cfg
        self.docker = docker or os.environ.get('CFMEET_DOCKER') or 'docker'

    def _docker(self, *args, timeout=180):
        try:
            r = subprocess.run((self.docker,) + args, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise RotationError('docker %s failed (%s)' % (args[0], type(e).__name__))
        if r.returncode:
            raise RotationError('docker %s failed%s' % (args[0], _detail(r.stderr)))
        return r.stdout

    def container(self):
        return json.loads(self._docker('inspect', BRIDGE_CONTAINER))[0]

    def bridge_env(self):
        return dict(x.split('=', 1) for x in self.container()['Config']['Env'] if '=' in x)

    def admin(self, args, mounts=()):
        """admin-bridge-admin from the running bridge image on the private network, with the
        runtime DATABASE_URL in a 0600 env file (never on a command line)."""
        c = self.container()
        url = dict(x.split('=', 1) for x in c['Config']['Env'] if '=' in x).get('DATABASE_URL')
        if not url:
            raise RotationError('the bridge container has no DATABASE_URL')
        tmp = self.cfg.state / 'tmp'
        tmp.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, env_file = tempfile.mkstemp(dir=str(tmp), suffix='.env')
        try:
            with os.fdopen(fd, 'w') as f:
                f.write('DATABASE_URL=%s\n' % url)
            cmd = ['run', '--rm', '--network', BRIDGE_NETWORK, '--env-file', env_file, '--read-only',
                   '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '128m']
            for host, target in mounts:
                cmd += ['-v', '%s:%s:ro' % (host, target)]
            cmd += ['--entrypoint', BRIDGE_ADMIN, c['Image']] + list(args)
            try:
                r = subprocess.run((self.docker,) + tuple(cmd), capture_output=True, text=True, timeout=300)
            except (OSError, subprocess.TimeoutExpired) as e:
                raise AdminError('admin-bridge-admin %s failed (%s)' % (args[0], type(e).__name__))
        finally:
            with contextlib.suppress(OSError):
                os.unlink(env_file)
        if r.returncode:
            raise AdminError('admin-bridge-admin %s failed%s' % (args[0], _detail(r.stderr)))
        return r.stdout

    def restart(self):
        # Keeps the environment and bind mounts; the bridge reloads tls/ at start-up.
        self._docker('restart', BRIDGE_CONTAINER)

    def ready(self):
        return json.loads(self._docker('run', '--rm', '--network', 'container:' + BRIDGE_CONTAINER, PROBE_IMAGE,
                                       '-fsS', '--max-time', '4', READY_URL, timeout=60))

    def chown(self, path, uid):
        os.chown(path, uid, uid)


class NoHooks:
    """For callers that only exchange spool messages (the policy-key operation)."""

    def __getattr__(self, name):
        raise RotationError('no bridge hooks in this context')


def band(days_left):
    """The alert band (7, 30, 60 or 90) the days left fall in, or None."""
    if days_left is None:
        return None
    for b in BANDS:
        if days_left <= b:
            return b
    return None


# --- the agent ------------------------------------------------------------------------------------

class Agent:
    HANDLERS = {
        'client-cert.request': 'on_client_cert_request',
        'hmac.request': 'on_hmac_request',
        'staff-key.request': 'on_staff_key_request',
        'rotation.commit': 'on_rotation_commit',
        'rotation.abort': 'on_rotation_abort',
        'server-pin.added': 'on_server_pin_added',
        'server-pin.failed': 'on_server_pin_failed',
        'server-pin.removed': 'on_server_pin_removed',
        'ca-bundle.added': 'on_ca_bundle_added',
        'ca-bundle.failed': 'on_ca_bundle_failed',
        'ca-bundle.removed': 'on_ca_bundle_removed',
        'verify.ok': 'on_verify',
        'verify.failed': 'on_verify',
    }

    def __init__(self, cfg, hooks=None, now=None, sleep=None):
        self.cfg = cfg
        self.hooks = hooks if hooks is not None else DockerHooks(cfg)
        self._now = now or utcnow
        self.sleep = sleep or time.sleep
        self.state = None
        self.changed = False

    def now(self):
        return self._now().replace(microsecond=0)

    def mode(self, m):
        return m if self.cfg.strict else (m | 0o600)

    # --- directories, audit, state ---------------------------------------------------------------

    def ensure_dirs(self):
        for sub in SPOOL_DIRS:
            d = self.cfg.spool / sub
            if not d.is_dir():
                d.mkdir(parents=True, mode=0o700)
            if d != self.cfg.status_dir:
                os.chmod(d, 0o700)  # mkdir's mode is masked by umask and skipped for existing dirs
        os.chmod(self.cfg.spool, 0o700)
        os.chmod(self.cfg.status_dir, 0o755)  # Changes 2: HQ's cfmeet-admin (uid 10003) reads status/*.json
        for d in (self.cfg.state, self.cfg.state / 'flows', self.cfg.state / 'tmp', self.cfg.log):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)

    def audit(self, event, **fields):
        record = dict(fields, at=rfc3339(self.now()), agent=AGENT, event=event)
        self.cfg.log.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(str(self.cfg.log / 'audit.jsonl'), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write(json.dumps(record, sort_keys=True) + '\n')

    def load_state(self):
        path = self.cfg.state / 'state.json'
        self.state = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
        for key, default in (('v', 1), ('flows', {}), ('failures', {}), ('last_rotation', None), ('last_backup', None)):
            self.state.setdefault(key, default)
        return self.state

    def save_state(self):
        atomic_write(self.cfg.state / 'state.json', json.dumps(self.state, indent=1, sort_keys=True).encode(), 0o600)
        self.changed = True

    def flow(self, flow_id):
        return self.state['flows'].get(flow_id)

    def new_flow(self, flow_id, kind, state, **fields):
        stamp = rfc3339(self.now())
        f = dict(fields, id=flow_id, type=kind, state=state, created_at=stamp, updated_at=stamp)
        self.state['flows'][flow_id] = f
        self.save_state()
        self.audit('flow', id=flow_id, type=kind, state=state)
        return f

    def set_flow(self, f, state, **fields):
        f.update(fields, state=state, updated_at=rfc3339(self.now()))
        self.save_state()
        self.audit('flow', id=f['id'], type=f['type'], state=state)

    def active(self, kind):
        return [f for f in self.state['flows'].values() if f['type'] == kind and f['state'] not in TERMINAL]

    def flow_dir(self, f):
        return self.cfg.state / 'flows' / f['id']

    def fail(self, credential, flow_id, reason):
        self.state['failures'][credential] = {'at': rfc3339(self.now()), 'flow': flow_id, 'reason': scrub(reason)}
        self.state['last_rotation'] = {'credential': credential, 'id': flow_id, 'at': rfc3339(self.now()),
                                       'result': 'FAILED', 'reason': scrub(reason)}
        self.save_state()
        self.audit('failed', credential=credential, id=flow_id, reason=scrub(reason))

    def succeeded(self, credential, flow_id, step):
        self.state['failures'].pop(credential, None)
        self.state['last_rotation'] = {'credential': credential, 'id': flow_id, 'at': rfc3339(self.now()),
                                       'result': 'OK', 'step': step}
        self.save_state()
        self.audit('succeeded', credential=credential, id=flow_id, step=step)

    def in_backoff(self, credential):
        failure = self.state['failures'].get(credential)
        return bool(failure) and self.now() - parse_time(failure['at']) < RETRY_BACKOFF

    @contextlib.contextmanager
    def workdir(self):
        base = self.cfg.state / 'tmp'
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        d = Path(tempfile.mkdtemp(dir=str(base)))
        try:
            yield d
        finally:
            shutil.rmtree(d, ignore_errors=True)

    # --- CA material ---------------------------------------------------------------------------

    def ca_file(self, which, ext):
        return self.cfg.ca / ('intermediate%s.%s' % ('-' + which if which else '', ext))

    def intermediate(self, which=''):
        cert, key = self.ca_file(which, 'pem'), self.ca_file(which, 'key')
        if not cert.is_file() or not key.is_file():
            return None
        block = cert_blocks(cert.read_bytes())[0]
        return {'cert': cert, 'key': key, 'block': block, 'fingerprint': fingerprint(block)}

    def root_block(self):
        path = self.cfg.ca / 'root.pem'
        if not path.is_file():
            raise RotationError('root.pem is missing from the CA directory (run init-intermediate)')
        return cert_blocks(path.read_bytes())[0]

    def ca_bundle(self, include=('', 'next', 'prev')):
        """root + the intermediates (what HQ trusts to verify the bridge's server chain)."""
        blocks = [self.root_block()]
        for which in include:
            inter = self.intermediate(which)
            if inter:
                blocks.append(inter['block'])
        return bundle(blocks)

    def leaf_days(self, inter, wanted):
        left = (cert_facts(inter['block'])['not_after'] - self.now()).days - 1
        if left < 2:
            raise RotationError('the issuing intermediate CA expires too soon to sign')
        return min(wanted, left)

    def workload(self):
        try:
            uri = json.loads((self.cfg.bridge / 'enable.json').read_text()).get('hq_workload_uri')
        except (OSError, ValueError):
            uri = None
        if isinstance(uri, str) and re.fullmatch(r'cf://(staging|production)/product-admin/cfmeet', uri):
            return uri
        return DEFAULT_WORKLOAD

    # --- bridge files (sealed exactly as activate-admin-bridge-hq checks) ---------------------

    def _sealed(self, path, mask):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise RotationError('%s must not be a symbolic link' % path.name)
        if self.cfg.strict:
            if st.st_uid != self.cfg.bridge_uid:
                raise RotationError('%s must be owned by uid %d' % (path.name, self.cfg.bridge_uid))
            if st.st_mode & mask:
                raise RotationError('%s is too permissive (mode %o)' % (path.name, st.st_mode & 0o777))
        return st

    def check_sealed(self):
        root = self.cfg.bridge
        for d in (root / 'tls', root / 'hmac'):
            if not d.is_dir():
                raise RotationError('missing %s/' % d.name)
            self._sealed(d, 0o022)
        for name, mask in TLS_FILES.items():
            f = root / 'tls' / name
            if not f.exists() and not f.is_symlink():
                raise RotationError('missing tls/%s' % name)
            if not stat.S_ISREG(self._sealed(f, mask).st_mode):
                raise RotationError('tls/%s must be a regular file' % name)
        extra = sorted(x.name for x in (root / 'tls').iterdir() if x.name not in TLS_FILES)
        if extra:
            raise RotationError('unexpected files in tls/: ' + ', '.join(extra))
        for f in sorted((root / 'hmac').iterdir()):
            if not f.name.endswith('.key') or not ANY_KID.fullmatch(f.name[:-4]):
                raise RotationError('hmac/ holds only <kid>.key files (found %s)' % scrub(f.name))
            if not stat.S_ISREG(self._sealed(f, 0o077).st_mode):
                raise RotationError('hmac/%s must be a regular file' % f.name)
            if hmac_key_bytes(f.read_text(encoding='ascii', errors='replace')) is None:
                raise RotationError('hmac/%s is not base64url text of at least 32 bytes' % f.name)

    def _place(self, directory, name, data, mode):
        """Writes one bridge file: owned by the bridge uid, sealed mode, renamed into place."""
        tmp = self.cfg.bridge / '.rotation-tmp'
        tmp.mkdir(mode=0o700, exist_ok=True)
        fd, path = tempfile.mkstemp(dir=str(tmp))
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(path, self.mode(mode))
            self.hooks.chown(path, self.cfg.bridge_uid)
            os.replace(path, str(directory / name))
        except BaseException:
            with contextlib.suppress(OSError):
                remove_file(path)
            raise
        finally:
            with contextlib.suppress(OSError):
                tmp.rmdir()

    def tls_read(self):
        return {name: (self.cfg.bridge / 'tls' / name).read_bytes() for name in TLS_FILES}

    def tls_install(self, files):
        for name, data in files.items():
            assert name in TLS_FILES
            self._place(self.cfg.bridge / 'tls', name, data, 0o400 if name == 'server.key' else 0o444)
        self.check_sealed()

    def save_previous(self, f, names=TLS_FILES):
        d = self.flow_dir(f) / 'previous'
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        current = self.tls_read()
        for name in names:
            atomic_write(d / name, current[name], 0o600)

    def previous(self, f):
        d = self.flow_dir(f) / 'previous'
        return {name: (d / name).read_bytes() for name in TLS_FILES if (d / name).is_file()}

    def hmac_file(self, kid):
        if not isinstance(kid, str) or not ANY_KID.fullmatch(kid):
            raise RotationError('not a key id')
        return self.cfg.bridge / 'hmac' / (kid + '.key')

    def client_ca(self, add=(), drop=()):
        current = cert_blocks((self.cfg.bridge / 'tls' / 'hq-client-ca.pem').read_bytes())
        kept = [b for b in current if fingerprint(b) not in set(drop)]
        return bundle(kept + list(add))

    def bounce(self):
        """docker restart (bind mounts reload) and wait for /ready."""
        self.hooks.restart()
        self.audit('bridge-restarted')
        last = 'no answer'
        for attempt in range(max(1, self.cfg.ready_attempts)):
            try:
                doc = self.hooks.ready()
                if isinstance(doc, dict) and doc.get('ready') is True:
                    self.audit('bridge-ready', enabled=doc.get('enabled'), policy_revision=doc.get('policy_revision'))
                    return doc
                last = 'not ready'
            except Exception as e:
                last = type(e).__name__ if not isinstance(e, RotationError) else str(e)
            if attempt + 1 < self.cfg.ready_attempts:
                self.sleep(3)
        raise RotationError('the bridge did not become ready after the restart (%s)' % scrub(last))

    def restore_tls(self, files, why):
        """Puts previous tls files back and restarts. A failure here is critical: audited,
        recorded and re-raised (the operator restores from the flow's previous/ copy)."""
        try:
            self.tls_install(files)
            self.bounce()
            self.audit('tls-restored', reason=scrub(why))
        except Exception as e:
            self.audit('tls-restore-failed', reason=describe(e))
            raise RotationError('CRITICAL: restoring the previous bridge TLS files failed: %s' % describe(e))

    def change_tls(self, files):
        """Installs `files`, restarts and waits for /ready; on failure restores what was there."""
        before = self.tls_read()
        try:
            self.tls_install(files)
            return self.bounce()
        except Exception as e:
            self.restore_tls({k: before[k] for k in files}, describe(e))
            raise

    def admin(self, *args, mounts=()):
        self.audit('admin', command=args[0])
        return self.hooks.admin(list(args), mounts=list(mounts))

    def revoke(self, kind, key_id):
        try:
            self.admin('revoke-principal', '--kind', kind, '--key-id', key_id, '--operator', AGENT)
            self.audit('revoked', kind=kind, key_id=key_id)
        except AdminError as e:
            if 'no live enrolment' not in str(e):
                raise
            self.audit('revoked', kind=kind, key_id=key_id, note='already revoked')

    # --- spool messages -----------------------------------------------------------------------

    def send(self, kind, flow_id, **fields):
        msg = dict(fields, v=PROTOCOL, id=flow_id, type=kind, created_at=rfc3339(self.now()), **{'from': 'cfmeet'})
        atomic_write(free_name(self.cfg.outbox, '%s.%s' % (flow_id, kind)),
                     json.dumps(msg, sort_keys=True).encode('utf-8'), 0o600)
        self.audit('sent', id=flow_id, type=kind)

    def pending_out(self, flow_id, kind=None):
        """Our messages of this flow that HQ has not picked up yet."""
        found = []
        for path in self.cfg.outbox.glob('%s.*.json' % flow_id):
            try:
                msg = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, ValueError):
                continue
            if msg.get('id') == flow_id and (kind is None or msg.get('type') == kind):
                found.append(path)
        return found

    def archive(self, path, to='processed'):
        dest_dir = self.cfg.inbox / to
        dest_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.replace(str(path), str(free_name(dest_dir, path.name[:-len('.json')] if path.name.endswith('.json')
                                            else path.name)))

    def inbox(self):
        """Valid HQ messages, oldest first. Invalid files are archived with an audit record."""
        items = []
        if not self.cfg.inbox.is_dir():
            return items
        for path in sorted(self.cfg.inbox.iterdir()):
            if path.name.startswith('.') or not path.name.endswith('.json'):
                continue
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                if st.st_size > MAX_MESSAGE:
                    raise ValueError('too large')
                msg = json.loads(path.read_text(encoding='utf-8'))
                if not isinstance(msg, dict) or msg.get('v') != PROTOCOL or msg.get('from') != 'hq' \
                        or not isinstance(msg.get('id'), str) or not UUID_RE.fullmatch(msg['id']) \
                        or not isinstance(msg.get('type'), str) or not TYPE_RE.fullmatch(msg['type']):
                    raise ValueError('not a protocol v1 message from hq')
                parse_time(msg.get('created_at'))
            except (ValueError, TypeError, OSError) as e:
                self.audit('rejected', file=scrub(path.name), reason=scrub(e))
                self.archive(path, 'rejected')
                continue
            items.append((msg['created_at'], path.name, path, msg))
        return [(path, msg) for _, _, path, msg in sorted(items, key=lambda x: (x[0], x[1]))]

    def process_inbox(self):
        handled = 0
        retry_later = set()
        for _ in range(50):
            batch = [(path, msg) for path, msg in self.inbox() if path not in retry_later]
            if not batch:
                break
            progressed = False
            for path, msg in batch:
                if path.exists():
                    if self.dispatch(path, msg) is False:
                        retry_later.add(path)
                    else:
                        handled += 1
                        progressed = True
            if not progressed:
                break
        return handled

    def seen(self, msg, mark=False):
        """Readers dedupe on (id, type) (Changes 1)."""
        if self.state is None:
            return False
        key = '%s|%s' % (msg['id'].lower(), msg['type'])
        seen = self.state.setdefault('seen', {})
        if mark:
            seen[key] = rfc3339(self.now())
            self.save_state()
        return key in seen

    def dispatch(self, path, msg):
        self.audit('received', id=msg['id'], type=msg['type'])
        if self.seen(msg):
            self.ignore(msg, 'duplicate (id, type)')
            return self.archive(path)
        # Rotation replies are replay-safe through their durable phase. On a
        # crash or I/O error, leave the input queued until that phase advances.
        durable = msg['type'] in ('server-pin.added', 'server-pin.failed', 'server-pin.removed',
                                  'ca-bundle.added', 'ca-bundle.failed', 'ca-bundle.removed',
                                  'verify.ok', 'verify.failed')
        if not durable:
            self.seen(msg, mark=True)
        try:
            name = self.HANDLERS.get(msg['type'])
            if name is None:
                self.audit('ignored', id=msg['id'], type=msg['type'], reason='unknown message type')
            else:
                getattr(self, name)(msg)
        except Exception as e:
            self.audit('error', id=msg['id'], type=msg['type'], reason=describe(e))
            if durable:
                return False
        if durable:
            self.seen(msg, mark=True)
        if path.exists():
            self.archive(path)
        return True

    def await_verify(self, flow_id, deadline):
        """True (verify.ok), False (verify.failed) or None (no answer by the deadline)."""
        while True:
            for path, msg in self.inbox():
                if msg['id'] == flow_id and msg['type'] in ('verify.ok', 'verify.failed'):
                    self.audit('received', id=flow_id, type=msg['type'])
                    self.seen(msg, mark=True)
                    self.archive(path)
                    return msg['type'] == 'verify.ok'
            if self.now() >= deadline:
                return None
            self.sleep(POLL_SECONDS)

    def ignore(self, msg, reason):
        self.audit('ignored', id=msg['id'], type=msg['type'], reason=reason)

    # --- flows 1-3 (HQ-initiated) -------------------------------------------------------------

    def _begin_request(self, msg, kind):
        existing = self.flow(msg['id'])
        if existing:
            if existing['state'] == 'processing':  # interrupted run: never half-done
                self.set_flow(existing, 'failed', reason='interrupted')
                self.send(kind + '.failed', msg['id'], reason='interrupted; send a new request')
            self.ignore(msg, 'duplicate request id')
            return None
        return self.new_flow(msg['id'], kind, 'processing')

    def _request_failed(self, f, reason):
        self.set_flow(f, 'failed', reason=scrub(reason))
        self.fail(CREDENTIAL_OF_FLOW[f['type']], f['id'], reason)
        self.send(f['type'] + '.failed', f['id'], reason=scrub(reason))  # nothing enrolled (Changes 6)

    def on_client_cert_request(self, msg):
        f = self._begin_request(msg, 'client-cert')
        if not f:
            return
        try:
            inter = self.intermediate()
            if not inter:
                raise RotationError('the issuing intermediate CA is not initialised')
            csr = check_csr(msg.get('csr_pem'))
            with self.workdir() as w:
                leaf = sign(w, csr, inter['cert'], inter['key'], self.leaf_days(inter, CLIENT_DAYS),
                            EXT_CLIENT % self.workload())
            facts = cert_facts(leaf)
            self.ensure_client_ca(inter['block'])
            self.admin('enroll-cert', '--fingerprint', facts['fingerprint'], '--not-before',
                       rfc3339(facts['not_before']), '--expires', rfc3339(facts['not_after']), '--operator', AGENT)
        except Exception as e:
            return self._request_failed(f, describe(e))
        self.set_flow(f, 'issued', new={'kind': 'CLIENT_CERT', 'key_id': facts['fingerprint']},
                      not_before=rfc3339(facts['not_before']), not_after=rfc3339(facts['not_after']),
                      issuer_fp=inter['fingerprint'])
        self.send('client-cert.issued', f['id'], cert_pem=leaf.decode('ascii'), chain_pem=inter['block'].decode('ascii'),
                  ca_bundle_pem=self.ca_bundle().decode('ascii'), fingerprint_sha256=facts['fingerprint'],
                  not_before=rfc3339(facts['not_before']), not_after=rfc3339(facts['not_after']))

    def ensure_client_ca(self, block):
        """The bridge must trust the intermediate for HQ client certificates it issued."""
        current = cert_blocks((self.cfg.bridge / 'tls' / 'hq-client-ca.pem').read_bytes())
        if fingerprint(block) in {fingerprint(b) for b in current}:
            return
        self.change_tls({'hq-client-ca.pem': self.client_ca(add=[self.root_block(), block])})
        self.audit('client-ca-updated', added=fingerprint(block))

    def _spool_secret(self, flow_id):
        path = self.cfg.secrets / (flow_id + '.hmac')
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            raise RotationError('secrets/<id>.hmac is missing')
        if not stat.S_ISREG(st.st_mode):
            raise RotationError('secrets/<id>.hmac must be a regular file')
        if self.cfg.strict and (st.st_uid != self.cfg.spool_uid or st.st_mode & 0o077):
            raise RotationError('secrets/<id>.hmac must be root-owned and 0400')
        raw = path.read_bytes()
        if hmac_key_bytes(raw.decode('ascii', 'replace')) is None:
            raise RotationError('secrets/<id>.hmac is not base64url text of at least 32 bytes')
        return raw

    def _kid_unused(self, kind, kid):
        """A kid is never reused (Changes 3), not even one whose rotation failed or was aborted."""
        if any(f['type'] == kind and (f.get('new') or {}).get('key_id') == kid for f in self.state['flows'].values()):
            raise RotationError('kid %s was used before: use the next -N suffix' % kid)

    def _discard_secret(self, flow_id):
        with contextlib.suppress(OSError):
            remove_file(self.cfg.secrets / (flow_id + '.hmac'))

    def on_hmac_request(self, msg):
        f = self._begin_request(msg, 'hmac')
        if not f:
            return
        kid, staged, expires = msg.get('kid'), False, self.now() + HMAC_ENROL
        try:
            if not isinstance(kid, str) or not HMAC_KID.fullmatch(kid):
                raise RotationError('kid must be hq-cfmeet-hmac-YYYYMMDD')
            self._kid_unused('hmac', kid)
            f['new'] = {'kind': 'HMAC_KEY', 'key_id': kid}
            raw = self._spool_secret(f['id'])
            digest = hashlib.sha256(raw).hexdigest()  # of the exact spool file bytes (Changes 4)
            target = self.hmac_file(kid)
            if target.exists():
                raise RotationError('hmac/%s.key already exists' % kid)
            self._place(self.cfg.bridge / 'hmac', kid + '.key', raw, 0o400)
            staged = True
            self.check_sealed()
            self.admin('enroll-hmac', '--kid', kid, '--key-file', HMAC_MOUNT, '--expires', rfc3339(expires),
                       '--operator', AGENT, mounts=[(str(target), HMAC_MOUNT)])
        except Exception as e:
            if staged:
                remove_file(self.hmac_file(kid))
            self._discard_secret(f['id'])
            return self._request_failed(f, describe(e))
        self._discard_secret(f['id'])
        self.set_flow(f, 'enrolled', sha256=digest, not_after=rfc3339(expires))
        self.send('hmac.enrolled', f['id'], kid=kid, sha256=digest)

    def on_staff_key_request(self, msg):
        f = self._begin_request(msg, 'staff-key')
        if not f:
            return
        kid, expires = msg.get('kid'), self.now() + STAFF_ENROL
        try:
            if not isinstance(kid, str) or not STAFF_KID.fullmatch(kid):
                raise RotationError('kid must be hq-cfmeet-staff-YYYYMMDD')
            pk = msg.get('public_key_hex')
            if not isinstance(pk, str) or not HEX64.fullmatch(pk):
                raise RotationError('public_key_hex must be 64 lowercase hex')
            self._kid_unused('staff-key', kid)
            f['new'] = {'kind': 'STAFF_KEY', 'key_id': kid}
            self.admin('enroll-staff-key', '--kid', kid, '--public-key-hex', pk, '--issuer', STAFF_ISSUER,
                       '--audience', STAFF_AUDIENCE, '--expires', rfc3339(expires), '--operator', AGENT)
        except Exception as e:
            return self._request_failed(f, describe(e))
        self.set_flow(f, 'enrolled', not_after=rfc3339(expires))
        self.send('staff-key.enrolled', f['id'], kid=kid)

    def _key_id(self, f, value):
        if not isinstance(value, str):
            return None
        return value.lower().replace(':', '') if f['type'] == 'client-cert' else value

    def _mismatch(self, f, msg):
        """ref_type (the flow kind) and new{kind,key_id}, when HQ sends them, must name this flow (Changes 5)."""
        ref = msg.get('ref_type')
        if ref is not None:
            ref = str(ref)
            ref = ref[:-len('.request')] if ref.endswith('.request') else ref
            if ref != f['type']:
                return 'ref_type does not match the rotation'
        new = msg.get('new')
        if new is not None:
            mine = f.get('new') or {}
            if not isinstance(new, dict) or new.get('kind') != mine.get('kind') \
                    or self._key_id(f, new.get('key_id')) != mine.get('key_id'):
                return 'new does not name the credential CF Meet enrolled'
        return None

    def on_rotation_commit(self, msg):
        f = self.flow(msg['id'])
        if not f or f['type'] not in PRINCIPAL:
            return self.ignore(msg, 'unknown rotation id')
        if f['state'] not in ('issued', 'enrolled'):
            return self.ignore(msg, 'flow is %s' % f['state'])
        problem = self._mismatch(f, msg)
        if problem:
            self.ignore(msg, problem)
            return self.fail(CREDENTIAL_OF_FLOW[f['type']], f['id'], 'commit refused: ' + problem)
        old, bad_old = msg.get('old'), None
        if old is not None:
            key_id = self._key_id(f, old.get('key_id')) if isinstance(old, dict) else None
            ok = key_id and (HEX64.fullmatch(key_id) if f['type'] == 'client-cert' else ANY_KID.fullmatch(key_id))
            if not isinstance(old, dict) or old.get('kind') != PRINCIPAL[f['type']] or not ok \
                    or key_id == f['new']['key_id']:
                bad_old, old = 'old principal not revoked: old is not {kind: %s, key_id}' % PRINCIPAL[f['type']], None
            else:
                old = {'kind': old['kind'], 'key_id': key_id}
        # HQ already uses the new credential: commit even when `old` is unusable, and alert.
        self.set_flow(f, 'committed', old=old, committed_at=rfc3339(self.now()),
                      retire_at=rfc3339(self.now() + OVERLAP))
        self.succeeded(CREDENTIAL_OF_FLOW[f['type']], f['id'], 'committed')
        if bad_old:
            self.fail(CREDENTIAL_OF_FLOW[f['type']], f['id'], bad_old + ' (revoke it with revoke-principal)')

    def retire(self, f):
        old = f.get('old')
        if old:
            self.revoke(old['kind'], old['key_id'])
            if f['type'] == 'hmac' and ANY_KID.fullmatch(old['key_id']) and old['key_id'] != f['new']['key_id']:
                remove_file(self.hmac_file(old['key_id']))
                self.check_sealed()
        self.set_flow(f, 'retired', retired_at=rfc3339(self.now()))
        self.send('rotation.retired', f['id'])

    def on_rotation_abort(self, msg):
        f = self.flow(msg['id'])
        if not f or f['type'] not in PRINCIPAL:
            return self.ignore(msg, 'unknown rotation id')
        if f['state'] in TERMINAL:
            return self.ignore(msg, 'flow is %s' % f['state'])
        problem = self._mismatch(f, msg)
        if problem:
            return self.ignore(msg, problem)
        self.abort_flow(f, 'HQ aborted: %s' % scrub(msg.get('reason') or 'no reason'))

    def abort_flow(self, f, reason, final='aborted'):
        """Revokes the NEW principal and deletes its staged file, then tells HQ."""
        self.set_flow(f, 'aborting', abort_reason=scrub(reason), final=final)
        new = f.get('new') or {}
        if new.get('key_id'):
            self.revoke(new['kind'], new['key_id'])
            if f['type'] == 'hmac':
                remove_file(self.hmac_file(new['key_id']))
                self.check_sealed()
        self.set_flow(f, final)
        self.fail(CREDENTIAL_OF_FLOW[f['type']], f['id'], reason)
        self.send('rotation.aborted', f['id'])

    # --- flow 4 (server certificate) ----------------------------------------------------------

    def server_chain(self):
        try:
            blocks = cert_blocks((self.cfg.bridge / 'tls' / 'server.crt').read_bytes())
            return blocks, cert_facts(blocks[0])
        except (OSError, IndexError, RotationError):
            return [], None

    def server_due(self):
        inter = self.intermediate()
        if not inter:
            return None
        blocks, facts = self.server_chain()
        if not facts:
            return 'server certificate unreadable'
        if len(blocks) < 2 or fingerprint(blocks[1]) != inter['fingerprint']:
            return 'issuing intermediate changed'
        left = facts['not_after'] - self.now()
        inter_left = cert_facts(inter['block'])['not_after'] - self.now()
        if left <= ROTATE_BEFORE and inter_left > left + dt.timedelta(days=30):
            return 'expires in %d days' % left.days
        return None

    def start_server_rotation(self, reason):
        inter = self.intermediate()
        if not inter:
            raise RotationError('the issuing intermediate CA is not initialised')
        flow_id = str(uuid.uuid4())
        blocks, facts = self.server_chain()
        f = self.new_flow(flow_id, 'server-cert', 'preparing', reason=scrub(reason),
                          old_fingerprint=facts['fingerprint'] if facts else None)
        try:
            with self.workdir() as w:
                key = generate_key()
                csr = make_csr(w, key, '/CN=' + SERVER_NAME)
                leaf = sign(w, csr, inter['cert'], inter['key'], self.leaf_days(inter, SERVER_DAYS), EXT_SERVER)
            leaf_facts = cert_facts(leaf)
            new = self.flow_dir(f) / 'new'
            new.mkdir(parents=True, exist_ok=True, mode=0o700)
            atomic_write(new / 'server.key', key, 0o600)
            atomic_write(new / 'server.crt', bundle([leaf, inter['block']]), 0o600)
        except Exception as e:
            shutil.rmtree(self.flow_dir(f), ignore_errors=True)
            self.set_flow(f, 'failed', reason=describe(e))
            self.fail('server-cert', flow_id, describe(e))
            raise
        self.set_flow(f, 'pin-requested', new_fingerprint=leaf_facts['fingerprint'],
                      new_not_after=rfc3339(leaf_facts['not_after']), issuer_fp=inter['fingerprint'])
        self.deliver(f, 'pin', 'server-pin.add', flow_id, f['updated_at'], DELIVERY_RETRIES,
                     fingerprint_sha256=leaf_facts['fingerprint'], ca_bundle_pem=self.ca_bundle().decode('ascii'))
        return f

    def on_server_pin_added(self, msg):
        f = self.flow(msg['id'])
        if not f or f['type'] != 'server-cert' or f['state'] != 'pin-requested':
            return self.ignore(msg, 'no server rotation waits for this pin')
        new = self.flow_dir(f) / 'new'
        inter = self.intermediate()
        self.save_previous(f)
        files = {'server.crt': (new / 'server.crt').read_bytes(), 'server.key': (new / 'server.key').read_bytes(),
                 'hq-client-ca.pem': self.client_ca(add=[self.root_block()] + ([inter['block']] if inter else []))}
        self.set_flow(f, 'installing-server')
        try:
            self.tls_install(files)
            self.bounce()
        except Exception as e:
            return self._rollback_server(f, describe(e))
        self._verify(f, 'swap')

    def _rollback_server(self, f, reason):
        self.set_flow(f, 'restoring-server', reason=scrub(reason))
        try:
            self.restore_tls(self.previous(f), reason)
        except RotationError as e:
            self.set_flow(f, 'failed', reason=str(e))
            self.fail('server-cert', f['id'], str(e))
            raise
        self.set_flow(f, 'rolled-back', reason=scrub(reason))
        shutil.rmtree(self.flow_dir(f) / 'new', ignore_errors=True)
        self.fail('server-cert', f['id'], reason)
        self.send('server-cert.rolled-back', f['id'])
        self.reconcile_server_pin(f)

    def cleanup_id(self, f):
        return str(uuid.uuid5(uuid.UUID(f['id']), 'server-pin.rollback-cleanup'))

    def cleanup_flow(self, msg):
        return next((f for f in self.state['flows'].values()
                     if f['type'] == 'server-cert' and f['state'] == 'rolled-back'
                     and self.cleanup_id(f) == msg['id']), None)

    def reconcile_server_pin(self, f):
        if f.get('cleanup_result') or not f.get('old_fingerprint') or not f.get('new_fingerprint'):
            return
        _, live = self.server_chain()
        if not live or live['fingerprint'] != f['old_fingerprint'] or live['fingerprint'] == f['new_fingerprint']:
            return
        started = f.get('cleanup_started')
        if not started:
            started = f['cleanup_started'] = rfc3339(self.now())
            self.save_state()
        fid = self.cleanup_id(f)
        if not self.deliver(f, 'cleanup', 'server-pin.remove', fid, started, CLEANUP_RETRIES,
                            fingerprint_sha256=f['new_fingerprint']):
            if self.now() - parse_time(started) > dt.timedelta(hours=3):
                f['cleanup_result'] = 'unconfirmed'
                self.fail('server-cert', f['id'], 'rollback pin removal unconfirmed; verify trust pins on HQ')

    def on_server_pin_failed(self, msg):
        cleanup = self.cleanup_flow(msg)
        if cleanup:
            cleanup['cleanup_result'] = 'refused'
            return self.fail('server-cert', cleanup['id'], 'rollback pin not removed: %s' %
                             scrub(msg.get('reason') or 'no reason'))
        f = self.flow(msg['id'])
        if f and f['type'] == 'server-cert' and f['state'] == 'remove-requested':
            # e.g. LAST_PIN_REFUSED (Changes 8): the new certificate serves; HQ keeps the old pin.
            reason = 'HQ kept the old pin: %s' % scrub(msg.get('reason') or 'no reason')
            shutil.rmtree(self.flow_dir(f), ignore_errors=True)
            self.set_flow(f, 'done', reason=reason)
            return self.fail('server-cert', f['id'], reason)
        if not f or f['type'] != 'server-cert' or f['state'] != 'pin-requested':
            return self.ignore(msg, 'no server rotation waits for this pin')
        shutil.rmtree(self.flow_dir(f), ignore_errors=True)
        reason = 'HQ could not add the pin: %s' % scrub(msg.get('reason') or 'no reason')
        self.set_flow(f, 'failed', reason=reason)
        self.fail('server-cert', f['id'], reason)

    def on_server_pin_removed(self, msg):
        cleanup = self.cleanup_flow(msg)
        if cleanup:
            cleanup['cleanup_result'] = 'removed'
            self.save_state()
            return self.audit('rollback-pin-removed', id=cleanup['id'])
        f = self.flow(msg['id'])
        if not f or f['type'] != 'server-cert' or f['state'] != 'remove-requested':
            return self.ignore(msg, 'no pin removal is pending for this id')
        shutil.rmtree(self.flow_dir(f), ignore_errors=True)  # the old key goes with it
        self.set_flow(f, 'done')
        self.succeeded('server-cert', f['id'], 'old pin removed')

    # --- verification (flows 4 and 5) --------------------------------------------------------

    def deliver(self, f, slot, kind, message_id, started, schedule, **fields):
        attempts = f.get(slot + '_attempts', 0)
        if attempts >= len(schedule):
            return False
        if self.now() < parse_time(started) + dt.timedelta(seconds=schedule[attempts]):
            return True
        if not self.pending_out(message_id, kind):
            self.send(kind, message_id, **fields)
        f[slot + '_attempts'] = attempts + 1
        self.save_state()
        return True

    def _verify(self, f, phase):
        now = self.now()
        deadline = now + dt.timedelta(seconds=self.cfg.verify_timeout)
        ref = str(uuid.uuid5(uuid.UUID(f['id']), 'verify:' + phase))
        self.set_flow(f, 'verifying', phase=phase, verify_id=ref, verify_started=rfc3339(now),
                      verify_deadline=rfc3339(deadline), verify_attempts=0)
        self.resume_verification(f)

    def resume_verification(self, f):
        if self.now() >= parse_time(f['verify_deadline']):
            return self.finish_verify(f, None)
        self.deliver(f, 'verify', 'verify.request', f.get('verify_id', f['id']),
                     f.get('verify_started', f['updated_at']), DELIVERY_RETRIES, ref_type=f['type'])

    def on_verify(self, msg):
        f = next((candidate for candidate in self.state['flows'].values()
                  if candidate['state'] == 'verifying'
                  and candidate.get('verify_id', candidate['id']) == msg['id']), None)
        if not f:
            return self.ignore(msg, 'no verification is pending for this id')
        created = parse_time(msg['created_at'])
        if not parse_time(f.get('verify_started', f['updated_at'])) <= created <= parse_time(f['verify_deadline']):
            return self.ignore(msg, 'verification answer outside the current phase deadline')
        self.finish_verify(f, msg['type'] == 'verify.ok')

    def finish_verify(self, f, ok):
        why = 'verify.failed' if ok is False else 'no verify answer within %d s' % self.cfg.verify_timeout
        if f['type'] == 'server-cert':
            if ok:
                self.set_flow(f, 'swapped', swapped_at=rfc3339(self.now()), retire_at=rfc3339(self.now() + OVERLAP))
                shutil.rmtree(self.flow_dir(f) / 'new', ignore_errors=True)
                self.succeeded('server-cert', f['id'], 'swapped')
            else:
                self._rollback_server(f, why)
        elif f['type'] == 'ca-bundle':
            if ok and f['phase'] == 'add':
                self.promote(f)
            elif ok:
                for ext in ('key', 'pem'):
                    remove_file(self.ca_file('prev', ext))
                self.set_flow(f, 'done')
                self.succeeded('intermediate-ca', f['id'], 'old intermediate removed')
            else:
                self.rollback_ca(f, why)

    # --- flow 5 (intermediate CA rotation) ----------------------------------------------------

    def start_ca_rotation(self):
        nxt, cur = self.intermediate('next'), self.intermediate()
        if not nxt:
            raise RotationError('no next intermediate is staged: run init-intermediate --force with the root key first')
        if self.intermediate('prev'):
            raise RotationError('the previous intermediate is still in use: finish the last CA rotation first')
        flow_id = str(uuid.uuid4())
        self.new_flow(flow_id, 'ca-bundle', 'bundle-requested', next_fp=nxt['fingerprint'],
                      old_fp=cur['fingerprint'] if cur else None)
        self.send('ca-bundle.add', flow_id, ca_bundle_pem=self.ca_bundle().decode('ascii'))

    def on_ca_bundle_added(self, msg):
        f = self.flow(msg['id'])
        if not f or f['type'] != 'ca-bundle' or f['state'] != 'bundle-requested':
            return self.ignore(msg, 'no CA bundle change waits for this id')
        nxt = self.intermediate('next')
        if not nxt or nxt['fingerprint'] != f['next_fp']:
            self.set_flow(f, 'failed', reason='the staged next intermediate changed')
            return self.fail('intermediate-ca', f['id'], 'the staged next intermediate changed')
        self.install_ca_bundle(f, 'add', self.client_ca(add=[self.root_block(), nxt['block']]))

    def on_ca_bundle_failed(self, msg):
        f = self.flow(msg['id'])
        if not f or f['type'] != 'ca-bundle' or f['state'] not in ('bundle-requested', 'remove-requested'):
            return self.ignore(msg, 'no CA bundle change waits for this id')
        reason = 'HQ could not change the CA bundle: %s' % scrub(msg.get('reason') or 'no reason')
        self.set_flow(f, 'failed' if f['state'] == 'bundle-requested' else 'promoted', reason=reason)
        self.fail('intermediate-ca', f['id'], reason)

    def promote(self, f):
        """The next intermediate becomes the issuing one; the old one is kept as prev until
        nothing chains to it."""
        for ext in ('key', 'pem'):
            os.replace(str(self.ca_file('', ext)), str(self.ca_file('prev', ext)))
        for ext in ('key', 'pem'):
            os.replace(str(self.ca_file('next', ext)), str(self.ca_file('', ext)))
        self.set_flow(f, 'promoted', promoted_at=rfc3339(self.now()))
        self.audit('intermediate-promoted', fingerprint=f['next_fp'], previous=f.get('old_fp'))
        self.succeeded('intermediate-ca', f['id'], 'promoted')

    def ca_removal_ready(self, f):
        if self.now() < parse_time(f['promoted_at']) + OVERLAP or self.active('server-cert'):
            return False
        blocks, _ = self.server_chain()
        if len(blocks) < 2 or fingerprint(blocks[1]) != f['next_fp']:
            return False
        live = [c for c in self.state['flows'].values() if c['type'] == 'client-cert'
                and c['state'] in ('committed', 'retired', 'issued')]
        if live:
            latest = max(live, key=lambda c: c['created_at'])
            if latest.get('issuer_fp') == f.get('old_fp') and parse_time(latest['not_after']) > self.now():
                return False
        return True

    def on_ca_bundle_removed(self, msg):
        f = self.flow(msg['id'])
        if not f or f['type'] != 'ca-bundle' or f['state'] != 'remove-requested':
            return self.ignore(msg, 'no CA bundle removal is pending for this id')
        self.install_ca_bundle(f, 'remove', self.client_ca(drop=[f['old_fp']] if f.get('old_fp') else []))

    def install_ca_bundle(self, f, phase, data):
        self.save_previous(f, ('hq-client-ca.pem',))
        self.set_flow(f, 'installing-ca', phase=phase)
        try:
            self.tls_install({'hq-client-ca.pem': data})
            self.bounce()
        except Exception as e:
            return self.rollback_ca(f, describe(e))
        self._verify(f, phase)

    def rollback_ca(self, f, reason):
        self.set_flow(f, 'restoring-ca', reason=reason)
        try:
            self.restore_tls(self.previous(f), reason)
        except RotationError as e:
            self.set_flow(f, 'failed', reason=str(e))
            return self.fail('intermediate-ca', f['id'], str(e))
        self.set_flow(f, 'rolled-back', reason=reason, rolled_back_phase=f['phase'])
        if f['phase'] == 'add':
            shutil.rmtree(self.flow_dir(f), ignore_errors=True)
        self.fail('intermediate-ca', f['id'], reason)

    # --- scheduled work -----------------------------------------------------------------------

    def resume_flows(self):
        now = self.now()
        for f in sorted(self.state['flows'].values(), key=lambda x: x['created_at']):
            state, kind = f['state'], f['type']
            try:
                stale = now - parse_time(f['updated_at']) > RESPONSE_TIMEOUT
                if state == 'verifying':
                    self.resume_verification(f)
                elif state in ('installing-server', 'restoring-server'):
                    self._rollback_server(f, f.get('reason') if state == 'restoring-server' else 'interrupted server swap')
                elif state in ('installing-ca', 'restoring-ca'):
                    self.rollback_ca(f, f.get('reason') if state == 'restoring-ca' else 'interrupted CA bundle swap')
                elif state == 'rolled-back' and kind == 'server-cert':
                    self.reconcile_server_pin(f)
                elif state == 'pin-requested' and not stale:
                    self.deliver(f, 'pin', 'server-pin.add', f['id'], f['updated_at'], DELIVERY_RETRIES,
                                 fingerprint_sha256=f['new_fingerprint'],
                                 ca_bundle_pem=self.ca_bundle().decode('ascii'))
                elif state == 'committed' and now >= parse_time(f['retire_at']):
                    self.retire(f)
                elif state == 'aborting':
                    self.abort_flow(f, f.get('abort_reason') or 'abort', f.get('final') or 'aborted')
                elif state in ('issued', 'enrolled') and stale and not f.get('stale_reported'):
                    # HQ initiated this flow and aborts it itself on timeout (Changes 10): alert only.
                    f['stale_reported'] = True
                    self.fail(CREDENTIAL_OF_FLOW[kind], f['id'], 'HQ neither committed nor aborted within 7 days')
                elif state in ('pin-requested', 'bundle-requested', 'preparing') and stale:
                    # We initiated it: abort (Changes 10), withdrawing our request if HQ never picked it up.
                    for path in self.pending_out(f['id']):
                        remove_file(path)
                    shutil.rmtree(self.flow_dir(f), ignore_errors=True)
                    self.set_flow(f, 'expired')
                    self.fail(CREDENTIAL_OF_FLOW[kind], f['id'], 'HQ did not answer within 7 days')
                elif state == 'remove-requested' and stale:
                    # Re-ask only if HQ took the last request (an inactive HQ keeps it; Changes 9). The
                    # failure is visible until HQ confirms, which clears it.
                    self.fail(CREDENTIAL_OF_FLOW[kind], f['id'], 'HQ has not confirmed the removal')
                    self.set_flow(f, 'remove-requested')
                    if not self.pending_out(f['id']):
                        self._send_removal(f)
                elif kind == 'server-cert' and state == 'swapped' and now >= parse_time(f['retire_at']):
                    self.set_flow(f, 'remove-requested')
                    self._send_removal(f)
                elif kind == 'ca-bundle' and state == 'promoted' and not self.in_backoff('intermediate-ca') \
                        and self.ca_removal_ready(f):
                    self.set_flow(f, 'remove-requested')
                    self._send_removal(f)
            except Exception as e:
                self.fail(CREDENTIAL_OF_FLOW[kind], f['id'], describe(e))

    def _send_removal(self, f):
        if f['type'] == 'server-cert':
            if f.get('old_fingerprint'):
                self.send('server-pin.remove', f['id'], fingerprint_sha256=f['old_fingerprint'])
            else:
                self.set_flow(f, 'done')
        else:
            self.send('ca-bundle.remove', f['id'], fingerprint_sha256=f['old_fp'])  # the CA cert to drop (Changes 7)

    def initiate_due(self, force=None):
        started = []
        if force == 'ca' or (self.intermediate('next') and not self.active('ca-bundle')
                             and not self.in_backoff('intermediate-ca')):
            if self.active('ca-bundle'):
                raise RotationError('a CA rotation is already in progress')
            self.start_ca_rotation()
            started.append('ca')
        adding = any(f['state'] in ('bundle-requested', 'installing-ca', 'restoring-ca', 'verifying')
                     for f in self.active('ca-bundle'))
        if force == 'server-cert':
            if self.active('server-cert'):
                raise RotationError('a server certificate rotation is already in progress')
            self.start_server_rotation('manual')
            started.append('server-cert')
        elif not self.active('server-cert') and not adding and not self.in_backoff('server-cert'):
            reason = self.server_due()
            if reason:
                self.start_server_rotation(reason)
                started.append('server-cert')
        return started

    def prune(self):
        horizon = time.time() - PROCESSED_RETENTION.total_seconds()
        for sub in ('processed', 'rejected'):
            folder = self.cfg.inbox / sub
            if folder.is_dir():
                for path in folder.iterdir():
                    if path.is_file() and path.stat().st_mtime < horizon:
                        remove_file(path)
        seen = self.state.get('seen') or {}
        for key in [k for k, at in seen.items() if self.now() - parse_time(at) > PROCESSED_RETENTION]:
            del seen[key]
        old = [i for i, f in self.state['flows'].items() if f['state'] in TERMINAL
               and self.now() - parse_time(f['updated_at']) > PROCESSED_RETENTION]
        for flow_id in old:
            shutil.rmtree(self.cfg.state / 'flows' / flow_id, ignore_errors=True)
            del self.state['flows'][flow_id]
        if old:
            self.save_state()

    # --- status -------------------------------------------------------------------------------

    def _credential(self, name, key_id, not_after, next_due, due):
        days = None if not_after is None else int((not_after - self.now()).total_seconds() // 86400)
        kinds = [k for k, v in CREDENTIAL_OF_FLOW.items() if v == name]
        if name in self.state['failures']:
            state = 'FAILED'
        elif any(self.active(k) for k in kinds):
            state = 'ROTATING'
        elif due or (next_due is not None and next_due <= self.now()):
            state = 'DUE'
        else:
            state = 'OK'
        return {'name': name, 'key_id': key_id, 'not_after': rfc3339(not_after) if not_after else None,
                'days_left': days, 'next_rotation_due': rfc3339(next_due) if next_due else None, 'state': state}

    def _latest(self, kind, states):
        found = [f for f in self.state['flows'].values() if f['type'] == kind and f['state'] in states]
        return max(found, key=lambda f: f['created_at']) if found else None

    def status_document(self, problem=None):
        if self.state is None:
            self.load_state()
        creds, alerts = [], []
        blocks, facts = self.server_chain()
        if facts:
            creds.append(self._credential('server-cert', facts['fingerprint'], facts['not_after'],
                                          facts['not_after'] - ROTATE_BEFORE, bool(self.server_due())))
        else:
            creds.append(dict(self._credential('server-cert', None, None, None, True), state='FAILED'))
            alerts.append('server-cert: tls/server.crt is unreadable')
        inter = self.intermediate()
        if inter:
            na = cert_facts(inter['block'])['not_after']
            creds.append(self._credential('intermediate-ca', inter['fingerprint'], na, na - ROTATE_BEFORE, False))
            if na - self.now() <= ROTATE_BEFORE and not self.intermediate('next') and not self.active('ca-bundle'):
                alerts.append('intermediate-ca: create the next intermediate (init-intermediate --force, root key)')
        else:
            creds.append(dict(self._credential('intermediate-ca', None, None, None, True), state='FAILED'))
            alerts.append('intermediate-ca: not initialised (init-intermediate)')
        try:
            root = self.root_block()
            na = cert_facts(root)['not_after']
            creds.append(self._credential('root-ca', fingerprint(root), na, na - ROTATE_BEFORE, False))
        except RotationError:
            pass
        issued = ('issued', 'committed', 'retired')
        latest = self._latest('client-cert', issued)
        if latest:
            na = parse_time(latest['not_after'])
            creds.append(self._credential('client-cert', latest['new']['key_id'], na, na - ROTATE_BEFORE, False))
        for kind, period in (('hmac', HMAC_PERIOD), ('staff-key', STAFF_PERIOD)):
            latest = self._latest(kind, ('enrolled', 'committed', 'retired'))
            if latest:
                # No intrinsic expiry: not_after = last rotation + period + 90 days (Changes 11).
                na = parse_time(latest.get('committed_at') or latest['created_at']) + period + ROTATE_BEFORE
                creds.append(self._credential(kind, latest['new']['key_id'], na, na - ROTATE_BEFORE, False))
        try:
            policy = self.hooks.bridge_env().get('ADMIN_BRIDGE_POLICY_KEY_ID')
        except Exception:
            policy = None
        creds.append(self._credential('policy-key', policy, None, None, False))
        listed = {c['name'] for c in creds}
        for name in sorted(set(self.state['failures']) - listed):  # failed before any success
            creds.append(self._credential(name, None, None, None, False))
        for c in creds:
            b = band(c['days_left'])
            if b is not None:
                alerts.append('%s: %d days left (band %d)' % (c['name'], c['days_left'], b))
            if c['state'] == 'FAILED' and c['name'] in self.state['failures']:
                alerts.append('%s: FAILED: %s' % (c['name'], self.state['failures'][c['name']]['reason']))
        if problem:
            alerts.append('bridge-files: %s' % scrub(problem))
        for c in creds:
            c['last_rotation'] = self._last_rotation(c['name'])
        return {'v': PROTOCOL, 'side': 'cfmeet', 'agent': AGENT, 'checked_at': rfc3339(self.now()),
                'credentials': creds, 'last_rotation': self.state.get('last_rotation'), 'alerts': alerts}

    def _last_rotation(self, name):
        kinds = [k for k, v in CREDENTIAL_OF_FLOW.items() if v == name]
        found = [f for f in self.state['flows'].values() if f['type'] in kinds and f['state'] not in ('preparing',)]
        if not found:
            return None
        f = max(found, key=lambda x: x['updated_at'])
        failed = name in self.state['failures'] and self.state['failures'][name].get('flow') == f['id']
        key = (f.get('new') or {}).get('key_id') or f.get('new_fingerprint') or f.get('next_fp')
        return {'at': f['updated_at'], 'result': 'FAILED' if failed else
                ('OK' if f['state'] in TERMINAL else 'IN_PROGRESS'), 'key_id': key}

    def write_status(self, problem=None):
        doc = self.status_document(problem)
        # 0644, no secrets: HQ's cfmeet-admin reads it through a read-only bind mount (Changes 2).
        atomic_write(self.cfg.status_dir / 'cfmeet.json', json.dumps(doc, indent=1, sort_keys=True).encode(), 0o644)
        return doc

    # --- entry points -------------------------------------------------------------------------

    def run(self, dry_run=False, force=None):
        if dry_run:
            return self.dry_run()
        self.ensure_dirs()
        self.load_state()
        problem, started, handled = None, [], 0
        try:
            try:
                self.check_sealed()
            except RotationError as e:
                problem = str(e)
                self.audit('sealing-problem', reason=scrub(problem))
                if force:
                    raise
            if problem is None:
                handled += self.process_inbox()
                self.resume_flows()
                try:
                    started = self.initiate_due(force)
                except RotationError as e:
                    if force:
                        raise
                    self.audit('error', reason=str(e))
                handled += self.process_inbox()
            self.prune()
        finally:
            doc = self.write_status(problem)
        backup = None
        last = self.state.get('last_backup')
        if (self.cfg.ca / 'backup.key').is_file() and (self.changed or not last
                                                       or self.now() - parse_time(last) >= BACKUP_EVERY):
            try:
                backup = self.backup().name
            except RotationError as e:
                self.audit('backup-failed', reason=str(e))
        return {'handled': handled, 'started': started, 'alerts': doc['alerts'], 'backup': backup,
                'states': {c['name']: c['state'] for c in doc['credentials']}}

    def dry_run(self):
        problems = []
        for sub in SPOOL_DIRS:
            if not (self.cfg.spool / sub).is_dir():
                problems.append('spool directory %s is missing' % sub)
        inter = self.intermediate()
        if not inter:
            problems.append('the intermediate CA is not initialised')
        else:
            try:
                if public_of_key(inter['key']) != public_of_cert(inter['block']):
                    problems.append('intermediate.key does not match intermediate.pem')
                with self.workdir() as w:
                    write_new(w / 'root.pem', self.root_block())
                    if not openssl_ok('verify', '-CAfile', w / 'root.pem', input=inter['block']):
                        problems.append('the intermediate does not chain to root.pem')
            except RotationError as e:
                problems.append(str(e))
        try:
            self.check_sealed()
        except RotationError as e:
            problems.append(str(e))
        try:
            if self.hooks.bridge_env().get('ADMIN_BRIDGE_ENABLED') != 'true':
                problems.append('the bridge is not enabled for HQ')
        except Exception as e:
            problems.append('cannot inspect the bridge (%s)' % describe(e))
        if self.state is None:
            self.load_state()
        result = {'dryRun': True, 'problems': problems, 'inbox': len(list(self.cfg.inbox.glob('*.json')))
                  if self.cfg.inbox.is_dir() else 0, 'serverRotationDue': self.server_due() if inter else None}
        if problems:
            raise RotationError('dry run found problems: ' + '; '.join(problems))
        return result

    def rotate_now(self, kind):
        if kind not in ('server-cert', 'ca'):
            raise RotationError('--kind must be server-cert or ca')
        return self.run(force=kind)

    def init_intermediate(self, root_key, root_cert, force=False):
        ca = self.cfg.ca
        existing = self.intermediate()
        if existing and not force:
            raise RotationError('the intermediate CA already exists; --force creates the NEXT intermediate '
                                '(CA rotation, flow 5)')
        if self.ca_file('next', 'key').exists():
            raise RotationError('a next intermediate is already staged')
        root_key, root_cert = Path(root_key), Path(root_cert)
        roots = cert_blocks(root_cert.read_bytes()) if root_cert.is_file() else []
        if len(roots) != 1:
            raise RotationError('--root-cert must hold exactly one certificate')
        root = roots[0]
        if (ca / 'root.pem').is_file() and fingerprint(self.root_block()) != fingerprint(root):
            raise RotationError('--root-cert is not the root CA this host already uses')
        if not root_key.is_file() or public_of_key(root_key) != public_of_cert(root):
            raise RotationError('--root-key does not match --root-cert')
        if 'CA:TRUE' not in openssl('x509', '-noout', '-ext', 'basicConstraints', input=root).decode():
            raise RotationError('--root-cert is not a CA certificate')
        root_left = (cert_facts(root)['not_after'] - self.now()).days - 1
        if root_left < 400:
            raise RotationError('the root CA expires within 400 days: replace the root first')
        which = 'next' if existing else ''
        with self.workdir() as w:
            key = generate_key()
            subject = '/O=CosmicForge/OU=CF Meet/CN=CF Meet admin bridge issuing CA %s' % self.now().strftime('%Y-%m-%d')
            cert = sign(w, make_csr(w, key, subject), root_cert, root_key, min(INTERMEDIATE_DAYS, root_left), EXT_CA)
            write_new(w / 'root.pem', root)
            if not openssl_ok('verify', '-CAfile', w / 'root.pem', input=cert):
                raise RotationError('the new intermediate does not verify against the root')
        ca.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.cfg.strict:
            os.chmod(ca, 0o700)
        if not (ca / 'root.pem').is_file():
            atomic_write(ca / 'root.pem', root, self.mode(0o444))
        atomic_write(self.ca_file(which, 'key'), key, self.mode(0o400))
        atomic_write(self.ca_file(which, 'pem'), cert, self.mode(0o444))
        if not (ca / 'backup.key').is_file():
            atomic_write(ca / 'backup.key', base64.urlsafe_b64encode(secrets.token_bytes(32)) + b'\n', self.mode(0o400))
        facts = cert_facts(cert)
        summary = {'intermediate': which or 'active', 'fingerprint': facts['fingerprint'],
                   'not_after': rfc3339(facts['not_after']), 'root_fingerprint': fingerprint(root)}
        self.audit('intermediate-created', **summary)
        return summary

    # --- backup -------------------------------------------------------------------------------

    def _add_tree(self, tar, base, arc, exclude=()):
        if not base.is_dir():
            return
        for dirpath, dirnames, filenames in os.walk(base):
            rel = Path(dirpath).relative_to(base)
            dirnames[:] = sorted(d for d in dirnames if not (rel == Path('.') and d in exclude)
                                 and not os.path.islink(os.path.join(dirpath, d)))
            for name in sorted(filenames):
                if rel == Path('.') and name in exclude:
                    continue
                path = Path(dirpath) / name
                if path.is_symlink() or not path.is_file() or name.endswith('.tmp'):
                    continue
                data = path.read_bytes()
                info = tarfile.TarInfo((Path(arc) / rel / name).as_posix())
                info.size, info.mode, info.mtime = len(data), 0o600, int(path.stat().st_mtime)
                tar.addfile(info, io.BytesIO(data))

    def backup(self):
        key = self.cfg.ca / 'backup.key'
        if not key.is_file():
            raise RotationError('no backup key (init-intermediate creates /etc/cfmeet-bridge-ca/backup.key)')
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as tar:
            self._add_tree(tar, self.cfg.ca, 'ca', exclude=('backup.key',))
            self._add_tree(tar, self.cfg.state, 'state', exclude=('lock', 'tmp'))
            self._add_tree(tar, self.cfg.spool, 'spool', exclude=('secrets',))
        blob = encrypt(buf.getvalue(), key)
        self.cfg.backups.mkdir(parents=True, exist_ok=True, mode=0o700)
        name = '%s-%s.bak' % (AGENT, self.now().strftime('%Y%m%dT%H%M%SZ'))
        atomic_write(self.cfg.backups / name, blob, 0o600)
        for old in self.cfg.backups.glob(AGENT + '-*.bak'):
            m = re.search(r'-(\d{8}T\d{6}Z)\.bak$', old.name)
            if m and self.now() - dt.datetime.strptime(m.group(1), '%Y%m%dT%H%M%SZ').replace(
                    tzinfo=dt.timezone.utc) > BACKUP_RETENTION:
                remove_file(old)
        if self.state is None:
            self.load_state()
        self.state['last_backup'] = rfc3339(self.now())
        atomic_write(self.cfg.state / 'state.json', json.dumps(self.state, indent=1, sort_keys=True).encode(), 0o600)
        self.audit('backup', file=name, bytes=len(blob))
        return self.cfg.backups / name

    def restore(self, path, force=False):
        key = self.cfg.ca / 'backup.key'
        if not key.is_file():
            raise RotationError('restore needs the backup key at %s (from the offline copy)' % key)
        plain = decrypt(Path(path).read_bytes(), key)
        targets = {'ca': self.cfg.ca, 'state': self.cfg.state, 'spool': self.cfg.spool}
        with tarfile.open(fileobj=io.BytesIO(plain), mode='r:gz') as tar:
            members = tar.getmembers()
            for m in members:
                parts = Path(m.name).parts
                if not m.isfile() or Path(m.name).is_absolute() or '..' in parts or len(parts) < 2 \
                        or parts[0] not in targets or m.name.startswith('/'):
                    raise RotationError('the backup holds an unexpected entry')
            if self.intermediate() and not force:
                raise RotationError('refusing to overwrite the existing intermediate CA (use --force)')
            count = 0
            for m in members:
                parts = Path(m.name).parts
                target = targets[parts[0]].joinpath(*parts[1:])
                data = tar.extractfile(m).read()
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                mode = 0o400 if parts[0] == 'ca' and target.suffix == '.key' else 0o600
                if target.exists() and not self.cfg.strict:
                    os.chmod(target, 0o600)
                atomic_write(target, data, self.mode(mode))
                count += 1
        if self.cfg.strict:
            os.chmod(self.cfg.ca, 0o700)
        self.audit('restore', file=scrub(Path(path).name), files=count)
        return count


def _mac_key(key_path):
    return hashlib.sha256(b'cfmeet-bridge-backup-mac\0' + Path(key_path).read_bytes().strip()).digest()


def encrypt(plain, key_path):
    """openssl enc AES-256-CBC, PBKDF2 600000 / SHA-256 (enc has no AEAD mode), then an HMAC-SHA256 tag
    over header + ciphertext (encrypt-then-MAC) under a key derived from the same backup key; the
    construction HQ uses too (Changes 12)."""
    ct = openssl('enc', '-aes-256-cbc', '-pbkdf2', '-iter', '600000', '-md', 'sha256', '-salt',
                 '-pass', 'file:%s' % key_path, input=plain)
    tag = hmac_mod.new(_mac_key(key_path), BACKUP_MAGIC + ct, hashlib.sha256).hexdigest().encode()
    return BACKUP_MAGIC + tag + b'\n' + ct


def decrypt(blob, key_path):
    if not blob.startswith(BACKUP_MAGIC):
        raise RotationError('not a credential rotation backup')
    mac, _, ct = blob[len(BACKUP_MAGIC):].partition(b'\n')
    if not hmac_mod.compare_digest(mac, hmac_mod.new(_mac_key(key_path), BACKUP_MAGIC + ct,
                                                     hashlib.sha256).hexdigest().encode()):
        raise RotationError('the backup is damaged or was made with another backup key')
    return openssl('enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', '600000', '-md', 'sha256',
                   '-pass', 'file:%s' % key_path, input=ct)


def request_verification(cfg, ref_type, timeout=VERIFY_TIMEOUT, now=None, sleep=None):
    """Sends verify.request and waits for HQ's verify.ok / verify.failed (the caller holds
    agent_lock). Returns (id, True | False | None for no answer)."""
    agent = Agent(cfg, hooks=NoHooks(), now=now, sleep=sleep)
    agent.ensure_dirs()
    flow_id = str(uuid.uuid4())
    agent.send('verify.request', flow_id, ref_type=ref_type)
    result = agent.await_verify(flow_id, agent.now() + dt.timedelta(seconds=timeout))
    agent.audit('verification', id=flow_id, ref_type=ref_type,
                result={True: 'ok', False: 'failed', None: 'no answer'}[result])
    return flow_id, result


# --- CLI ------------------------------------------------------------------------------------------

def main(argv=None, env=None, hooks=None, cfg=None, now=None, sleep=None, out=None, err=None):
    out, err = out or sys.stdout, err or sys.stderr
    parser = argparse.ArgumentParser(prog=AGENT, description='CF Meet admin bridge credential rotation agent')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('run').add_argument('--dry-run', action='store_true')
    sub.add_parser('status')
    p_init = sub.add_parser('init-intermediate')
    p_init.add_argument('--root-key', required=True)
    p_init.add_argument('--root-cert', required=True)
    p_init.add_argument('--force', action='store_true')
    sub.add_parser('backup')
    p_restore = sub.add_parser('restore')
    p_restore.add_argument('--file', required=True)
    p_restore.add_argument('--force', action='store_true')
    sub.add_parser('rotate-now').add_argument('--kind', required=True, choices=('server-cert', 'ca'))
    args = parser.parse_args(argv)
    cfg = cfg or Config(env)
    agent = Agent(cfg, hooks=hooks, now=now, sleep=sleep)
    try:
        if args.command == 'status':
            result = agent.status_document()
        else:
            with agent_lock(cfg, wait=0 if args.command == 'run' else 60):
                if args.command == 'run':
                    result = agent.run(dry_run=args.dry_run)
                elif args.command == 'rotate-now':
                    result = agent.rotate_now(args.kind)
                elif args.command == 'init-intermediate':
                    result = agent.init_intermediate(args.root_key, args.root_cert, args.force)
                elif args.command == 'backup':
                    agent.load_state()
                    result = {'backup': agent.backup().name}
                else:
                    result = {'restored': agent.restore(args.file, args.force)}
    except Busy as e:
        print(json.dumps({'busy': str(e)}), file=out)
        return 0 if args.command == 'run' else 75
    except RotationError as e:
        print('%s: %s' % (AGENT, e), file=err)
        return 1
    except Exception as e:  # never print library messages: they may carry paths or values
        print('%s: unexpected %s' % (AGENT, type(e).__name__), file=err)
        return 1
    print(json.dumps({args.command: result}, sort_keys=True, default=str), file=out)
    return 0


if __name__ == '__main__':
    os.umask(0o077)
    sys.exit(main())
