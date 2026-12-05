"""CF Meet Partner Portal activations (ADR 0075, docs/decisions/0075-cf-meet-partner-portal.md).

Imported by coordinated_release.py (``cr``). Every Partner Portal feature ships default-off in
the Developer Platform and the API Gateway; a plain ``release`` changes nothing a partner can
see, and the five partner families are NOT on the api.cfmeet.com edge until
``activate-partner-portal`` is recorded (``PARTNER_EDGE``, added to the gateway snippet only by
that operation, removed first by its ``rollback``). Each operation goes through
``cr.apply_activation`` (journaled; any failed post-check restores every recreated container;
``rollback`` restores the latest entry).

* ``activate-partner-portal``: the partner pepper (32 random bytes, base64url, generated once on
  the VPS, owned by the Developer Platform user, 0400, mounted read-only into the API and the
  worker, never printed), the Notification Service's sealing key on the API and the worker (sign-in
  codes, invitations, alerts, digests and ticket replies are sealed to it), the
  ``developer-request-log.ingest`` grant (Developer Platform <- API Gateway), the four Developer
  Platform switches (partner accounts, insights, support tickets, platform status) and the
  gateway's partner accounts, request logs and client address (``x-real-ip``, 1 hop: host nginx
  overwrites X-Real-IP in every gateway location). The edge then routes the partner families;
  post-checks: Developer Platform and gateway ``/ready``, ``GET /v1/platform-status`` 200 from the
  gateway, ``POST /v1/partner-auth/email-codes`` with a malformed body 400 (routed, not 404),
  public smoke.
* ``activate-partner-decisions-via-hq`` (owner step, ``confirm=hq-decides-partners``): go-live and
  app review are decided only through HQ's two-person verification flow (admin bridge partners
  family and HQ commands recorded first); ``DEVELOPER_PLATFORM_DECISIONS_VIA_HQ_ONLY=true`` on the
  API and the worker (both parse the same feature flags).
* ``activate-partner-legacy-login-off`` (owner step, ``confirm=partner-memberships-moved``): the
  Meeting Service's developer session bridge is switched off (``DEVELOPER_SESSION_BRIDGE_ENABLED=
  false``): partners sign in only with Partner Portal accounts. Refused by ``verify`` if switched
  back on by hand while recorded.

Generated secrets are kept on the VPS (never deleted, never rotated over).
"""
import base64
import secrets
import urllib.error
import urllib.request

import platform_operations as po

PORTAL = 'activate-partner-portal'
DECISIONS = 'activate-partner-decisions-via-hq'
LEGACY_OFF = 'activate-partner-legacy-login-off'
OPERATIONS = (PORTAL, DECISIONS, LEGACY_OFF)

DECISIONS_CONFIRM = 'hq-decides-partners'
LEGACY_OFF_CONFIRM = 'partner-memberships-moved'

# Journal prerequisites (coordinated_release.run checks them before anything changes). Partner
# emails are Notification Service events relayed by the worker: the service's own email provider
# and the Developer Platform's publications (CF_NOTIFICATIONS_BASE_URL on API and worker) first.
REQUIRES = {
    PORTAL: ('activate-developer-platform', 'activate-gateway-routing', 'activate-notifications-email',
             'activate-developer-publications'),
    # HQ decides through the admin bridge: the partners family's grants and HQ commands (S6).
    DECISIONS: (PORTAL, 'activate-admin-bridge-partners', 'activate-admin-bridge-hq-commands'),
    LEGACY_OFF: (PORTAL,),
}

# The Developer Platform families of the route manifest that only activate-partner-portal puts
# on the api.cfmeet.com edge (the console additions under /v1/organizations ride on the existing
# GATEWAY_PREFIXES and stay 404 until the Developer Platform flags are on).
PARTNER_EDGE = ('/v1/partner-auth', '/v1/partner-account', '/v1/support-tickets', '/v1/platform-status',
                '/v1/changelog')
EDGE = {PORTAL: PARTNER_EDGE}

PEPPER = 'developer-platform-partner-pepper.key'
PEPPER_TARGET = '/run/secrets/partner-pepper.key'
PEPPER_VAR = 'DEVELOPER_PLATFORM_PARTNER_PEPPER_FILE'

CLIENT_IP_HEADER = 'x-real-ip'
TRUSTED_PROXY_HOPS = '1'

DEVELOPER = ('developer-platform', 'developer-platform-worker')

# (service, flag, operation that switches it on). Refused as anything but off (unset / false)
# until its operation is recorded (coordinated_release.safe_defaults).
PARTNER_FLAGS = tuple((name, flag, PORTAL) for flag in (
    'DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED', 'DEVELOPER_PLATFORM_INSIGHTS_ENABLED',
    'DEVELOPER_PLATFORM_SUPPORT_TICKETS_ENABLED', 'DEVELOPER_PLATFORM_PLATFORM_STATUS_ENABLED') for name in DEVELOPER) \
    + (('api-gateway', 'API_GATEWAY_PARTNER_ACCOUNTS_ENABLED', PORTAL),
       ('api-gateway', 'API_GATEWAY_REQUEST_LOGS_ENABLED', PORTAL)) \
    + tuple((name, 'DEVELOPER_PLATFORM_DECISIONS_VIA_HQ_ONLY', DECISIONS) for name in DEVELOPER)

# Exact non-boolean settings an operation owns: {(service, var): (operation, value)}; unset or
# empty until the operation is recorded, then also exactly `value`.
PARTNER_SETTINGS = dict(
    [((name, PEPPER_VAR), (PORTAL, PEPPER_TARGET)) for name in DEVELOPER]
    + [(('api-gateway', 'API_GATEWAY_CLIENT_IP_HEADER'), (PORTAL, CLIENT_IP_HEADER)),
       (('api-gateway', 'API_GATEWAY_TRUSTED_PROXY_HOPS'), (PORTAL, TRUSTED_PROXY_HOPS))])

LEGACY_BRIDGE_FLAG = 'DEVELOPER_SESSION_BRIDGE_ENABLED'

FLAGS = tuple(dict.fromkeys([flag for _, flag, _ in PARTNER_FLAGS] + [var for _, var in PARTNER_SETTINGS]))

GRANTS = (
    # ADR 0075 P4: the gateway's request-log batches for the Partner Portal.
    (PORTAL, 'developer-platform', 'api-gateway', ('developer-request-log.ingest',)),
)

# Anonymous probes through the edge (both are ANONYMOUS routes of the manifest).
STATUS_PROBE = ('GET', '/v1/platform-status')
EMAIL_CODES_PROBE = ('POST', '/v1/partner-auth/email-codes')
MALFORMED_BODY = b'{not json'


def flags_for(operation):
    """{service: {flag: 'true'}} of one operation, in PARTNER_FLAGS order."""
    out = {}
    for service, flag, op in PARTNER_FLAGS:
        if op == operation:
            out.setdefault(service, {})[flag] = 'true'
    return out


def safe_default_rules(done):
    """{service: {var: allowed values}}: off until the owning operation is recorded. Once
    activate-partner-legacy-login-off is recorded the Meeting Service's session bridge stays off."""
    rules = {}
    for service, flag, operation in PARTNER_FLAGS:
        rules.setdefault(service, {})[flag] = (None, '', 'false', 'true') if done(operation) else (None, '', 'false')
    for (service, var), (operation, value) in PARTNER_SETTINGS.items():
        rules.setdefault(service, {})[var] = (None, '', value) if done(operation) else (None, '')
    if done(LEGACY_OFF):
        rules.setdefault('meeting-service', {})[LEGACY_BRIDGE_FLAG] = (None, '', 'false')
    return rules


def edge_prefixes(done):
    """The partner prefixes on the edge (only once activate-partner-portal is recorded)."""
    return PARTNER_EDGE if done(PORTAL) else ()


def undo_edge(cr, entry):
    """Rollback: the partner prefixes leave the edge before the containers are restored."""
    remove = EDGE.get(entry['operation'], ())
    if not remove or not cr.GATEWAY_SNIPPET.exists():
        return
    keep = tuple(p for p in cr.edge_prefixes() if p not in remove)
    cr.GATEWAY_SNIPPET.write_text(cr.gateway_snippet(keep, docs=cr.done('activate-gateway-docs')))
    cr.p.reload_host_nginx()
    cr.emit('partnerEdgeRemoved', {'operation': entry['operation'], 'prefixes': list(remove)})


def require_confirm(operation, confirm, word):
    if word not in (confirm or '').split(','):
        raise RuntimeError('%s is an owner decision: confirm=%s' % (operation, word))


# --- activate-partner-portal ---------------------------------------------------------------------

def partner_pepper(cr):
    """Generated once (32 random bytes, base64url), owned by the Developer Platform user, 0400.
    Returns (path, generated). Never regenerated: every stored code digest is keyed by it."""
    path = cr.p.SECRETS / PEPPER
    generated = not path.exists() or not path.read_text().strip()
    text = cr.secret_file(path, lambda: base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=') + '\n',
                          uid=cr.SERVICES['developer-platform']['uid'], mode=0o400)
    if len(text) < 43:
        raise RuntimeError('The partner pepper file holds less than 32 bytes')
    return path, generated


def post_status(cr, path, body):
    """(status, headers) of an anonymous JSON POST through the public edge."""
    request = urllib.request.Request(cr.PUBLIC + path, data=body, method='POST',
                                     headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers)


def portal_checks(cr):
    """Both services ready; the partner families answer from the gateway; smoke unchanged."""
    checks = {}
    for name in ('developer-platform', 'api-gateway'):
        try:
            cr.health(name, attempts=5)
            checks['%s /ready' % name] = 'PASS'
        except RuntimeError:
            checks['%s /ready' % name] = 'FAIL'
    method, path = STATUS_PROBE
    status, gateway = po.served_by_gateway(cr, method, path)
    checks['anonymous %s %s answered by the gateway' % (method, path)] = \
        'PASS' if status == 200 and gateway else 'FAIL %d%s' % (status, '' if gateway else ' (not the gateway)')
    method, path = EMAIL_CODES_PROBE
    status, headers = post_status(cr, path, MALFORMED_BODY)
    gateway = 'x-correlation-id' in {k.lower() for k in headers}
    checks['malformed %s %s refused 400 (routed)' % (method, path)] = \
        'PASS' if status == 400 and gateway else 'FAIL %d%s' % (status, '' if gateway else ' (not the gateway)')
    checks.update(cr.public_smoke())
    return checks


def activate_portal(cr, sha, run_id, confirm):
    po.require_gateway_edge(cr)
    if cr.env_of('developer-platform').get('DEVELOPER_PLATFORM_GATEWAY_API_ENABLED') != 'true':
        raise RuntimeError('Run activate-developer-platform first')
    cr.require_publisher('developer-platform', DEVELOPER, 'activate-developer-publications')
    cr.has_signing_identity('api-gateway')
    if not cr.env_of('api-gateway').get('CF_DEVELOPER_PLATFORM_BASE_URL'):
        raise RuntimeError('The gateway has no Developer Platform upstream (activate-developer-platform)')
    po.refuse_collisions(cr, PARTNER_EDGE)
    public, sealing = cr.notification_sealing('developer-platform')
    for name in DEVELOPER:
        current = cr.env_of(name).get('CF_NOTIFICATIONS_SEALING_KEY')
        if current and current != public:
            raise RuntimeError('%s holds another sealing key than the Notification Service\'s' % name)
    pepper, generated = partner_pepper(cr)
    cr.emit('partnerPepper', {'path': PEPPER_TARGET, 'bytes': 32, 'generated': generated})
    flags = flags_for(PORTAL)
    mount = {'mounts': [(pepper, PEPPER_TARGET)]}
    changes = list(sealing) + [
        (name, dict(flags[name], **{PEPPER_VAR: PEPPER_TARGET, 'CF_NOTIFICATIONS_SEALING_KEY': public}), mount)
        for name in DEVELOPER]
    changes.append(('api-gateway', dict(flags['api-gateway'], API_GATEWAY_CLIENT_IP_HEADER=CLIENT_IP_HEADER,
                                        API_GATEWAY_TRUSTED_PROXY_HOPS=TRUSTED_PROXY_HOPS)))

    old = cr.GATEWAY_SNIPPET.read_text()
    cr.p.write_private(cr.WORK / 'partner-portal' / run_id / 'snippet.before', old)

    def restore_edge():
        if cr.GATEWAY_SNIPPET.read_text() != old:
            cr.GATEWAY_SNIPPET.write_text(old)
            cr.p.reload_host_nginx()

    def post():
        po.write_edge(cr, PARTNER_EDGE)
        cr.p.reload_host_nginx()  # nginx -t first
        checks = portal_checks(cr)
        cr.emit('partnerPortalEdge', checks)
        if any(v != 'PASS' for v in checks.values()):
            raise RuntimeError('The Partner Portal checks failed')

    try:
        # Every gateway location overwrites X-Real-IP before the gateway trusts that header.
        cr.GATEWAY_SNIPPET.write_text(cr.gateway_snippet(cr.edge_prefixes(), docs=cr.done('activate-gateway-docs')))
        cr.p.reload_host_nginx()
        cr.apply_activation(PORTAL, sha, run_id, changes, post=post)
    except Exception:
        restore_edge()
        raise


# --- owner steps ---------------------------------------------------------------------------------

def activate_decisions(cr, sha, run_id, confirm):
    """Go-live and app review only through HQ (admin bridge, two-person); operator-console
    decisions answer 422 afterwards."""
    require_confirm(DECISIONS, confirm, DECISIONS_CONFIRM)
    if cr.env_of('admin-bridge').get('ADMIN_BRIDGE_WRITES_ENABLED') != 'true':
        raise RuntimeError('HQ commands are off on the admin bridge (activate-admin-bridge-hq-commands)')
    flags = flags_for(DECISIONS)
    cr.apply_activation(DECISIONS, sha, run_id, [(name, flags[name]) for name in DEVELOPER])


def activate_legacy_login_off(cr, sha, run_id, confirm):
    """The Meeting Service stops verifying CF Meet sessions for the Developer Platform: every
    partner signs in with a Partner Portal account (memberships moved, owner-confirmed)."""
    require_confirm(LEGACY_OFF, confirm, LEGACY_OFF_CONFIRM)
    if cr.env_of('developer-platform').get('DEVELOPER_PLATFORM_PARTNER_ACCOUNTS_ENABLED') != 'true':
        raise RuntimeError('Partner accounts are off on the Developer Platform (activate-partner-portal)')

    def post():
        checks = cr.public_smoke()
        cr.emit('partnerLegacyLoginOff', checks)
        if any(v != 'PASS' for v in checks.values()):
            raise RuntimeError('Public smoke failed after switching the developer session bridge off')

    cr.apply_activation(LEGACY_OFF, sha, run_id, [('meeting-service', {LEGACY_BRIDGE_FLAG: 'false'})], post=post)


ACTIVATIONS = {
    PORTAL: activate_portal,
    DECISIONS: activate_decisions,
    LEGACY_OFF: activate_legacy_login_off,
}
