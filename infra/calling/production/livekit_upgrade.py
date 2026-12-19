"""Upgrade the existing shared SFU in place, retaining its exact previous container."""
import json
import os
import re
import select
import sys
import time

import livekit_webhook as webhook
import meeting_acceptance
import meeting_recording_media as media
import production as p


VERSION = 'v1.14.1'
IMAGE = 'livekit/livekit-server@sha256:d5156d09b1053fd51a11d4cb568031185813044ea6a93a19363705fa270b1b3c'
LABEL = 'cfmeet.media.upgrade-run'
EXTERNAL_READY = 'LIVEKIT_UPGRADE_EXTERNAL_MEDIA_READY'
EXTERNAL_CHECKS = {
    'livekit: host sees both same-name guests with their own participantId',
    'livekit: decoded audio, camera and screen frames host to guest',
    'livekit: decoded audio, camera and screen frames guest to host',
    'credential: refreshing an active session preserves participant and media identities',
    'credential: another guest cannot refresh this session',
    'credential: refresh requires authentication',
    'reconnect: host maps the new media identity to the same participant',
    'cleanup: conference ended',
    'cleanup: meeting space archived',
}


def external_report(run_id, report):
    checks = report.get('checks')
    if report.get('runId') != run_id or not isinstance(checks, dict):
        raise RuntimeError('External media report did not match this rollout')
    result = meeting_acceptance.public_report(report)
    if result['verdict'] != 'PASS':
        print(json.dumps(result), flush=True)
        raise RuntimeError('External production media verification failed')
    if not EXTERNAL_CHECKS.issubset(checks):
        raise RuntimeError('External media report omitted required evidence for this rollout')
    return result


def external_acceptance(run_id):
    print(EXTERNAL_READY, flush=True)
    deadline = time.monotonic() + 210
    maximum = 64 * 1024
    receipt = bytearray()
    while not receipt.endswith(b'\n'):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([sys.stdin], [], [], remaining)[0]:
            raise RuntimeError('External production media verification timed out')
        chunk = os.read(sys.stdin.fileno(), min(4096, maximum - len(receipt)))
        if not chunk:
            raise RuntimeError('External production media report was missing or oversized')
        receipt.extend(chunk)
    try:
        report = external_report(run_id, json.loads(receipt))
    except (AttributeError, TypeError, ValueError):
        raise RuntimeError('External production media report was malformed') from None
    print(json.dumps(report), flush=True)


def plan(config, container, target_image, run_id):
    if not re.fullmatch(r'[0-9]{1,20}', run_id):
        raise ValueError('Invalid LiveKit upgrade run ID')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', target_image):
        raise ValueError('LiveKit upgrade requires an immutable image')
    _, replacement, needs_media_change = media.plan(config, container)
    if needs_media_change:
        raise RuntimeError('LiveKit upgrade requires the already deployed UDP mux')
    replacement['Image'] = target_image
    replacement['Labels'] = {**(replacement.get('Labels') or {}), LABEL: run_id}
    return replacement


def require_idle():
    media.idle()  # Includes Egress.
    # Recent LiveKit versions exclude hidden participants from the room count.
    key, secret = webhook.calling_key()
    for room in p.current_rooms():
        name = room['name']
        participants = p.lk_request('RoomService/ListParticipants', {'room': name}, key, secret,
                                    {'roomAdmin': True, 'room': name}).get('participants', [])
        if any(participant.get('state') not in ('DISCONNECTED', 3) for participant in participants):
            raise RuntimeError('LiveKit has a negotiating or active participant; retry when idle')


def restore(previous, run_id, image):
    names = p.run('docker', 'ps', '-a', '--format', '{{.Names}}').splitlines()
    if media.NAME in names:
        current = p.inspect(media.NAME)
        if current['Image'] != image or (current['Config'].get('Labels') or {}).get(LABEL) != run_id:
            raise RuntimeError('Unknown LiveKit container; retained the rollback image')
        p.run('docker', 'stop', '--time', '20', media.NAME)
        p.run('docker', 'rm', media.NAME)
    p.run('docker', 'rename', previous, media.NAME)
    p.run('docker', 'start', media.NAME)
    media.wait_ready(True)
    print('LIVEKIT_UPGRADE_ROLLBACK: previous container and configuration verified', flush=True)


def rollback():
    current = p.inspect(media.NAME)
    run_id = (current['Config'].get('Labels') or {}).get(LABEL, '')
    if not re.fullmatch(r'[0-9]{1,20}', run_id):
        raise RuntimeError('Running LiveKit was not installed by this upgrade operation')
    previous = media.NAME + '-upgrade-rollback-' + run_id
    if p.inspect(previous)['State']['Running']:
        raise RuntimeError('Rollback container unexpectedly running')
    require_idle()
    restore(previous, run_id, current['Image'])


def upgrade(run_id, acceptance=meeting_acceptance.run):
    import yaml

    if webhook.CONFIG.is_symlink():
        raise RuntimeError('Unknown LiveKit configuration path')
    original = webhook.CONFIG.read_bytes()
    config = yaml.safe_load(original) or {}
    old = p.inspect(media.NAME)
    media.known_identity(config, old)
    p.run('docker', 'pull', IMAGE)
    candidate = json.loads(p.run('docker', 'image', 'inspect', IMAGE))[0]
    if (candidate['Config'].get('Labels') or {}).get('org.opencontainers.image.version') != VERSION:
        raise RuntimeError('LiveKit image version does not match the reviewed release')
    if old['Image'] == candidate['Id']:
        raise RuntimeError('Reviewed LiveKit image is already running')
    replacement = plan(config, old, candidate['Id'], run_id)
    previous = media.NAME + '-upgrade-rollback-' + run_id
    if previous in p.run('docker', 'ps', '-a', '--format', '{{.Names}}').splitlines():
        raise RuntimeError('Rollback container already exists for this run')
    if webhook.CONFIG.read_bytes() != original:
        raise RuntimeError('LiveKit configuration changed during upgrade preparation')
    require_idle()
    p.run('docker', 'rename', media.NAME, previous)
    media_api_ready = False
    try:
        p.run('docker', 'stop', '--time', '25', previous)
        p.docker_api('POST', '/containers/create?name=' + media.NAME, replacement)
        p.docker_api('POST', '/containers/' + media.NAME + '/start')
        for _ in range(30):
            try:
                p.current_rooms()
                media_api_ready = True
                break
            except (RuntimeError, OSError):
                time.sleep(2)
        if not media_api_ready:
            raise RuntimeError('Replacement LiveKit did not start its media API')
        media.wait_ready(True)
        # Verify the existing endpoint and auth, actual decoded media and credential lifecycle.
        acceptance(run_id)
        if not webhook.prove_delivery():
            raise RuntimeError('Calling provider event delivery did not verify')
        if webhook.CONFIG.read_bytes() != original:
            raise RuntimeError('LiveKit configuration changed during upgrade')
    except (Exception, SystemExit):
        # The controlled acceptance removes its own rooms. Preserve any other live traffic.
        if p.inspect(previous)['State']['Running']:
            p.run('docker', 'rename', previous, media.NAME)
            raise
        names = p.run('docker', 'ps', '--format', '{{.Names}}').splitlines()
        if media_api_ready and media.NAME in names:
            deadline = time.monotonic() + 30
            while True:
                try:
                    require_idle()
                    break
                except RuntimeError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError('Automatic rollback deferred; could not confirm LiveKit idle') from None
                    time.sleep(2)
        restore(previous, run_id, candidate['Id'])
        raise
    print(json.dumps({'livekitUpgrade': {'version': VERSION, 'image': IMAGE, 'imageId': candidate['Id'],
                                         'meetingFrames': 'PASS', 'callingWebhook': 'PASS'}}), flush=True)
