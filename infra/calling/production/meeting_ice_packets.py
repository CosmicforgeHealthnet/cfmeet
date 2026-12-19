"""Count media packets to/from the external acceptance runner, without exporting captures."""
import collections
import ipaddress
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time
from contextlib import ExitStack

import production as p


PORTS = {3478, 5349, 7881, 7882}
STUN_METHODS = {1: 'binding', 3: 'allocate', 4: 'refresh', 8: 'permission', 9: 'channel-bind'}
STUN_CLASSES = {0: 'request', 1: 'indication', 2: 'success', 3: 'error'}


def stun_fields(packet):
    """Return fixed method, class and numeric error only; never export attributes or transaction IDs."""
    if len(packet) < 20 or packet[0] & 0xc0 or packet[4:8] != b'\x21\x12\xa4\x42':
        return None
    header = int.from_bytes(packet[:2], 'big')
    method = (header & 0xf) | ((header & 0xe0) >> 1) | ((header & 0x3e00) >> 2)
    kind = (header >> 4 & 1) | (header >> 7 & 2)
    error = None
    offset = 20
    while kind == 3 and offset + 4 <= len(packet):
        attribute, size = struct.unpack_from('!HH', packet, offset)
        if attribute == 9 and size >= 4 and len(packet) >= offset + 8:
            error = (packet[offset + 6] & 7) * 100 + packet[offset + 7]
            break
        offset += 4 + ((size + 3) & ~3)
    return STUN_METHODS.get(method, 'other'), STUN_CLASSES[kind], error, packet[8:20]


def capture_summary(file, runner, public):
    """Summarize IPv4 media packets in private pcap data from tcpdump."""
    header = file.read(24)
    if len(header) != 24:
        return {}
    byte_order = '<' if header[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    link_type = struct.unpack_from(byte_order + 'I', header, 20)[0] & 0xffff
    ip_offset = {1: 14, 113: 16, 276: 20}.get(link_type)
    if ip_offset is None:
        return {'unsupportedLinkType': link_type}
    counts = collections.Counter()
    requests, responses = set(), set()
    while packet_header := file.read(16):
        if len(packet_header) != 16:
            break
        size = struct.unpack_from(byte_order + 'I', packet_header, 8)[0]
        packet = file.read(size)
        ip = packet[ip_offset:]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] not in (6, 17):
            continue
        transport = ip[(ip[0] & 15) * 4:]
        if len(transport) < 8:
            continue
        source, dest = map(str, (ipaddress.ip_address(ip[12:16]), ipaddress.ip_address(ip[16:20])))
        source_port, dest_port = struct.unpack_from('!HH', transport)
        if source == runner and dest_port in PORTS:
            direction, port = 'towardSfu', dest_port
        elif dest == runner and source_port in PORTS:
            direction, port = 'towardRunner', source_port
        else:
            continue
        label = f'{direction}:{port}'
        counts[label] += 1
        if direction == 'towardRunner' and source != public:
            counts[label + ':nonPublicSource'] += 1
        if ip[9] == 6:
            if len(transport) < 20:
                continue
            payload = transport[(transport[12] >> 4) * 4:]
            if not payload:
                continue
            counts[label + ':tcpPayload'] += 1
            payload = payload[2:]  # ICE TCP frames start with a two-byte length.
        else:
            payload = transport[8:]
        stun = stun_fields(payload)
        if stun:
            method, kind, error, transaction = stun
            counts[f'{label}:{method}:{kind}' + (f':{error}' if error else '')] += 1
            if kind == 'request':
                requests.add((port, method, transaction))
            elif kind in ('success', 'error'):
                responses.add((port, method, transaction))
        elif len(payload) >= 13 and payload[0] in (20, 21, 22, 23) and payload[1] == 0xfe:
            counts[f'{label}:dtls:{payload[0]}'] += 1
    matched = collections.Counter(f'{port}:{method}' for port, method, _ in requests & responses)
    unique_requests = collections.Counter(f'{port}:{method}' for port, method, _ in requests)
    return {'counts': counts, 'matchedStunTransactions': matched, 'uniqueStunRequests': unique_requests}


def collect():
    if not shutil.which('tcpdump') or not shutil.which('nsenter'):
        print(json.dumps({'available': False, 'reason': 'capture utility unavailable'}), flush=True)
        return
    runner = str(ipaddress.ip_address(os.environ['SSH_CLIENT'].split()[0]))
    pid = int(p.inspect('lk-server')['State']['Pid'])
    if pid <= 0:
        raise RuntimeError('LiveKit has no running network namespace')
    ports = ' or '.join('port %d' % port for port in sorted(PORTS))
    import socket
    public = socket.gethostbyname('api.cfmeet.com')
    route = json.loads(p.run('ip', '-j', 'route', 'get', runner))
    interface = route[0]['dev']
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,15}', interface):
        raise RuntimeError('Unexpected packet capture interface')
    command = ['tcpdump', '-p', '-nn', '-U', '-w', '-', '-s', '128', '-c', '3000',
               'host %s and (%s)' % (runner, ports)]
    with ExitStack() as stack:
        captures = {}
        for label, prefix, device in (('host', [], interface),
                                      ('livekit', ['nsenter', '-t', str(pid), '-n', '--'], 'any')):
            output = stack.enter_context(tempfile.TemporaryFile(mode='w+b'))
            # The capture children stop after 95 seconds even if the SSH session is lost.
            proc = subprocess.Popen(['timeout', '--signal=INT', '95', *prefix, *command[:1], '-i', device, *command[1:]],
                                    stdout=output, stderr=subprocess.DEVNULL)
            captures[label] = (proc, output)
        time.sleep(1)
        ready = all(proc.poll() is None for proc, _ in captures.values())
        if ready:
            print('MEDIA_PACKET_COUNTERS_READY', flush=True)
        for proc, _ in captures.values():
            if not ready and proc.poll() is None:
                proc.send_signal(signal.SIGINT)
            proc.wait(timeout=100)
        result = {'available': ready}
        for label, (proc, output) in captures.items():
            if proc.returncode not in (0, 124) or not ready:
                continue
            output.seek(0)
            result[label] = capture_summary(output, runner, public)
        print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == '__main__':
    try:
        collect()
    except Exception as error:
        print(json.dumps({'available': False, 'errorClass': type(error).__name__}), flush=True)
