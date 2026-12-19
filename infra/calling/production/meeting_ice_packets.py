"""Count media packets to/from the external acceptance runner, without exporting captures."""
import collections
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from contextlib import ExitStack

import production as p


PORTS = {3478, 5349, 7881, 7882}
ENDPOINTS = re.compile(r'\bIP6? (\S+) > (\S+):')


def packet_counts(lines, runner):
    counts = collections.Counter()
    for line in lines:
        match = ENDPOINTS.search(line)
        if not match:
            continue
        source, destination = (side.rpartition('.') for side in match.groups())
        if source[0] == runner and destination[2].isdecimal() and int(destination[2]) in PORTS:
            counts['towardSfu:' + destination[2]] += 1
        elif destination[0] == runner and source[2].isdecimal() and int(source[2]) in PORTS:
            counts['towardRunner:' + source[2]] += 1
    return counts


def collect():
    if not shutil.which('tcpdump') or not shutil.which('nsenter'):
        print(json.dumps({'available': False, 'reason': 'capture utility unavailable'}), flush=True)
        return
    runner = str(ipaddress.ip_address(os.environ['SSH_CLIENT'].split()[0]))
    pid = int(p.inspect('lk-server')['State']['Pid'])
    if pid <= 0:
        raise RuntimeError('LiveKit has no running network namespace')
    ports = ' or '.join('port %d' % port for port in sorted(PORTS))
    command = ['tcpdump', '-i', 'any', '-p', '-l', '-nn', '-q', '-s', '96', '-c', '3000',
               'host %s and (%s)' % (runner, ports)]
    with ExitStack() as stack:
        captures = {}
        for label, prefix in (('host', []), ('livekit', ['nsenter', '-t', str(pid), '-n', '--'])):
            output = stack.enter_context(tempfile.TemporaryFile(mode='w+'))
            # The capture children stop after 95 seconds even if the SSH session is lost.
            proc = subprocess.Popen(['timeout', '--signal=INT', '95', *prefix, *command],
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
            result[label] = packet_counts(output, runner)
        print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == '__main__':
    try:
        collect()
    except Exception as error:
        print(json.dumps({'available': False, 'errorClass': type(error).__name__}), flush=True)
