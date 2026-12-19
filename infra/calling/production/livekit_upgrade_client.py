"""Run the public Meeting journey while the VPS holds a guarded candidate open."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from livekit_upgrade import EXTERNAL_READY


def run(host, source, release_sha, run_id, operation):
    if operation not in ('livekit-upgrade-external', 'livekit-upgrade-external-private'):
        raise ValueError('Unexpected external LiveKit operation')
    ssh = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
           '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=12', host]
    client = Path(__file__).with_name('meeting_acceptance_client.py')
    with tempfile.TemporaryDirectory(prefix='cfmeet-livekit-upgrade-') as directory:
        work = Path(directory)
        # If the controlled sign-in is throttled, resolve it before any provider change.
        with (work / 'context.private.json').open('w') as context:
            subprocess.run([*ssh, f"cd '{source}' && python3 meeting_acceptance.py '{run_id}' external-context"],
                           stdout=context, timeout=60, check=True)
        command = f"nohup python3 -u '{source}/production.py' '{operation}' '{release_sha}' '{run_id}'"
        with subprocess.Popen([*ssh, command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, bufsize=1) as rollout:
            try:
                for line in rollout.stdout:
                    print(line, end='', flush=True)
                    if line.strip() != EXTERNAL_READY:
                        continue
                    report = {'runId': run_id, 'checks': {}}
                    try:
                        with (work / 'execution.private.log').open('w') as log:
                            subprocess.run([sys.executable, client], stdout=log, stderr=subprocess.STDOUT,
                                           env={**os.environ, 'CFMEET_MEETING_RESULT': str(work)},
                                           timeout=175, check=True)
                        report = json.loads((work / 'report.json').read_text())
                    except (OSError, ValueError, subprocess.SubprocessError):
                        print('External production media client did not produce a readable report', flush=True)
                    rollout.stdin.write(json.dumps(report) + '\n')
                    rollout.stdin.close()
            finally:
                if not rollout.stdin.closed:
                    rollout.stdin.close()
            return rollout.wait()


if __name__ == '__main__':
    sys.exit(run(*sys.argv[1:]))
