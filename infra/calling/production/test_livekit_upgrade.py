import copy
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

import livekit_upgrade as upgrade
from test_meeting_recording_media import configuration, container


class UpgradePlan(unittest.TestCase):
    def test_only_the_image_and_rollout_label_change(self):
        old = container()
        config, reference, _ = upgrade.media.plan(configuration(), old)
        old['HostConfig'] = reference['HostConfig']
        old['Config']['ExposedPorts'] = reference['ExposedPorts']
        frozen = copy.deepcopy((config, old))
        target = 'sha256:' + '1' * 64

        payload = upgrade.plan(config, old, target, '12345')

        self.assertEqual((config, old), frozen)
        self.assertEqual(payload, {**reference, 'Image': target,
                                  'Labels': {**reference['Labels'], upgrade.LABEL: '12345'}})

    def test_upgrade_refuses_to_change_media_bindings_at_the_same_time(self):
        with self.assertRaisesRegex(RuntimeError, 'already deployed UDP mux'):
            upgrade.plan(configuration(), container(), 'sha256:' + '1' * 64, '12345')

    def test_upgrade_refuses_a_mutable_image_and_an_invalid_run(self):
        with self.assertRaisesRegex(ValueError, 'immutable image'):
            upgrade.plan(configuration(), container(), 'livekit/livekit-server:latest', '12345')
        with self.assertRaisesRegex(ValueError, 'run ID'):
            upgrade.plan(configuration(), container(), 'sha256:' + '1' * 64, 'unsafe')

    def test_candidate_trial_preserves_public_address_keys_and_ports(self):
        before = configuration()
        before['rtc']['use_external_ip'] = True
        expected = copy.deepcopy(before)
        expected['rtc']['advertise_internal_ip'] = True
        self.assertEqual(upgrade.private_candidate_config(before), expected)
        self.assertNotIn('advertise_internal_ip', before['rtc'])
        with self.assertRaisesRegex(RuntimeError, 'public-only candidate configuration'):
            upgrade.private_candidate_config(expected)

    def test_restore_refuses_unrelated_configuration_before_stopping_anything(self):
        with patch.object(upgrade.webhook, 'CONFIG') as config, patch.object(upgrade.p, 'run') as command:
            config.is_symlink.return_value = False
            config.read_bytes.return_value = b'drifted'
            old, candidate = Mock(), Mock()
            old.read_bytes.return_value = b'old'
            candidate.read_bytes.return_value = b'new'
            with self.assertRaisesRegex(RuntimeError, 'changed outside the rollout'):
                upgrade.restore('previous', '12345', 'image', (old, candidate))
            command.assert_not_called()


class ExternalUpgradeEvidence(unittest.TestCase):
    def setUp(self):
        self.report = {'runId': '12345', 'checks': dict.fromkeys(upgrade.EXTERNAL_CHECKS, 'PASS')}

    def test_requires_full_evidence_for_the_current_run(self):
        self.assertEqual(upgrade.external_report('12345', self.report)['verdict'], 'PASS')
        with self.assertRaisesRegex(RuntimeError, 'did not match'):
            upgrade.external_report('12346', self.report)
        del self.report['checks']['livekit: decoded audio, camera and screen frames guest to host']
        with self.assertRaisesRegex(RuntimeError, 'omitted required evidence'):
            upgrade.external_report('12345', self.report)

    def test_failed_external_check_prevents_acceptance_even_with_pass_verdict(self):
        self.report['verdict'] = 'PASS'
        self.report['checks']['cleanup: conference ended'] = 'FAIL'
        with redirect_stdout(StringIO()) as evidence, self.assertRaisesRegex(RuntimeError, 'verification failed'):
            upgrade.external_report('12345', self.report)
        self.assertIn('"verdict": "FAIL"', evidence.getvalue())

    def test_external_runner_disconnect_and_timeout_prevent_retention(self):
        for ready, message in ((True, 'missing or oversized'), (False, 'timed out')):
            with self.subTest(ready=ready), patch('sys.stdin') as source, \
                    patch.object(upgrade.select, 'select', return_value=([source] if ready else [], [], [])), \
                    patch.object(upgrade.os, 'read', return_value=b''), \
                    redirect_stdout(StringIO()), self.assertRaisesRegex(RuntimeError, message):
                upgrade.external_acceptance('12345')

    @unittest.skipUnless(os.name == 'posix', 'the production receipt pipe runs on Linux')
    def test_receipt_crosses_a_real_process_pipe(self):
        command = [sys.executable, '-c', 'import livekit_upgrade; livekit_upgrade.external_acceptance("12345")']
        result = subprocess.run(command, input=json.dumps(self.report) + '\n', capture_output=True,
                                cwd=Path(__file__).parent, text=True, timeout=5, check=True)
        ready, receipt = result.stdout.splitlines()
        self.assertEqual(ready, upgrade.EXTERNAL_READY)
        self.assertEqual(json.loads(receipt)['verdict'], 'PASS')
