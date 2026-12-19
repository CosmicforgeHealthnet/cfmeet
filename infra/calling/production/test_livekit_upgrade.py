import copy
import unittest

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
