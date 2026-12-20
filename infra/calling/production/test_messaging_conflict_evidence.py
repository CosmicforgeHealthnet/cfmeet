import unittest
from datetime import datetime, timezone

from messaging_conflict_evidence import access_summary


class RecentRelayConflicts(unittest.TestCase):
    def test_only_recent_post_conflicts_and_static_route_segments_are_exported(self):
        prefix = '192.0.2.1 - - [20/Dec/2026:18:24:11 +0000] "'
        route = '/api/v2/messaging/relay/v1/conversations/private-id/mls/commits?key=private'
        lines = [
            f'{prefix}POST {route} HTTP/2.0" 409 37',
            f'{prefix}GET {route} HTTP/2.0" 409 37',
            f'{prefix}POST {route} HTTP/2.0" 200 37',
            f'{prefix.replace("20/Dec", "19/Dec")}POST {route} HTTP/2.0" 409 37',
        ]
        since = datetime(2026, 12, 20, tzinfo=timezone.utc)
        self.assertEqual(access_summary(lines, since), {'conversations/{value}/mls/commits': 1})
