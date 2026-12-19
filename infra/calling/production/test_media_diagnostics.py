import unittest
import uuid
import media_diagnostics as d

SECRET_JWT='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzZXNzaW9uIn0.c2lnbmF0dXJlLXZhbHVlLXNlY3JldA'


class Redaction(unittest.TestCase):
    def test_scoped_recording_egress_exports_status_and_error_classes_only(self):
        recording = uuid.uuid4()
        item = {'status': 'EGRESS_FAILED', 'error': 'S3 upload returned forbidden: ' + SECRET_JWT,
                'file_results': [{'filename': 'private-staging/' + recording.hex + '.ogg'}]}
        self.assertEqual(d.recording_egress(item, recording),
                         {'status': 'EGRESS_FAILED', 'errorClasses': ['storage', 'auth'], 'otherError': False})
        self.assertIsNone(d.recording_egress(item, uuid.uuid4()))

    def assertClean(self,text):
        for fragment in (SECRET_JWT,'access_token','203.0.113.7','9f1b2c3d-1111-4222-8333-444455556666',
                         'PA_abcDEF123','wss://','s3cr3t-value-that-is-long-enough'):
            self.assertNotIn(fragment,text)

    def test_sdk_line_with_signed_url_and_addresses(self):
        line=('2026-11-05 08:14:06,123 INFO livekit connecting to wss://api.cfmeet.com/v1/calling/media/rtc?access_token='
              +SECRET_JWT+' from 203.0.113.7:51234 participant PA_abcDEF123 session 9f1b2c3d-1111-4222-8333-444455556666')
        out=d.template(line);self.assertClean(out)
        self.assertTrue(out.startswith('INFO livekit connecting to <url>'),out)

    def test_zap_console_line_drops_structured_fields(self):
        line=('2026-11-05T08:14:07.000000001Z 2026-11-05T08:14:07.001Z\tINFO\tlivekit\trtc/participant.go:412\tparticipant closing'
              '\t{"room":"call-9f1b2c3d-1111-4222-8333-444455556666","participant":"PA_abcDEF123","reason":"JOIN_TIMEOUT","ip":"203.0.113.7"}')
        out=d.template(line);self.assertClean(out)
        self.assertEqual(out,'INFO livekit participant closing')

    def test_json_tracing_line(self):
        line='2026-11-05T08:14:08Z {"level":"WARN","target":"calling::media","fields":{"message":"media gateway could not reach the media server","token":"'+SECRET_JWT+'"}}'
        out=d.template(line);self.assertClean(out)
        self.assertEqual(out,'WARN calling::media media gateway could not reach the media server')

    def test_nginx_error_drops_client_and_request(self):
        line=('2026/11/05 08:14:09 [error] 812#812: *4411 upstream timed out (110: Connection timed out) while reading response header '
              'from upstream, client: 203.0.113.7, server: api.cfmeet.com, request: "GET /v1/calling/media/rtc?access_token='+SECRET_JWT+' HTTP/1.1"')
        out=d.template(line);self.assertClean(out)
        self.assertEqual(out,'[error] upstream timed out (<n>: Connection timed out) while reading response header from upstream')

    def test_key_value_secrets_and_long_tokens(self):
        out=d.redact('password=s3cr3t-value-that-is-long-enough secret: abc bearer xyz '+'A'*40)
        self.assertClean(out);self.assertNotIn('abc',out);self.assertNotIn('xyz',out);self.assertNotIn('A'*30,out)

    def test_stamp_parses_supported_formats(self):
        for line in ('2026-11-05T08:14:06.123456789Z x','2026/11/05 08:14:06 [warn] x','2026-11-05 08:14:06,123 INFO x'):
            when,_=d.stamp(line)
            self.assertEqual((when.hour,when.minute,when.second),(8,14,6),line)

    def test_windows_are_well_formed_and_cover_all_failed_releases(self):
        failed={'41972828392','41974711025','41975667093','41977529784','41980193898','41981794294','41992435685'}
        self.assertTrue(failed<= {w[0] for w in d.WINDOWS})
        self.assertTrue(any(w[1]=='787bb9a' and w[2]=='FAIL' for w in d.WINDOWS))
        for run,image,outcome,start,end,_ in d.WINDOWS:
            self.assertLess(start,end);self.assertIn(outcome,('PASS','FAIL'))


    def test_only_enum_like_livekit_fields_are_exported(self):
        line=('2026-11-05T08:14:07Z\tINFO\tlivekit\trtc/participant.go:1\tparticipant active\t{"connectionType":"tcp",'
              '"room":"call-9f1b2c3d-1111-4222-8333-444455556666","participant":"PA_abcDEF123","remote":"203.0.113.7:51234","reason":"a b"}')
        self.assertEqual(d.safe_fields(line),{'connectionType':'tcp','reason':'<v>'})
        self.assertEqual(d.safe_fields('no json here'),{})


    def test_timeline_fields_drop_identifiers_and_addresses(self):
        fields={'room':'cfc-1','pID':'PA_x','participant':'cfmid_ab12','reason':'JOIN_TIMEOUT','connectionType':'tcp',
                'remote':'203.0.113.7:5','reconnect':False,'durationMs':15012,'clientInfo':{'os':'linux'},'sid':'abc123def',
                'address':'203.0.113.7','port':50123}
        self.assertEqual(d.timeline_fields(fields),{'reason':'JOIN_TIMEOUT','connectionType':'tcp','reconnect':False,'durationMs':15012})

    def test_scoped_conference_logs_emit_only_fixed_labels_and_transport_fields(self):
        room = '9f1b2c3d-1111-4222-8333-444455556666'
        log = ('2026-12-19T13:00:00Z INFO participant closing token=' + SECRET_JWT
               + ' {"room":"' + room + '","reason":"JOIN_TIMEOUT","remote":"203.0.113.7"}')
        result = d.conference_log_events([log.replace(room, 'different-room'), log], (room,))
        self.assertEqual(result, [{'at': '2026-12-19T13:00:00Z', 'kind': 'PARTICIPANT_CLOSING',
                                   'connection': {'reason': 'JOIN_TIMEOUT'}}])
        self.assertClean(str(result))

    def test_only_exact_conference_credential_posts_are_counted(self):
        room = '9f1b2c3d-1111-4222-8333-444455556666'
        request = '203.0.113.7 - "POST /api/v2/conferences/' + room + '/media-credential'
        lines = [request + '?token=' + SECRET_JWT + ' HTTP/1.1" 404 99',
                 request + ' HTTP/2.0" 200 138',
                 request.replace(room, 'different-room') + ' HTTP/2.0" 401 1',
                 request + '/other HTTP/2.0" 403 1']
        self.assertEqual(d.credential_requests(lines, room), {'404': 1, '200': 1})

    def test_conference_sql_only_accepts_a_uuid(self):
        sql = d.conference_snapshot_sql('9f1b2c3d-1111-4222-8333-444455556666')
        self.assertIn('BEGIN READ ONLY', sql)
        with self.assertRaises(ValueError):
            d.conference_snapshot_sql("'; SELECT 1;--")


if __name__=='__main__':
    unittest.main()
