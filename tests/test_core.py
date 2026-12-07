import json
import os
from pathlib import Path
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

from app.core import Store, now, iso, normalize_sysmon, normalize_wazuh
from app.service import dispatch, APIError


def xml(event_id=1, command='powershell.exe -enc VwByAGkAdABlAA==', record=1, image='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'):
    return '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
    <Provider Name="Microsoft-Windows-Sysmon"/><EventID>{}</EventID><EventRecordID>{}</EventRecordID>
    <TimeCreated SystemTime="{}"/><Computer>LAB-WIN01</Computer></System><EventData>
    <Data Name="User">LAB\\analyst</Data><Data Name="Image">{}</Data><Data Name="CommandLine">{}</Data>
    <Data Name="DestinationIp">203.0.113.99</Data><Data Name="TargetFilename">A:\\SentinelOpsLab\\canary.txt</Data>
    </EventData></Event>'''.format(event_id, record, now().isoformat(), image, command)


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=str(Path(__file__).resolve().parents[1] / '.runtime' / 'temp'))
        self.db = str(Path(self.tmp.name) / 'test.db')
        self.s = Store(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def event(self, **kw):
        return self.s.ingest(dict({'host': 'LAB', 'account': 'analyst', 'kind': 'login_failed', 'source': 'simulation'}, **kw))

    def test_threshold_and_suppression(self):
        for _ in range(4):
            self.assertEqual(self.event()['alerts_created'], 0)
        self.assertEqual(self.event()['alerts_created'], 1)
        self.assertEqual(self.event()['alerts_created'], 0)

    def test_correlation_isolates_host_account_and_source(self):
        for _ in range(4):
            self.event()
        for change in ({'host': 'OTHER'}, {'account': 'OTHER'}, {'source': 'replay'}):
            self.assertEqual(self.event(**change)['alerts_created'], 0)

    def test_event_time_window(self):
        for _ in range(4):
            self.event(ts=(now() - timedelta(minutes=6)).isoformat())
        self.assertEqual(self.event()['alerts_created'], 0)

    def test_suppression_expires(self):
        for _ in range(5):
            self.event(ts=(now() - timedelta(minutes=6)).isoformat())
        for _ in range(5):
            self.event()
        self.assertEqual(self.s.overview()['total_alerts'], 2)

    def test_out_of_order_policy(self):
        # Streaming correlation sees only earlier event timestamps at arrival.
        self.event()
        for _ in range(4):
            self.event(ts=(now() - timedelta(minutes=1)).isoformat())
        self.assertEqual(self.s.overview()['total_alerts'], 0)

    def test_dedup(self):
        a = self.event(external_id='one', kind='file_change')
        b = self.event(external_id='one', kind='file_change')
        self.assertEqual(a['event_id'], b['event_id'])
        self.assertTrue(b['duplicate'])
        self.assertEqual(self.s.overview()['total_alerts'], 1)

    def test_concurrent_threshold(self):
        with ThreadPoolExecutor(max_workers=5) as pool:
            list(pool.map(lambda _: self.event(), range(10)))
        self.assertEqual(self.s.overview()['events'], 10)
        self.assertEqual(self.s.overview()['total_alerts'], 1)

    def test_encoded_powershell(self):
        e = normalize_sysmon(xml())
        self.assertEqual(e['source'], 'replay')
        self.assertEqual(self.s.ingest(e)['alerts_created'], 1)
        self.assertEqual(self.s.case(1)['technique'], 'T1059.001')

    def test_benign_powershell_no_alert(self):
        self.assertEqual(self.s.ingest(normalize_sysmon(xml(command='powershell.exe -NoProfile Get-Date')))['alerts_created'], 0)

    def test_other_program_encoded_argument_no_alert(self):
        self.assertEqual(self.s.ingest(normalize_sysmon(xml(image='tool.exe')))['alerts_created'], 0)

    def test_invalid_xml(self):
        for value in ('<broken', '<!DOCTYPE x><x/>', '<x/>', xml(event_id=99)):
            with self.assertRaises(ValueError):
                normalize_sysmon(value)

    def test_wrong_provider(self):
        with self.assertRaises(ValueError):
            normalize_sysmon(xml().replace('Microsoft-Windows-Sysmon', 'Other'))

    def test_file_event(self):
        self.assertEqual(self.s.ingest(normalize_sysmon(xml(event_id=11)))['alerts_created'], 1)

    def test_ip_indicator_and_evidence(self):
        self.s.add_indicator('ip', '203.0.113.99', 'TEST ONLY', 'Documentation IP', (now()+timedelta(days=1)).isoformat())
        self.assertEqual(self.s.ingest(normalize_sysmon(xml(event_id=3)))['alerts_created'], 1)
        h = json.loads(self.s.case(1)['history'][0]['details'])
        self.assertEqual(h['indicator_matches'][0]['provider'], 'TEST ONLY')

    def test_expired_indicator_not_used(self):
        self.s.add_indicator('domain', 'test.example', 'TEST', '', (now()+timedelta(days=1)).isoformat())
        with self.s.connect() as c:
            c.execute('UPDATE indicators SET expires=?', ((now()-timedelta(days=1)).isoformat(),))
        self.assertEqual(self.event(kind='network_connect', payload={'destination_hostname': 'test.example'})['alerts_created'], 0)

    def test_domain_and_hash_matching(self):
        for kind, value, field in [('domain', 'test.example', 'destination_hostname'), ('sha256', 'a'*64, 'sha256')]:
            self.s.add_indicator(kind, value, 'TEST', '', (now()+timedelta(days=1)).isoformat())
            self.assertEqual(self.event(kind='network_connect', payload={field: value.upper()})['alerts_created'], 1)

    def test_invalid_indicators(self):
        for kind, val in [('ip', '999.1.1.1'), ('sha256', 'abcd'), ('domain', 'not a domain'), ('url', 'https://example.com')]:
            with self.assertRaises(ValueError):
                self.s.add_indicator(kind, val, 'TEST', '', (now()+timedelta(days=1)).isoformat())
        with self.assertRaises(ValueError):
            self.s.add_indicator('ip', '203.0.113.1', 'TEST', '', (now()-timedelta(days=1)).isoformat())

    def test_case_audit_and_resolution(self):
        self.event(kind='privilege_change')
        self.s.update_case(1, 'Investigating', 'Maahir', 'Review source evidence')
        with self.assertRaises(ValueError):
            self.s.update_case(1, 'Resolved')
        c = self.s.update_case(1, 'Resolved', 'Maahir', 'Validated simulation', 'Expected lab activity')
        self.assertEqual(len(c['history']), 3)
        self.assertEqual(c['owner'], 'Maahir')
        self.assertEqual(c['event']['source'], 'simulation')

    def test_missing_case(self):
        with self.assertRaises(KeyError):
            self.s.case(999)

    def test_aggregate_not_limited_to_recent_cases(self):
        for _ in range(205):
            self.event(kind='file_change')
        d = self.s.overview()
        self.assertEqual(len(d['alerts']), 200)
        self.assertEqual(d['total_alerts'], 205)
        self.assertEqual(d['status_counts']['Open'], 205)

    def test_persistence(self):
        self.event(kind='file_change')
        self.assertEqual(Store(self.db).overview()['total_alerts'], 1)

    def test_wazuh_normalization_and_threshold(self):
        raw = {'id': '1', 'timestamp': now().isoformat(), 'agent': {'name': 'WIN'}, 'rule': {'level': 12, 'description': 'Fixture rule', 'mitre': {'id': ['T1059']}}}
        self.assertEqual(self.s.ingest(normalize_wazuh(raw))['alerts_created'], 1)
        raw['id'], raw['rule']['level'] = '2', 3
        self.assertEqual(self.s.ingest(normalize_wazuh(raw))['alerts_created'], 0)
        self.assertEqual(self.s.case(1)['severity'], 'High')

    def test_invalid_timestamp_and_input(self):
        for kw in ({'ts': '2026-01-01'}, {'ts': (now()+timedelta(hours=1)).isoformat()}, {'host': ''}, {'kind': 'bad'}, {'payload': []}):
            with self.assertRaises(ValueError):
                self.event(**kw)

    def test_native_timestamp_formats_on_python38(self):
        self.assertEqual(iso('2026-01-01T12:00:00.1234567Z'), '2026-01-01T12:00:00.123456+00:00')
        self.assertEqual(iso('2026-01-01T12:00:00.12+0000'), '2026-01-01T12:00:00.120000+00:00')


class APITests(unittest.TestCase):
    # unittest only: exercises the exact router used by both transports.
    def setUp(self):
        EngineTests.setUp(self)
        self.env = patch.dict(os.environ, {'SENTINEL_DB': self.db, 'SENTINEL_API_TOKEN': 'test-secret-'+'x'*32})
        self.env.start()
        self.headers = {'host': '127.0.0.1:8000', 'authorization': 'Bearer '+os.environ['SENTINEL_API_TOKEN']}

    def tearDown(self):
        self.env.stop()
        EngineTests.tearDown(self)

    def req(self, method, path, body=None, headers=None):
        status, kind, payload = dispatch(method, path, headers or self.headers, json.dumps(body).encode() if body is not None else b'')
        return json.loads(payload) if kind == 'application/json' else payload

    def test_api_workflow(self):
        self.req('POST', '/api/demo', {})
        d = self.req('GET', '/api/overview')
        self.assertEqual(d['events'], 9)
        self.assertEqual(d['total_alerts'], 4)
        aid = d['alerts'][0]['id']
        self.req('PATCH', '/api/alerts/'+str(aid), {'status': 'Resolved', 'resolution': 'Expected simulation'})
        self.assertEqual(self.req('GET', '/api/alerts/'+str(aid)+'/export')['status'], 'Resolved')

    def test_authentication(self):
        with self.assertRaises(APIError) as e:
            self.req('GET', '/api/overview', headers={'host': 'localhost'})
        self.assertEqual(e.exception.status, 401)

    def test_host_and_origin(self):
        for h in ({**self.headers, 'host': 'evil.example'}, {**self.headers, 'origin': 'http://evil.example'}):
            with self.assertRaises(APIError):
                self.req('POST', '/api/demo', {}, h)

    def test_no_live_source_spoof_on_generic_endpoint(self):
        with self.assertRaises(APIError):
            self.req('POST', '/api/events', {'host': 'LAB', 'account': 'x', 'kind': 'file_change', 'source': 'sysmon'})

    def test_malformed_input(self):
        for d in ([], {'kind': 'invalid'}, {'host': 'x', 'account': 'x', 'kind': 'invalid'}):
            with self.assertRaises(APIError):
                self.req('POST', '/api/events', d)

    def test_integration_replay_default(self):
        self.req('POST', '/api/integrations/sysmon', {'xml': xml()})
        self.assertEqual(self.req('GET', '/api/events')[0]['source'], 'replay')

    def test_payload_limit(self):
        with self.assertRaises(APIError) as e:
            dispatch('POST', '/api/events', self.headers, b' ' * 512001)
        self.assertEqual(e.exception.status, 413)


if __name__ == '__main__':
    unittest.main()
