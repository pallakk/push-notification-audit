import json
import tempfile
import unittest
from pathlib import Path
from auditor.device import validate_package, AuditError
from auditor.events import Events, read_events
from auditor.run import summarize, load_config, heartbeat_problem

F = [{'event':'hook_ready'}]
N = [{'event':'listener_ready'}]

class DevicePipelineTests(unittest.TestCase):
    def test_no_events_inconclusive(self):
        self.assertEqual(summarize(F,N,[])['status'],'inconclusive_no_events')
    def test_notification_only_unknown(self):
        self.assertEqual(summarize(F,N+[{'event':'notification_posted'}],[])['status'],'notification_only_origin_unknown')
    def test_payload_marker(self):
        result=summarize(F+[{'event':'fcm_payload','marker_found':True}],N,[])
        self.assertEqual(result['status'],'fcm_observed')
        self.assertEqual(result['marker_matches'],1)
    def test_hook_failure_not_no_leak(self):
        self.assertEqual(summarize([],N,['attach failed'])['status'],'failed')
    def test_gap(self):
        self.assertEqual(summarize(F+[{'event':'coverage_gap'},{'event':'coverage_restored'}],N,[])['status'],'partial_coverage')
    def test_interrupted(self):
        self.assertEqual(summarize(F,N,[],True)['status'],'interrupted')
    def test_listener_gap(self):
        rows=[{'event':'listener_heartbeat','timestamp':'1970-01-01T00:00:00Z'},{'event':'listener_heartbeat','timestamp':'1970-01-01T00:00:20Z'}]
        self.assertIsNotNone(heartbeat_problem(rows,0,20))
    def test_listener_healthy(self):
        rows=[{'event':'listener_heartbeat','timestamp':f'1970-01-01T00:00:{x:02}Z'} for x in range(0,21,2)]
        self.assertIsNone(heartbeat_problem(rows,0,20))
    def test_jsonl(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'events.jsonl'
            events=Events(path,'run1','com.example.app'); events.emit('hook_ready',pid=7); events.close()
            self.assertEqual(read_events(path)[0]['pid'],7)
            self.assertEqual(read_events(path)[0]['run_id'],'run1')
    def test_package_validation(self):
        with self.assertRaises(AuditError): validate_package('com.x;echo hi')
    def test_config_validation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'scenario.json'
            p.write_text(json.dumps({'package':'com.example.app','scenario':'smoke','observe_seconds':0}))
            with self.assertRaises(AuditError): load_config(p)
            p.write_text(json.dumps({'package':'com.example.app','scenario':'smoke','observe_seconds':10}))
            self.assertEqual(load_config(p)['observe_seconds'],10)

if __name__=='__main__': unittest.main()
