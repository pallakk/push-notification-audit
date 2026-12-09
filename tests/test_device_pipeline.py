import json
import tempfile
import unittest
from pathlib import Path
from auditor.device import Device, validate_package, AuditError
from auditor.events import Events, read_events
from auditor.run import summarize, load_config, heartbeat_problem
from auditor.listener import device_notification_window, listener_active_at
from auditor.onboarding import notification_permission
from auditor.apk_preflight import inspect_apk, check_compatibility

F = [{'event':'hook_ready'}]
N = [{'event':'listener_ready'}]

class DevicePipelineTests(unittest.TestCase):
    def test_discovers_main_and_named_secondary_app_processes(self):
        device = Device("emulator-5556")
        device.shell = lambda *args, **kwargs: (
            "PID NAME\n100 com.example.app\n101 com.example.app:push\n"
            "102 com.example.application\n")
        self.assertEqual(device.pids("com.example.app"), [100, 101])
        self.assertEqual(device.pid("com.example.app"), 100)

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

    def test_listener_boundary_uses_latest_lifecycle_event(self):
        heartbeat = {'event': 'listener_heartbeat', 'timestamp': '1970-01-01T00:00:10.5Z'}
        disconnect = {'event': 'listener_disconnected'}
        self.assertTrue(listener_active_at([heartbeat], 10))
        self.assertFalse(listener_active_at([heartbeat], 20))
        self.assertFalse(listener_active_at([heartbeat, disconnect], 11))
        self.assertTrue(listener_active_at([disconnect, heartbeat], 11))

    def test_device_window_preserves_resolution_and_rejects_backwards_clock(self):
        self.assertEqual(device_notification_window(10, 10), {
            'start_epoch_inclusive': 10, 'end_epoch_exclusive': 11,
            'resolution_seconds': 1, 'clock_source': 'android_device_utc',
        })
        with self.assertRaisesRegex(AuditError, 'clock moved backwards'):
            device_notification_window(11, 10)

    def test_onboarding_permission_is_scoped_to_android_user_zero(self):
        output = ("  User 0: installed=true\n"
                  "    android.permission.POST_NOTIFICATIONS: granted=false\n"
                  "  User 10: installed=true\n"
                  "    android.permission.POST_NOTIFICATIONS: granted=true\n")
        self.assertIs(notification_permission(output), False)
        self.assertIsNone(notification_permission(output.split("  User 10:")[1]))

    def test_rejects_invalid_apk(self):
        with tempfile.TemporaryDirectory() as temp:
            apk = Path(temp) / 'generated.apk'
            apk.write_bytes(b'not a zip')
            with self.assertRaisesRegex(AuditError, 'Could not read APK'):
                inspect_apk(apk)

    def test_apk_compatibility_uses_actual_emulator_abis(self):
        manifest = ('com.example.test', 33, '34', {'arm64-v8a'})
        with self.assertRaisesRegex(AuditError, 'requires Android API 33'):
            check_compatibility(manifest, api=30)
        with self.assertRaisesRegex(AuditError, 'native ABIs'):
            check_compatibility(manifest, api=34, abis=['x86_64'])
        check_compatibility(manifest, api=34, abis=['x86_64', 'arm64-v8a'])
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
