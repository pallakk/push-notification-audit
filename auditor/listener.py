"""Configure and verify the independent, package-filtered test notification listener."""
import argparse
import json
import shlex
import time
import uuid
from datetime import datetime
from pathlib import Path
from .device import Device, AuditError, validate_package

APP = 'com.sfgg.notificationaudit'
COMPONENT = APP + '/.AuditNotificationListener'
HEARTBEAT_GRACE_SECONDS = 8


def device_notification_window(start, end):
    """Describe the device UTC seconds sampled at the observation boundaries."""
    if end < start:
        raise AuditError("Device clock moved backwards during observation")
    return {
        "start_epoch_inclusive": start,
        "end_epoch_exclusive": end + 1,
        "resolution_seconds": 1,
        "clock_source": "android_device_utc",
    }


def listener_active_at(rows, device_epoch):
    """Require a recent ready/heartbeat event after any reported disconnect."""
    for row in reversed(rows):
        event = row.get("event")
        if event == "listener_disconnected":
            return False
        if event in ("listener_ready", "listener_heartbeat"):
            try:
                timestamp = datetime.fromisoformat(row["timestamp"])
                if timestamp.tzinfo is None:
                    return False
                age = device_epoch - timestamp.timestamp()
            except (KeyError, TypeError, ValueError, OverflowError):
                return False
            # adb date +%s reports whole seconds, unlike the listener's UTC clock.
            return -1 <= age <= HEARTBEAT_GRACE_SECONDS
    return False

class Listener:
    def __init__(self, device, run_id, package):
        self.device = device
        self.run_id = run_id
        self.package = package
        validate_package(package)
        if not all(c.isalnum() or c in '-_' for c in run_id) or not 1 <= len(run_id) <= 100:
            raise AuditError('Invalid run ID')
        self.remote = f'files/audit_{run_id}.jsonl'

    def configure(self, active):
        payload = json.dumps({'run_id': self.run_id, 'package': self.package, 'active': active, 'expires_ms': int(time.time()*1000) + 45*60*1000})
        cmd = 'mkdir -p files && printf %s ' + shlex.quote(payload) + ' > files/audit_config.tmp && mv files/audit_config.tmp files/audit_config.json'
        self.device.shell(f'run-as {APP} sh -c {shlex.quote(cmd)}')

    def read(self):
        proc = self.device.call('exec-out', 'run-as', APP, 'cat', self.remote, check=False)
        if proc.returncode:
            if b'No such file' in proc.stderr or b'No such file' in proc.stdout:
                return []
            raise AuditError('Could not read listener file; install debug APK and check run-as.')
        rows = []
        for line in proc.stdout.decode('utf-8').splitlines():
            try: rows.append(json.loads(line))
            except json.JSONDecodeError: continue  # may read while last line is being appended
        return rows

    def start(self):
        if not self.device.shell(f'pm path {APP}', check=False).startswith('package:'):
            raise AuditError('Notification listener not installed.')
        self.configure(True)
        end = time.monotonic() + 15
        while time.monotonic() < end:
            rows = self.read()
            if any(r.get('event') == 'listener_ready' for r in rows):
                return
            time.sleep(.5)
        raise AuditError('Listener not ready; grant Notification Access to the debug app.')

    def stop(self, output):
        try:
            self.configure(False)
            time.sleep(.25)
        finally:
            self.export(output)

    def export(self, output):
        """Keep a local snapshot in case the emulator becomes unreachable."""
        p = self.device.call('exec-out', 'run-as', APP, 'cat', self.remote)
        if output.exists() and output.stat().st_size > len(p.stdout):
            raise AuditError("Listener returned fewer bytes than the previous snapshot; retained the previous evidence")
        temporary = output.with_suffix(".jsonl.tmp")
        temporary.write_bytes(p.stdout)
        temporary.replace(output)


def main():
    p = argparse.ArgumentParser(description='Validate listener with a synthetic shell notification (not FCM).')
    p.add_argument('--device', required=True)
    p.add_argument('--adb')
    a = p.parse_args()
    device = Device(a.device, a.adb)
    run = 'smoke_' + uuid.uuid4().hex[:12]
    listener = Listener(device, run, 'com.android.shell')
    path = Path('runs') / run
    path.mkdir(parents=True, exist_ok=False)
    marker = 'AUDIT_SMOKE_' + uuid.uuid4().hex[:10]
    try:
        listener.start()
        prefix = 'su 2000 ' if device.shell('id -u').strip() == '0' else ''
        device.shell(f'{prefix}cmd notification post -t AUDIT_TEST {run} {marker}')
        end = time.monotonic() + 10
        while time.monotonic() < end:
            if any(r.get('event') == 'notification_posted' and marker in str(r.get('text')) for r in listener.read()):
                print('[PASS] Independent notification listener captured synthetic shell notification.')
                break
            time.sleep(.5)
        else:
            raise AuditError('Synthetic notification not observed; inspect notification access and shell notification settings.')
    finally:
        listener.stop(path / 'notifications.jsonl')
        print(f'[INFO] Local evidence: {path}')

if __name__ == '__main__':
    main()
