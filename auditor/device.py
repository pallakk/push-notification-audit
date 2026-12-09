"""Preflight and explicit Android-emulator targeting (test devices only)."""
import argparse
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER = '/data/local/tmp/frida-server'
HOOK = ROOT / 'frida/build/firebase_agent.bundle.js'

class AuditError(RuntimeError):
    pass

def find_adb(explicit=None):
    if explicit:
        if Path(explicit).is_file():
            return str(explicit)
        resolved = shutil.which(explicit)
        if resolved:
            return resolved
        raise AuditError('Explicit ADB executable not found; verify the --adb path.')
    candidates = [shutil.which('adb')]
    for key in ('ANDROID_HOME', 'ANDROID_SDK_ROOT', 'LOCALAPPDATA'):
        value = os.environ.get(key)
        if value:
            base = Path(value) / 'Android/Sdk' if key == 'LOCALAPPDATA' else Path(value)
            candidates.append(str(base / 'platform-tools' / ('adb.exe' if os.name == 'nt' else 'adb')))
    for candidate in candidates:
        if candidate and (Path(candidate).is_file() or shutil.which(candidate)):
            return str(candidate)
    raise AuditError('ADB not found; pass --adb with the full executable path.')

class Device:
    serial_pattern = r'emulator-\d+'

    def __init__(self, serial, adb=None):
        if not re.fullmatch(self.serial_pattern, serial or ""):
            raise AuditError('Select a valid ADB serial for the requested device type.')
        self.serial = serial
        self.adb = find_adb(adb)

    def call(self, *args, check=True, timeout=15, input_bytes=None):
        command = [self.adb, '-s', self.serial, *args]
        try:
            p = subprocess.run(command, capture_output=True, input=input_bytes, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise AuditError(f'ADB command failed: {args[0]}: {e}') from e
        if check and p.returncode:
            raise AuditError(f'ADB {args[0]} failed: {p.stderr.decode(errors="replace").strip() or p.stdout.decode(errors="replace").strip()}')
        return p

    def text(self, *args, **kwargs):
        return self.call(*args, **kwargs).stdout.decode('utf-8', errors='replace').strip()

    def shell(self, command, **kwargs):
        return self.text('shell', command, **kwargs)

    def check_observation_connection(self):
        """Stop a measurement when the selected Android device disappears."""
        try:
            if self.text("get-state", timeout=5) == "device":
                return
        except AuditError as exc:
            raise AuditError("Selected Android device became unreachable during observation") from exc
        raise AuditError("Selected Android device disconnected during observation")

    def pid(self, package):
        """Return one process for compatibility; use pids() for all app processes."""
        processes = self.pids(package)
        return processes[0] if processes else None

    def pids(self, package):
        """Discover the app and its named secondary processes on this serial."""
        validate_package(package)
        listing = self.shell('ps -A -o PID,NAME', check=False, timeout=8)
        lines = listing.splitlines()
        header = lines[0].split() if lines else []
        pid_index = next((i for i, name in enumerate(header) if name.upper() == 'PID'), None)
        name_index = next((i for i, name in enumerate(header) if name.upper() in {'NAME', 'CMD'}), None)
        processes = set()
        if pid_index is not None and name_index is not None:
            for line in lines[1:]:
                columns = line.split()
                if max(pid_index, name_index) >= len(columns):
                    continue
                name = columns[name_index]
                if (name == package or name.startswith(package + ':')) and columns[pid_index].isdigit():
                    processes.add(int(columns[pid_index]))
        if not processes:
            fallback = self.shell(f'pidof {package}', check=False).split()
            processes.update(int(value) for value in fallback if value.isdigit())
        return sorted(processes)

    def launch(self, package):
        validate_package(package)
        out = self.shell(f'monkey -p {package} -c android.intent.category.LAUNCHER 1', timeout=30)
        if 'Events injected: 1' not in out:
            raise AuditError(f'Launcher failed for {package}: {out}')

    def preflight(self, package, server_file=None, start_server=False):
        validate_package(package)
        if self.text('get-state') != 'device':
            raise AuditError('Selected emulator is not online.')
        if self.shell('getprop sys.boot_completed') != '1':
            raise AuditError('Emulator has not finished booting.')
        api = self.shell('getprop ro.build.version.sdk')
        abi = self.shell('getprop ro.product.cpu.abi')
        abis = self.shell('getprop ro.product.cpu.abilist')
        if abi != 'x86_64' or api not in ('30', '34'):
            raise AuditError(f'Unvalidated system image: API {api}, ABI {abi}; use our API 30 or 34 x86_64 emulator.')
        if not self.shell('pm path com.google.android.gms', check=False).startswith('package:'):
            raise AuditError('Google Play services missing.')
        if not self.shell(f'pm path {package}', check=False).startswith('package:'):
            raise AuditError(f'Target not installed: {package}')
        package_info = self.shell(f'dumpsys package {package}')
        version = re.search(r'versionName=([^\r\n]+)', package_info)
        version_code = re.search(r'versionCode=(\d+)', package_info)
        if not HOOK.is_file():
            raise AuditError('Missing Frida bundle. Run npm ci and npm run build:frida.')
        import frida
        if self.shell('id -u') != '0':
            if not start_server:
                raise AuditError('ADB is not root; run adb root on the selected test emulator or use --start-server.')
            self.text('root', timeout=30)
            self.text('wait-for-device', timeout=45)
            if self.shell('id -u') != '0':
                raise AuditError('Root unavailable. Use a Google APIs (not Google Play Store) image.')
        if self.shell(f'test -x {SERVER} && echo present', check=False) != 'present':
            if not start_server or not server_file or not Path(server_file).is_file():
                raise AuditError('Frida server missing; provide --server with the verified decompressed x86_64 binary and --start-server.')
            self.text('push', str(server_file), SERVER, timeout=120)
            self.shell(f'chmod 755 {SERVER}')
        server_version = self.shell(f'{SERVER} --version', timeout=20)
        if server_version != frida.__version__:
            raise AuditError(f'Frida version mismatch: host {frida.__version__}, server {server_version}.')
        if not self.shell('pidof frida-server', check=False):
            if not start_server:
                raise AuditError('Frida server is not running. Use --start-server.')
            self.shell(f'({SERVER} > /data/local/tmp/frida-server.log 2>&1 < /dev/null &)', timeout=15)
            for _ in range(10):
                if self.shell('pidof frida-server', check=False):
                    break
                time.sleep(1)
            else:
                raise AuditError('Frida server did not start; inspect /data/local/tmp/frida-server.log.')
        fdevice = frida.get_device(self.serial, timeout=10)
        fdevice.enumerate_processes()
        return {'device': self.serial, 'device_type': 'emulator', 'root_mechanism': 'adb_root',
                'android_api': int(api), 'abi': abi, 'abis': abis.split(','),
                'android_version': self.shell('getprop ro.build.version.release'),
                'instrumentation_capabilities': ['sdk_process_attach', 'notification_listener'],
                'fingerprint': self.shell('getprop ro.build.fingerprint'), 'package': package,
                'app_version': version.group(1).strip() if version else None,
                'app_version_code': version_code.group(1) if version_code else None,
                'frida_version': server_version, 'root': True, 'google_play_services': True}

def validate_package(package):
    if not isinstance(package, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+', package):
        raise AuditError('Invalid Android package name.')

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--device', required=True)
    p.add_argument('--package', required=True)
    p.add_argument('--adb')
    p.add_argument('--server')
    p.add_argument('--start-server', action='store_true')
    a = p.parse_args()
    try:
        print(json.dumps(Device(a.device, a.adb).preflight(a.package, a.server, a.start_server), indent=2))
    except Exception as e:
        p.exit(1, f'[FAIL] {e}\n')

if __name__ == '__main__':
    main()
