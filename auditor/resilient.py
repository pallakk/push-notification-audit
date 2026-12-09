"""Resilient polling-based Frida collection. Early process delivery is not guaranteed."""
import json
import threading
import time
from .device import HOOK

PREFIX = '[FRIDA FCM SDK] '
BUNDLE_PREFIX = '[FRIDA FCM BUNDLE] '

class Collector:
    def __init__(self, device, package, marker, events, *, hook_timeout=20):
        self.device = device
        self.package = package
        self.marker = marker
        self.events = events
        self.hook_timeout = hook_timeout
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.hook_pid = None
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=35)
        return self.thread is None or not self.thread.is_alive()

    def _run(self):
        import frida
        source = HOOK.read_text(encoding='utf-8')
        gap_open = False
        def gap(reason):
            nonlocal gap_open
            if not gap_open:
                self.events.emit('coverage_gap', reason=str(reason))
                gap_open = True
        while not self.stop.is_set():
            session = None
            script = None
            detached = threading.Event()
            hook_failed = threading.Event()
            detach_reason = []
            try:
                pid = self.device.pid(self.package)
                if pid is None:
                    gap('target main process not running')
                    self.stop.wait(2)
                    continue
                fd = frida.get_device(self.device.serial, timeout=5)
                session = fd.attach(pid)
                def on_detach(reason, *args):
                    detach_reason.append(str(reason))
                    detached.set()
                    self.ready.clear()
                session.on('detached', on_detach)
                def on_message(message, data=None):
                    if message.get('type') == 'error':
                        self.events.emit('script_error', error=message.get('description'), pid=pid)
                        hook_failed.set()
                        self.ready.clear()
                def on_log(level, message):
                    if message.startswith(PREFIX):
                        try:
                            payload = json.loads(message[len(PREFIX):])
                            if not isinstance(payload, dict):
                                raise ValueError("SDK payload must be an object")
                            # Scan decoded fields, not JSON escaping.
                            def contains(value):
                                if isinstance(value, str): return self.marker in value
                                if isinstance(value, dict): return any(contains(x) for x in value.values())
                                if isinstance(value, list): return any(contains(x) for x in value)
                                return False
                            action = payload.get('action')
                            event = 'fcm_payload' if action in ('com.google.android.c2dm.intent.RECEIVE', 'com.google.firebase.messaging.RECEIVE_DIRECT_BOOT') else 'fcm_sdk_intent'
                            self.events.emit(event, pid=pid, payload=payload,
                                             delivery_mode='live',
                                             instrumentation_source='firebase_sdk_handle_intent',
                                             marker_found=contains(payload) if self.marker else None)
                            print(f'[FCM] Observed {event} (saved locally)', flush=True)
                        except Exception as e:
                            self.events.emit('parse_error', error=str(e), pid=pid)
                            hook_failed.set()
                            self.ready.clear()
                    elif message.startswith(BUNDLE_PREFIX):
                        try:
                            payload = json.loads(
                                message[len(BUNDLE_PREFIX):]
                            )

                            self.events.emit(
                                'fcm_bundle_candidate',
                                pid=pid,
                                payload=payload,
                                delivery_mode='live',
                                instrumentation_source='basebundle_keyset'
                            )

                            print(
                                '[FCM] Candidate bundle observed',
                                flush=True
                            )

                        except Exception as e:
                            self.events.emit(
                                'bundle_parse_error',
                                pid=pid,
                                error=str(e)
                            )

                    elif message == '[FRIDA BUNDLE READY]':
                        self.events.emit(
                            'bundle_hook_ready', pid=pid
                        )

                        print(
                            '[FRIDA] Secondary bundle hook ready',
                            flush=True
                        )

                    elif message.startswith('[FRIDA BUNDLE UNAVAILABLE]'):
                        self.events.emit(
                            'bundle_hook_unavailable',
                            pid=pid,
                            reason=message
                        )

                    elif message.startswith('[FRIDA BUNDLE ERROR]'):
                        self.events.emit(
                            'bundle_hook_error',
                            pid=pid,
                            error=message
                        )

                    elif message == '[FRIDA BUNDLE LIMIT]':
                        self.events.emit(
                            'bundle_capture_limit',
                            pid=pid
                        )

                    elif 'hook installed' in message and not (detached.is_set() or hook_failed.is_set()):
                        self.events.emit('hook_ready', pid=pid)
                        self.hook_pid = pid
                        self.ready.set()
                        print(f'[FRIDA] Hook ready (PID {pid})', flush=True)
                    elif '[FRIDA SDK ERROR]' in message:
                        self.events.emit('hook_error', error=message, pid=pid)
                        hook_failed.set()
                        self.ready.clear()
                script = session.create_script(source)
                script.set_log_handler(on_log)
                script.on('message', on_message)
                script.load()
                end = time.monotonic() + self.hook_timeout
                while not self.ready.is_set():
                    if self.stop.is_set() or detached.is_set() or hook_failed.is_set() or time.monotonic() >= end:
                        break
                    self.stop.wait(.2)
                if not self.ready.is_set():
                    if not self.stop.is_set():
                        gap('hook failed to initialize or process detached')
                    continue
                if gap_open:
                    self.events.emit('coverage_restored', pid=pid)
                    gap_open = False
                while not self.stop.wait(.5):
                    if detached.is_set() or hook_failed.is_set():
                        gap(detach_reason[-1] if detach_reason else 'hook error')
                        break
            except Exception as e:
                if not self.stop.is_set():
                    self.events.emit('attach_error', error=str(e))
                    gap(e)
            finally:
                self.ready.clear()
                self.hook_pid = None
                if script:
                    try: script.unload()
                    except Exception: pass
                if session:
                    try: session.detach()
                    except Exception: pass
                if not self.stop.is_set():
                    self.stop.wait(2)
