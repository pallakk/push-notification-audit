"""Resilient polling-based Frida collection. Early process delivery is not guaranteed."""
import json
import threading
import time
from .device import HOOK, AuditError

PREFIX = '[FRIDA FCM SDK] '
BUNDLE_PREFIX = '[FRIDA FCM BUNDLE] '
STATUS_PREFIX = '[FRIDA HOOK STATUS] '
PRIMARY_SOURCES = {
    'firebase_sdk_handle_intent',
    'firebase_sdk_on_message_received',
}


def event_for_payload(payload):
    """Preserve callback captures as payloads even without an Intent action."""
    source = payload.get('instrumentation_source')
    action = payload.get('action')
    if action in ('com.google.android.c2dm.intent.RECEIVE',
                  'com.google.firebase.messaging.RECEIVE_DIRECT_BOOT'):
        return 'fcm_payload'
    if source == 'firebase_sdk_on_message_received' and payload.get('message_id'):
        return 'fcm_payload'
    return 'fcm_sdk_intent'

class Collector:
    def __init__(self, device, package, marker, events, *, hook_timeout=20,
                 handler_classes=()):
        self.device = device
        self.package = package
        self.marker = marker
        self.events = events
        self.hook_timeout = hook_timeout
        self.handler_classes = tuple(handler_classes)
        self.unavailable_hooks = set()
        self.hook_status_lock = threading.Lock()
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.hook_pid = None
        self.hook_pids = set()
        self.thread = None

    def record_hook_status(self, record):
        """Cache deterministic API mismatches across collector reconnects."""
        with self.hook_status_lock:
            self._record_hook_status(record)

    def _record_hook_status(self, record):
        reason = record.get('reason')
        class_name = str(record.get('class_name', ''))
        if (record.get('status') == 'unavailable'
                and reason in {'method_unavailable', 'signature_unavailable'}):
            self.unavailable_hooks.add('|'.join((
                class_name, str(record.get('method_name', '')),
                str(record.get('argument_type', '')),
            )))
        elif (record.get('status') == 'unavailable' and reason == 'class_unavailable'
              and class_name == 'com.google.firebase.messaging.FirebaseMessagingService'):
            self.unavailable_hooks.add('|'.join((class_name, '*', '*')))

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=35)
        return self.thread is None or not self.thread.is_alive()

    def _run(self):
        workers = {}
        process_gap = False
        while not self.stop.is_set():
            try:
                pids = self.device.pids(self.package)
            except (AuditError, OSError) as exc:
                self.events.emit('process_discovery_error', error=str(exc))
                pids = []
            if not pids and not process_gap:
                self.events.emit('coverage_gap', reason='target application has no discoverable process')
                process_gap = True
            elif pids and process_gap:
                self.events.emit('coverage_restored', pids=pids)
                process_gap = False
            for pid in pids:
                self.events.emit('process_discovered', pid=pid)
                worker = workers.get(pid)
                if worker is None or not worker.is_alive():
                    worker = threading.Thread(
                        target=self._run_process, args=(pid,), daemon=True,
                        name=f'fcm-frida-{pid}')
                    workers[pid] = worker
                    worker.start()
            self.stop.wait(1)
        for worker in workers.values():
            worker.join(timeout=30)

    def _run_process(self, pid):
        import frida
        # The Frida package header counts UTF-8 bytes. Preserve even its line endings.
        source = HOOK.read_bytes().decode('utf-8')
        gap_open = False
        def gap(reason):
            nonlocal gap_open
            if not gap_open:
                self.events.emit('coverage_gap', reason=str(reason))
                gap_open = True
        while not self.stop.is_set():
            session = None
            script = None
            process_ready = threading.Event()
            detached = threading.Event()
            hook_failed = threading.Event()
            detach_reason = []
            configuration_requested = False
            handle_intent_installed = False
            try:
                if pid not in self.device.pids(self.package):
                    gap(f'target process {pid} is no longer running')
                    return
                fd = frida.get_device(self.device.serial, timeout=5)
                session = fd.attach(pid)
                def on_detach(reason, *args):
                    detach_reason.append(str(reason))
                    detached.set()
                    self.hook_pids.discard(pid)
                    self.ready.set() if self.hook_pids else self.ready.clear()
                session.on('detached', on_detach)
                def on_message(message, data=None):
                    if message.get('type') == 'error':
                        self.events.emit('script_error', error=message.get('description'), pid=pid)
                        hook_failed.set()
                        self.hook_pids.discard(pid)
                        self.ready.set() if self.hook_pids else self.ready.clear()
                def on_log(level, message):
                    nonlocal handle_intent_installed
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
                            instrumentation_source = payload.get('instrumentation_source')
                            event = event_for_payload(payload)
                            self.events.emit(event, pid=pid, payload=payload,
                                             delivery_mode='live',
                                             instrumentation_source=instrumentation_source,
                                             instrumentation_boundary=payload.get('instrumentation_boundary'),
                                             marker_found=contains(payload) if self.marker else None)
                            print(f'[FCM] Observed {event} (saved locally)', flush=True)
                        except Exception as e:
                            self.events.emit('parse_error', error=str(e), pid=pid)
                            hook_failed.set()
                            self.hook_pids.discard(pid)
                            self.ready.set() if self.hook_pids else self.ready.clear()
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
                        print('[FRIDA] Secondary bundle hook ready', flush=True)

                    elif message.startswith(STATUS_PREFIX):
                        try:
                            record = json.loads(message[len(STATUS_PREFIX):])
                            if not isinstance(record, dict):
                                raise ValueError("Hook status must be an object")
                            boundary = record.get('boundary')
                            if record.get('status') == 'runtime_error':
                                # A callback decode failure is incomplete coverage,
                                # even if the healthy Intent hook can keep collecting.
                                restart = not (handle_intent_installed and boundary in {
                                    'application_fcm_callback', 'firebase_sdk_on_message_received',
                                })
                                self.events.emit(
                                    'hook_error', pid=pid, restart_required=restart,
                                    error=record.get('detail'), **record,
                                )
                                print(f"[FRIDA] {record.get('class_name')}.{record.get('method_name')} "
                                      f"failed during {record.get('operation')}: {record.get('detail')}",
                                      flush=True)
                                if restart:
                                    hook_failed.set()
                                    self.hook_pids.discard(pid)
                                    self.ready.set() if self.hook_pids else self.ready.clear()
                                return
                            if boundary == 'firebase_sdk_handle_intent' and record.get('status') == 'installed':
                                handle_intent_installed = True
                            self.record_hook_status(record)
                            self.events.emit('instrumentation_hook_status', pid=pid,
                                             **record)
                            if record.get('status') in {'initialized', 'initialization_failed'}:
                                self.events.emit('instrumentation_capabilities', pid=pid,
                                                 **record)
                        except (TypeError, ValueError) as e:
                            self.events.emit('parse_error', error=str(e), pid=pid)

                    elif message == '[FRIDA INSTRUMENTATION READY]':
                        if not configuration_requested or detached.is_set() or hook_failed.is_set():
                            return
                        self.events.emit('hook_ready', pid=pid)
                        self.hook_pids.add(pid)
                        process_ready.set()
                        self.hook_pid = pid
                        self.ready.set()
                        print(f'[FRIDA] Instrumentation initialized (PID {pid})', flush=True)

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

                    elif '[FRIDA SDK ERROR]' in message:
                        self.events.emit('hook_error', error=message, pid=pid)
                        hook_failed.set()
                        self.hook_pids.discard(pid)
                        self.ready.set() if self.hook_pids else self.ready.clear()
                script = session.create_script(source)
                script.set_log_handler(on_log)
                script.on('message', on_message)
                script.load()
                end = time.monotonic() + self.hook_timeout
                if not (detached.is_set() or hook_failed.is_set() or self.stop.is_set()):
                    with self.hook_status_lock:
                        disabled_hooks = sorted(self.unavailable_hooks)
                    cancellable = frida.Cancellable()
                    timer = threading.Timer(self.hook_timeout, cancellable.cancel)
                    timer.daemon = True
                    timer.start()
                    try:
                        with cancellable:
                            configuration_requested = True
                            script.exports_sync.configure(list(self.handler_classes), disabled_hooks)
                    finally:
                        timer.cancel()
                while not process_ready.is_set():
                    if self.stop.is_set() or detached.is_set() or hook_failed.is_set() or time.monotonic() >= end:
                        break
                    self.stop.wait(.2)
                if not process_ready.is_set():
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
                self.hook_pids.discard(pid)
                if self.hook_pid == pid:
                    self.hook_pid = next(iter(self.hook_pids), None)
                self.ready.set() if self.hook_pids else self.ready.clear()
                if script:
                    try: script.unload()
                    except Exception: pass
                if session:
                    try: session.detach()
                    except Exception: pass
                if not self.stop.is_set():
                    self.stop.wait(2)
