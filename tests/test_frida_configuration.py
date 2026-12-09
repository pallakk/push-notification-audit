import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from auditor.device import HOOK
from auditor.resilient import Collector, PREFIX, STATUS_PREFIX
from auditor.run import summarize


AGENT = HOOK.parents[1] / "agents/firebase_agent.js"
READY = "[FRIDA INSTRUMENTATION READY]"


class FridaConfigurationTests(unittest.TestCase):
    def test_callback_error_keeps_intent_hook_but_remains_a_coverage_limitation(self):
        for with_intent in (True, False):
            with self.subTest(with_intent=with_intent), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "agent.js"
                path.write_text("test agent", encoding="utf-8")
                device = Mock(serial="emulator-test")
                device.pids.side_effect = [[123], [123], []]
                collector = Collector(device, "org.example", None, Mock())
                first, second = Mock(), Mock()
                frida_device = Mock()
                frida_device.attach.side_effect = [first, second]
                script = first.create_script.return_value
                failure = {
                    "class_name": "org.example.PushService", "method_name": "onMessageReceived",
                    "argument_type": "com.google.firebase.messaging.RemoteMessage",
                    "status": "runtime_error", "boundary": "application_fcm_callback",
                    "operation": "cast_remote_message_bundle", "detail": "TypeError: not a function",
                    "data_operation": "read_remote_message_data",
                }

                def configure(*_):
                    log = script.set_log_handler.call_args.args[0]
                    if with_intent:
                        log("info", STATUS_PREFIX + json.dumps({
                            "status": "installed", "boundary": "firebase_sdk_handle_intent",
                        }))
                    log("info", READY)
                    log("info", STATUS_PREFIX + json.dumps(failure))
                    if with_intent and collector.ready.is_set():
                        log("info", PREFIX + json.dumps({
                            "action": "com.google.android.c2dm.intent.RECEIVE",
                            "instrumentation_source": "firebase_sdk_handle_intent",
                        }))
                        collector.stop.set()

                script.exports_sync.configure.side_effect = configure
                second.create_script.return_value.exports_sync.configure.side_effect = (
                    lambda *_: collector.stop.set()
                )
                with (
                    patch("auditor.resilient.HOOK", path),
                    patch("frida.get_device", return_value=frida_device),
                    patch.object(collector.stop, "wait", side_effect=lambda _: collector.stop.is_set()),
                ):
                    collector._run_process(123)

                events = [{"event": call.args[0], **call.kwargs} for call in collector.events.emit.call_args_list]
                error, = [event for event in events if event["event"] == "hook_error"]
                self.assertEqual(error["operation"], "cast_remote_message_bundle")
                self.assertEqual(error["class_name"], "org.example.PushService")
                self.assertEqual(error["method_name"], "onMessageReceived")
                self.assertEqual(error["restart_required"], not with_intent)
                self.assertEqual(frida_device.attach.call_count, 1 if with_intent else 2)
                kinds = {event["event"] for event in events}
                self.assertEqual("coverage_gap" in kinds, not with_intent)
                self.assertEqual("fcm_payload" in kinds, with_intent)
                self.assertEqual(summarize(events, [{"event": "listener_ready"}], [])["status"],
                                 "partial_coverage")

    def test_configure_after_load_with_fresh_cache_on_every_attachment(self):
        handler = "org.example.PushService"
        disabled = {
            "class_name": handler, "method_name": "onMessageReceived",
            "argument_type": "com.google.firebase.messaging.RemoteMessage",
            "status": "unavailable", "reason": "method_unavailable",
        }
        key = "|".join(disabled[name] for name in ("class_name", "method_name", "argument_type"))
        device = Mock(serial="emulator-test")
        device.pids.side_effect = [[123], [123], []]
        collector = Collector(device, "org.example", None, Mock(), handler_classes=[handler])
        frida_device = Mock()
        sessions = [Mock(), Mock()]
        frida_device.attach.side_effect = sessions
        for index, session in enumerate(sessions):
            script = session.create_script.return_value

            def load(script=script):
                # Even a stray readiness message on load may not arm the collector.
                script.set_log_handler.call_args.args[0]("info", READY)
                self.assertFalse(collector.ready.is_set())

            def configure(classes, disabled_hooks, script=script, session=session, index=index):
                script.load.assert_called_once()
                self.assertEqual(classes, [handler])
                self.assertEqual(disabled_hooks, [] if index == 0 else [key])
                log = script.set_log_handler.call_args.args[0]
                if index == 0:
                    log("info", STATUS_PREFIX + json.dumps(disabled))
                    session.on.call_args.args[1]("connection-terminated")
                else:
                    log("info", READY)
                    self.assertTrue(collector.ready.is_set())
                    collector.stop.set()

            script.load.side_effect = load
            script.exports_sync.configure.side_effect = configure

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "packaged.js"
            # Protect exact encoded bytes and line endings, even if a module
            # happens to contain the former placeholder strings.
            module = '// café\r\n__STATIC_HANDLER_CLASSES__; __DISABLED_HOOKS__;\r\n'.encode("utf-8")
            packaged = "📦\n".encode() + f"{len(module)} /agent.js\n".encode() + "✄\n".encode() + module
            path.write_bytes(packaged)
            with (
                patch("auditor.resilient.HOOK", path),
                patch("frida.get_device", return_value=frida_device),
                patch.object(collector.stop, "wait", side_effect=lambda _: collector.stop.is_set()),
            ):
                collector._run_process(123)

        for session in sessions:
            session.create_script.assert_called_once()
            self.assertEqual(session.create_script.call_args.args[0].encode("utf-8"), packaged)
            session.create_script.return_value.exports_sync.configure.assert_called_once()
        ready = [call for call in collector.events.emit.call_args_list if call.args == ("hook_ready",)]
        self.assertEqual(len(ready), 1)

    def test_built_package_has_valid_module_byte_count(self):
        if not HOOK.is_file():
            self.skipTest("build agents with npm run build:frida first")
        package = HOOK.read_bytes()
        header, delimiter, module = package.partition("\n✄\n".encode("utf-8"))
        self.assertTrue(delimiter, "Expected the frida-compile package separator")
        magic, descriptor = header.split(b"\n", 1)
        self.assertEqual(magic, "📦".encode("utf-8"))
        size, name = descriptor.split(b" ", 1)
        self.assertTrue(name.endswith(b"/firebase_agent.js"))
        self.assertEqual(int(size), len(module))
        self.assertNotIn(b"__STATIC_HANDLER_CLASSES__", module)
        self.assertNotIn(b"__DISABLED_HOOKS__", module)
        self.assertIn(b"rpc.exports", module)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required to run the agent harness")
    def test_agent_waits_for_config_and_requires_an_installed_hook(self):
        harness = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(process.argv[1], 'utf8').split('\n').slice(1).join('\n');
const base = 'com.google.firebase.messaging.FirebaseMessagingService';
const handler = 'org.example.PushService';
const ready = '[FRIDA INSTRUMENTATION READY]';
for (const [primary, secondary] of [[true, false], [false, true], [false, false]]) {
  const logs = [], classes = [], pending = [], javaReady = [];
  const intent = { argumentTypes: [{ className: 'android.content.Intent' }] };
  const callback = { argumentTypes: [{ className: 'com.google.firebase.messaging.RemoteMessage' }] };
  const context = {
    rpc: {},
    console: { log: value => logs.push(value) },
    setImmediate: task => pending.push(task),
    Java: {
      enumerateClassLoadersSync: () => [],
      perform: task => javaReady.push(task),
      classFactory: { use(name) {
        classes.push(name);
        if (name === base && primary) return {
          handleIntent: { overloads: [intent] },
          onMessageReceived: { overloads: [callback] }
        };
        if (name === handler) return { class: { getDeclaredMethods: () => [] } };
        throw new Error('Unavailable');
      }},
      use(name) {
        if (name === 'android.os.BaseBundle' && secondary) return { keySet: { overload: () => ({}) } };
        throw new Error('Unavailable');
      },
    }
  };
  vm.runInNewContext(source, context);
  assert.equal(classes.length, 0);
  assert.throws(() => context.rpc.exports.configure(null, []), /Expected arrays/);
  context.rpc.exports.configure([handler], [base + '|handleIntent|android.content.Intent']);
  assert.throws(() => context.rpc.exports.configure([], []), /already configured/);
  assert.equal(logs.length, 0);
  pending.shift()();
  assert.equal(logs.length, 0);
  javaReady.shift()();
  assert.ok(classes.includes(handler));
  assert.equal(intent.implementation, undefined);
  assert.equal(typeof callback.implementation === 'function', primary);
  assert.equal(logs.includes(ready), primary || secondary);
  assert.equal(logs.includes('[FRIDA BUNDLE READY]'), secondary);
}
"""
        process = subprocess.run(["node", "-e", harness, str(AGENT)],
                                 capture_output=True, text=True, timeout=10)
        self.assertEqual(process.returncode, 0, process.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required to run the agent harness")
    def test_application_callback_casts_java_objects_and_reports_extraction_failures(self):
        harness = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(process.argv[1], 'utf8').split('\n').slice(1).join('\n');
const base = 'com.google.firebase.messaging.FirebaseMessagingService';
const service = 'org.example.PushService';
const remote = 'org.example.ObfuscatedMessage';
const mapEntryType = {}, bundleType = {};
const casts = [], logs = [];
const field = {
  getType: () => ({ getName: () => 'android.os.Bundle' }),
  setAccessible() {},
  get: message => message.bundleObject
};
const reflected = { getDeclaredFields: () => [field] };
const declaredCallback = {
  getParameterTypes: () => [{getName: () => remote}],
  getName: () => 'receive'
};
const overload = {argumentTypes: [{className: remote}], call: (_, message) => message};
const context = {
  rpc: {},
  console: { log: line => logs.push(line) },
  setImmediate: callback => callback(),
  setTimeout: callback => callback(),
  Process: { getCurrentThreadId: () => 1 },
  Java: {
    enumerateClassLoadersSync: () => [],
    perform: callback => callback(),
    classFactory: { use(name) {
      if (name === base) return { receive: {overloads: [overload]} };
      if (name === service) return { receive: {overloads: [overload]},
        class: {getDeclaredMethods: () => [declaredCallback]} };
      if (name === remote) return { class: reflected };
      throw new Error('Unavailable');
    }},
    use(name) {
      if (name === 'java.util.Map$Entry') return mapEntryType;
      if (name === 'android.os.Bundle') return bundleType;
      throw new Error('Unavailable');
    },
    cast(raw, type) {
      casts.push(type);
      if (!raw.typed) throw new TypeError('Cannot cast returned Object');
      return raw.typed;
    },
  }
};
vm.runInNewContext(source, context);
context.rpc.exports.configure([service], []);
assert.ok(logs.includes('[FRIDA INSTRUMENTATION READY]'), 'callback works without handleIntent or Bundle hook');
const entries = [
  {typed: {getKey: () => 'title', getValue: () => 'fixture'}},
  {typed: {getKey: () => 'google.message_id', getValue: () => 'map-id'}}
];
const mapped = {
  getData: () => ({entrySet: () => ({iterator: () => ({
    hasNext: () => entries.length !== 0, next: () => entries.shift()
  })})}),
  getMessageId: () => null
};
const bundled = {
  getClass: () => reflected,
  bundleObject: {typed: {
    keySet: () => ({toArray: () => ['google.message_id', 'title']}),
    get: name => name === 'title' ? 'fallback fixture' : 'bundle-id'
  }},
};
const broken = {getClass: () => reflected, bundleObject: {}};
for (const message of [mapped, bundled, broken]) {
  assert.equal(overload.implementation.call({}, message), message, 'original callback still executes');
}
assert.deepEqual(casts, [mapEntryType, mapEntryType, bundleType, bundleType]);
const captures = logs.filter(line => line.startsWith('[FRIDA FCM SDK] '))
  .map(line => JSON.parse(line.slice('[FRIDA FCM SDK] '.length)));
assert.deepEqual(captures.map(item => [item.message_id, item.extras.title, item.instrumentation_boundary]),
  [['map-id', 'fixture', 'application_fcm_callback'],
   ['bundle-id', 'fallback fixture', 'application_fcm_callback']]);
const errors = logs.filter(line => line.startsWith('[FRIDA HOOK STATUS] '))
  .map(line => JSON.parse(line.slice('[FRIDA HOOK STATUS] '.length)))
  .filter(item => item.status === 'runtime_error');
assert.equal(errors.length, 1);
assert.equal(errors[0].class_name, service);
assert.equal(errors[0].method_name, 'receive');
assert.equal(errors[0].argument_type, remote);
assert.equal(errors[0].operation, 'cast_remote_message_bundle');
assert.equal(errors[0].data_operation, 'read_remote_message_data');
assert.match(errors[0].detail, /Cannot cast returned Object/);
"""
        process = subprocess.run(["node", "-e", harness, str(AGENT)],
                                 capture_output=True, text=True, timeout=10)
        self.assertEqual(process.returncode, 0, process.stderr)
