import unittest
from pathlib import Path
import json
import shutil
import tempfile
import threading
from unittest.mock import Mock

from auditor.instrumentation import is_primary_firebase_observation
from auditor.resilient import Collector, event_for_payload
from auditor.report_model import build_run_model, shareable_model
from auditor.contract import build_evidence_plan
from auditor.run import load_config
from matcher import match_run


class AdaptiveInstrumentationTests(unittest.TestCase):
    def test_known_handle_intent_is_primary_only_for_receive_action(self):
        payload = {"action": "com.google.android.c2dm.intent.RECEIVE", "extras": {}}
        self.assertTrue(is_primary_firebase_observation("firebase_sdk_handle_intent", payload))
        self.assertFalse(is_primary_firebase_observation(
            "firebase_sdk_handle_intent", {"action": "other", "extras": {}}))

    def test_standard_callback_accepts_verified_message_object_without_intent_action(self):
        payload = {"action": None, "message_id": "fcm-id-1", "extras": {"event": "reminder"},
                   "instrumentation_boundary": "firebase_sdk_on_message_received"}
        self.assertTrue(is_primary_firebase_observation("firebase_sdk_on_message_received", payload))
        self.assertEqual(event_for_payload({**payload, "instrumentation_source": "firebase_sdk_on_message_received"}),
                         "fcm_payload")

    def test_manifest_service_callback_requires_verified_boundary_and_message_id(self):
        payload = {"action": None, "message_id": "fcm-id-1", "extras": {},
                   "instrumentation_boundary": "application_fcm_callback"}
        self.assertTrue(is_primary_firebase_observation("firebase_sdk_on_message_received", payload))
        self.assertFalse(is_primary_firebase_observation("application_method", payload))
        self.assertFalse(is_primary_firebase_observation(
            "firebase_sdk_on_message_received", {**payload, "message_id": None}))

    def test_secondary_bundle_and_notification_only_never_become_primary(self):
        payload = {"action": "com.google.android.c2dm.intent.RECEIVE", "extras": {}}
        self.assertFalse(is_primary_firebase_observation("basebundle_keyset", payload))
        self.assertFalse(is_primary_firebase_observation("notification_listener", payload))

    def test_missing_sdk_methods_do_not_become_a_payload_or_claim_exposure(self):
        payload = {"action": None, "extras": {"google.message_id": "candidate"}}
        self.assertFalse(is_primary_firebase_observation(None, payload))
        self.assertEqual(event_for_payload(payload), "fcm_sdk_intent")

    def test_missing_methods_and_base_class_are_cached_across_reconnects(self):
        collector = Collector(Mock(), "com.example.app", None, Mock())
        collector.record_hook_status({
            "class_name": "com.google.firebase.messaging.FirebaseMessagingService",
            "method_name": "handleIntent", "argument_type": "android.content.Intent",
            "status": "unavailable", "reason": "method_unavailable",
        })
        collector.record_hook_status({
            "class_name": "com.google.firebase.messaging.FirebaseMessagingService",
            "method_name": "*", "status": "unavailable", "reason": "class_unavailable",
        })
        self.assertIn("com.google.firebase.messaging.FirebaseMessagingService|handleIntent|android.content.Intent",
                      collector.unavailable_hooks)
        self.assertIn("com.google.firebase.messaging.FirebaseMessagingService|*|*",
                      collector.unavailable_hooks)
        collector.record_hook_status({"status": "unavailable", "reason": "attach_failed"})
        self.assertEqual(len(collector.unavailable_hooks), 2)

    def test_collector_discovers_each_named_app_process(self):
        device = Mock()
        device.pids.return_value = [101, 102]
        collector = Collector(device, "com.example.app", None, Mock())
        discovered = set()
        ready = threading.Event()

        def attach(pid):
            discovered.add(pid)
            if len(discovered) == 2:
                ready.set()
                collector.stop.set()

        collector._run_process = attach
        worker = threading.Thread(target=collector._run)
        worker.start()
        self.assertTrue(ready.wait(2))
        worker.join(2)
        self.assertEqual(discovered, {101, 102})

    def test_agent_guards_each_boundary_and_keeps_bundle_installation_independent(self):
        source = (Path(__file__).parents[1] / "frida/agents/firebase_agent.js").read_text(encoding="utf-8")
        self.assertIn("installHook(FIREBASE_SERVICE, 'handleIntent'", source)
        self.assertIn("installHook(FIREBASE_SERVICE, 'onMessageReceived'", source)
        self.assertIn("const installedSecondary = installBundleHook();", source)
        self.assertIn("service.class.getDeclaredMethods()", source)
        self.assertIn("disabledHooks.has(hookKey)", source)
        self.assertIn("instrumentation_boundary", source)
        self.assertIn("const signature = identity + ':'", source)

    def test_custom_and_exploratory_plans_do_not_require_generated_markers(self):
        self.assertIsNone(build_evidence_plan(fields={})["marker"])
        self.assertFalse(build_evidence_plan(fields={})["planted_values"])
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "explore.json"
            config.write_text(json.dumps({
                "package": "com.example.health", "scenario": "reminder",
                "experiment_type": "exploratory", "marker_fields": {},
            }), encoding="utf-8")
            self.assertEqual(load_config(config)["marker_fields"], {})

    def test_exploratory_capture_is_inconclusive_and_surfaces_only_heuristic_candidates(self):
        source = Path(__file__).parent / "fixtures/generated/fixture_calendar_generalized"
        with tempfile.TemporaryDirectory() as temp:
            run_dir = Path(temp) / "explore"
            shutil.copytree(source, run_dir)
            (run_dir / "experiment_inputs.json").unlink()
            path = run_dir / "run.json"
            run = json.loads(path.read_text(encoding="utf-8"))
            run.update(experiment_type="exploratory", marker=None, planted_values={})
            path.write_text(json.dumps(run), encoding="utf-8")
            result = match_run(run_dir)
            self.assertEqual(result["label"], "Inconclusive")
            self.assertEqual(result["measurement_quality"], "inconclusive")
            model = shareable_model(build_run_model(run_dir))
            self.assertEqual(model["experiment"]["experiment_type"], "exploratory")
            self.assertTrue(model["field_classification"])
            self.assertNotIn("value", model["field_classification"][0])


if __name__ == "__main__":
    unittest.main()
