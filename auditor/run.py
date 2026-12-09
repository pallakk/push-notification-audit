"""Run a bounded FCM/notification experiment on a dedicated test emulator."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from .app_identity import matching_apk_metadata
from .device import Device, AuditError, ROOT, validate_package
from .events import Events, utc, read_events
from .device_lock import device_run_lock
from .listener import Listener, device_notification_window, listener_active_at
from .resilient import Collector
from .fingerprint import fingerprint_installed_apks
from .app_state import (
    sample_app_state,
    prepare_manual_state,
    summarize_app_state,
)
from .contract import (
    build_evidence_plan,
    validate_marker_fields,
    DEFAULT_FIELDS,
)


def load_config(path):
    path = Path(path)
    if path.suffix.lower() in ('.yaml', '.yml'):
        try:
            import yaml
        except ImportError as e:
            raise AuditError('For YAML configs install PyYAML; JSON configs work without it.') from e
        cfg = yaml.safe_load(path.read_text(encoding='utf-8-sig'))
    else:
        cfg = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(cfg, dict):
        raise AuditError('Config must be an object.')
    validate_package(cfg.get('package'))
    if not isinstance(cfg.get('scenario'), str) or not cfg['scenario'].strip():
        raise AuditError('Config requires a scenario name.')
    for name, default, lo, hi in [('observe_seconds', 60, 5, 1800), ('flow_timeout_seconds', 120, 5, 600)]:
        value = cfg.get(name, default)
        if type(value) is not int or not lo <= value <= hi:
            raise AuditError(f'{name} must be an integer in [{lo}, {hi}].')
        cfg[name] = value
    cfg.setdefault('delivery_mode', 'live')
    cfg.setdefault('app_state', 'unknown')

    if cfg['delivery_mode'] != 'live':
        raise AuditError('Only live delivery is currently implemented.')

    if cfg['app_state'] not in ('foreground', 'background', 'killed', 'unknown'):
        raise AuditError('Invalid app_state.')

    cfg.setdefault('experiment_type', 'messaging')
    if cfg['experiment_type'] not in ('messaging', 'custom_inputs', 'exploratory'):
        raise AuditError('Invalid live experiment_type.')
    cfg.setdefault('trigger_type', 'manual')
    if cfg['trigger_type'] not in ('manual', 'scheduled', 'passive'):
        raise AuditError('Invalid trigger_type.')
    try:
        if cfg['experiment_type'] == 'messaging':
            cfg['marker_fields'] = validate_marker_fields(
                cfg.get('marker_fields', DEFAULT_FIELDS)
            )
        else:
            cfg['marker_fields'] = validate_marker_fields(cfg['marker_fields']) if cfg.get('marker_fields') else {}
    except ValueError as e:
        raise AuditError(str(e)) from e

    flow = cfg.get('maestro_flow')
    if flow is not None and (not isinstance(flow, str) or not flow.strip()):
        raise AuditError('maestro_flow must be a path or null.')
    if flow:
        flow = (ROOT / flow).resolve()
        if not flow.is_relative_to(ROOT) or not flow.is_file():
            raise AuditError('Maestro flow must be an existing file within the repository.')
        cfg['maestro_flow'] = str(flow)
    return cfg


def summarize(fcm, notifications, errors, interrupted=False):
    """Measurement status, not a privacy verdict."""
    payloads = [r for r in fcm if r.get('event') == 'fcm_payload']
    posted = [r for r in notifications if r.get('event') == 'notification_posted']
    problems = {'coverage_gap','attach_error','script_error','hook_error','parse_error'}
    coverage_gap = any(r.get('event') in problems for r in fcm) or any(r.get('event') == 'listener_disconnected' for r in notifications)
    ready = any(r.get('event') == 'hook_ready' for r in fcm) and any(r.get('event') == 'listener_ready' for r in notifications)
    if interrupted:
        status = 'interrupted'
    elif errors or not ready:
        status = 'failed'
    elif coverage_gap:
        status = 'partial_coverage'
    elif not payloads and not posted:
        status = 'inconclusive_no_events'
    elif not payloads:
        status = 'notification_only_origin_unknown'
    else:
        status = 'fcm_observed'
    return {'status': status, 'fcm_payloads': len(payloads), 'marker_matches': sum(r.get('marker_found') is True for r in payloads),
            'notifications_posted': len(posted), 'coverage_gap': coverage_gap,
            'both_collectors_ready': ready, 'errors': errors}


def heartbeat_problem(rows, start, end):
    """Listener heartbeat timestamps are device UTC; check against device-clock bounds."""
    if start is None or end is None:
        return 'Listener observation window not established.'
    times = []
    for r in rows:
        if r.get('event') in ('listener_ready','listener_heartbeat'):
            try: times.append(datetime.fromisoformat(r['timestamp'].replace('Z', '+00:00')).timestamp())
            except (KeyError, ValueError): return 'Invalid listener heartbeat timestamp.'
    times = sorted(t for t in times if start - 8 <= t <= end + 8)
    if not times:
        return 'No listener heartbeat during observation.'
    bounds = [start] + [t for t in times if start <= t <= end] + [end]
    if max((b-a for a,b in zip(bounds,bounds[1:])), default=0) > 8:
        return 'Listener heartbeat gap greater than 8 seconds.'
    if min(abs(t-start) for t in times) > 8 or min(abs(t-end) for t in times) > 8:
        return 'Listener heartbeat missing at observation boundary.'
    return None


def device_epoch(device):
    return int(device.shell('date +%s'))


def execute(args, *, run_id=None, lock_held=False):

    run_id = run_id or (
        datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ_')
        + uuid.uuid4().hex[:10]
    )

    with device_run_lock(
        args.device, run_id, already_held=lock_held, physical=getattr(args, "physical", False)
    ):
        return _execute(args, run_id)


def _execute(args, run_id):
    cfg = load_config(args.config)
    device = getattr(args, "selected_device", None) or Device(args.device, args.adb)
    experiment_type = getattr(args, "experiment_type", cfg.get("experiment_type", "messaging"))
    trigger_type = getattr(args, "trigger_type", cfg.get("trigger_type", "manual"))
    evidence_plan = build_evidence_plan(
        delivery_mode=cfg['delivery_mode'],
        fields=cfg['marker_fields'] if experiment_type == "messaging" else {}
    )
    marker = evidence_plan['marker']
    out = ROOT / 'runs' / run_id
    out.mkdir(parents=True, exist_ok=False)
    meta = {'run_id': run_id, 'package': cfg['package'], 'scenario': cfg['scenario'], 'marker': marker,
            'experiment_type': experiment_type,
            'trigger_type': trigger_type,
            'started_at': utc(), 'device': device.serial, 'status': 'initializing',
            'mode': 'maestro' if cfg.get('maestro_flow') else 'manual', 'observe_seconds': cfg['observe_seconds'],
            'limitations': ['Instrumentation targets app processes visible through ADB and may miss isolated or short-lived processes; startup and reconnection gaps are possible.', 'Notification posting does not establish FCM origin.', 'Marker absence is not proof of privacy or encryption.']}
    meta.update(evidence_plan)
    if limitation := getattr(args, "onboarding_limitation", None):
        meta["limitations"].append(limitation)
    meta.update({
        'app_state_requested': cfg['app_state'],
        'app_state': 'unknown',
        'app_state_verified': False
    })

    def save_meta(): (out / 'run.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')
    errors = []
    interrupted = False
    collector = None
    listener = None
    fcm_events = None
    observation_start = observation_end = None
    state_samples = []
    observation_completed = False
    try:
        save_meta()
        private_inputs = getattr(args, "private_inputs", None)
        exploratory = (getattr(args, "exploratory", False)
                       or experiment_type == "exploratory")
        custom_values = bool(private_inputs and private_inputs["sensitive_fields"])
        print(f'[RUN] {out}', flush=True)
        if private_inputs is not None:
            (out / "experiment_inputs.json").write_text(
                json.dumps(private_inputs, indent=2), encoding="utf-8"
            )
        if not custom_values and not exploratory and marker:
            for field, spec in meta['planted_values'].items():
                print(f"[PLANTED] {field}: {spec['value']} ({spec['category']})", flush=True)

        meta['environment'] = device.preflight(cfg['package'], args.server, args.start_server)
        meta['environment'].update(
            fingerprint_installed_apks(
                device, cfg['package']
            )
        )

        print(
            '[APK] Installed APK count:',
            meta['environment']['apk_count'],
            flush=True
        )

        print(
            '[APK] Base SHA-256:',
            meta['environment']['base_apk_sha256'],
            flush=True
        )

        static_path = getattr(args, "static", None)
        static = {}
        if static_path and Path(static_path).is_file():
            try:
                static = json.loads(
                    Path(static_path).read_text(encoding="utf-8-sig")
                )
                if not isinstance(static, dict):
                    static = {}
            except (OSError, ValueError, TypeError):
                # Static findings improve callback targeting but are not
                # required to retain the baseline generic instrumentation.
                static = {}
        meta.update(matching_apk_metadata(meta, static))
        meta['device_clock_offset_seconds'] = round(device_epoch(device) - time.time(), 3)
        save_meta()
        listener = Listener(device, run_id, cfg['package'])
        listener.start()
        print('[LISTENER] Ready', flush=True)
        if device.pid(cfg['package']) is None:
            device.launch(cfg['package'])
        fcm_events = Events(out / 'fcm.jsonl', run_id, cfg['package'])
        static_handlers = static.get("handler_classes", [])
        collector = Collector(device, cfg['package'], marker, fcm_events,
                              handler_classes=static_handlers)
        collector.start()
        if not collector.ready.wait(35):
            raise AuditError('FCM hook did not become ready within 35 seconds; no scenario was executed.')
        if cfg.get('maestro_flow'):
            initial_state = sample_app_state(
                device, cfg['package']
            )
        else:
            initial_state = prepare_manual_state(
                device, cfg['package'], cfg['app_state']
            )

        state_samples.append(initial_state)

        print(
            f"[STATE] Initial: {initial_state['state']}",
            flush=True
        )

        listener_rows = listener.read()
        if not collector.ready.is_set() or not collector.hook_pids:
            raise AuditError(
                'All attached Firebase instrumentation processes lost readiness during state preparation'
            )
        start = device_epoch(device)
        if not listener_active_at(listener_rows, start):
            raise AuditError("Notification listener lost readiness before observation")
        if not collector.ready.is_set():
            raise AuditError("FCM hook detached before observation")
        observation_start = start
        meta['observation_started_at'] = utc()
        meta['status'] = 'observing'
        save_meta()
        fcm_events.emit('scenario_started', scenario=cfg['scenario'], marker=marker,
                        experiment_type=experiment_type, trigger_type=trigger_type)
        if experiment_type == "custom_inputs" and private_inputs:
            print("[INPUT] Enter or confirm the listed fictional test values in the app now.", flush=True)
            if sys.stdin.isatty():
                for name, spec in private_inputs["sensitive_fields"].items():
                    choice = input(f"[INPUT] {name}: entered now [y], in an earlier interaction [p], or not entered [n]? ").strip().lower()
                    if choice in {"y", "p"}:
                        spec["entry_status"] = "confirmed_entered"
                        spec["entry_provenance"] = "researcher_reported_current" if choice == "y" else "researcher_reported_prior"
                    else:
                        spec["entry_status"] = "planned"
                        spec["entry_provenance"] = "not_confirmed"
                    fcm_events.emit("experimental_input_entry", field_name=name,
                                    entry_provenance=spec["entry_provenance"])
                (out / "experiment_inputs.json").write_text(
                    json.dumps(private_inputs, indent=2), encoding="utf-8")
        if cfg.get('maestro_flow'):
            cli = args.maestro or shutil.which('maestro')
            if not cli:
                raise AuditError('Maestro executable not found. Install it or pass --maestro.')
            command = [cli, '--device', device.serial, 'test', '-e', 'APP_ID='+cfg['package'], '-e', 'AUDIT_MARKER='+marker, cfg['maestro_flow']]
            with (out / 'maestro.log').open('wb') as log:
                result = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                        timeout=cfg['flow_timeout_seconds'])
            if result.returncode:
                raise AuditError(f'Maestro failed with code {result.returncode}. See local maestro.log.')
            fcm_events.emit('scenario_completed', mode='maestro')
        else:
            fcm_events.emit("trigger_initiated", trigger_type=trigger_type)
            if trigger_type == "passive":
                print("[OBSERVATION] Passive collection is active; wait for a naturally occurring app notification.", flush=True)
            elif trigger_type == "scheduled":
                print("[OBSERVATION] Schedule or wait for the authorized reminder in the app.", flush=True)
            elif custom_values or exploratory:
                print("[MANUAL] Trigger the authorized app action now. A confirmation records your report, not proof of delivery.", flush=True)
            else:
                print(f'[MANUAL] Trigger the scenario now using marker {marker}.', flush=True)
            print('[MANUAL] Use only controlled test accounts. Leave receiver in desired app state.', flush=True)
            if sys.stdin.isatty():
                input("[TRIGGER] Press Enter after you perform the action, or Ctrl+C to stop: ")
                fcm_events.emit("trigger_researcher_confirmed", experiment_type=experiment_type)
            else:
                fcm_events.emit("trigger_not_confirmed", reason="non_interactive_run")
        print(f'[RUN] Observing for {cfg["observe_seconds"]} seconds.', flush=True)
        deadline = time.monotonic() + cfg['observe_seconds']
        next_sample = time.monotonic()

        while time.monotonic() < deadline:
            if time.monotonic() >= next_sample:
                device.check_observation_connection()
                listener.export(out / "notifications.jsonl")
                state_samples.append(
                    sample_app_state(device, cfg['package'])
                )
                next_sample = time.monotonic() + 5

            time.sleep(min(1, max(0, deadline-time.monotonic())))

        state_samples.append(
            sample_app_state(device, cfg['package'])
        )

        fcm_events.emit('observation_finished')
        observation_completed = True
    except KeyboardInterrupt:
        interrupted = True
        print('[RUN] Interrupted; preserving local observations.', flush=True)
    except Exception as e:
        errors.append(str(e))
        print(f'[FAIL] {e}', flush=True)
    finally:
        if observation_start is not None:
            meta["observation_finished_at"] = utc()
            try:
                observation_end = device_epoch(device)
                meta["device_notification_window"] = device_notification_window(
                    observation_start, observation_end
                )
            except (AuditError, ValueError) as e:
                errors.append(f'End clock: {e}')
        if collector is not None and not collector.close():
            errors.append('Collector worker did not stop cleanly.')
        if fcm_events is not None:
            fcm_events.close()
        if listener is not None:
            try: listener.stop(out / 'notifications.jsonl')
            except Exception as e: errors.append(f'Listener export/stop failed: {e}. Recover the private on-device file before restarting.')
        try:
            fcm = read_events(out / 'fcm.jsonl')
            notifications = read_events(out / 'notifications.jsonl')
            if observation_start is not None:
                problem = heartbeat_problem(notifications, observation_start, observation_end)
                if problem: errors.append(problem)
            meta.update(summarize(fcm, notifications, errors, interrupted))
        except Exception as e:
            errors.append(f'Evidence parsing failed: {e}')
            meta.update(status='failed', errors=errors)
        meta.update(summarize_app_state(
            state_samples,
            cfg['app_state'],
            observation_completed
        ))

        meta['limitations'].append(
            'App state is sampled, not continuously observed; '
            'background means running but not top-resumed.'
        )

        print(
            f"[STATE] Observed: {meta['app_state']}; "
            f"verified={meta['app_state_verified']}",
            flush=True
        )

        meta['finished_at'] = utc()
        save_meta()
        if 'fcm_payloads' in meta:
            print(
                f"[COUNTS] Primary FCM payloads: {meta['fcm_payloads']} | "
                f"Notification posts: {meta['notifications_posted']}",
                flush=True,
            )
        print(f'[RESULT] {meta["status"]}\n[RESULT] {out / "run.json"}', flush=True)
    return 130 if interrupted else (1 if meta['status'] in ('failed','partial_coverage') else 0)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config', required=True)
    p.add_argument('--static', type=Path, help='Optional static.json for the audited APK')
    p.add_argument('--device', required=True)
    p.add_argument('--adb')
    p.add_argument('--server')
    p.add_argument('--start-server', action='store_true')
    p.add_argument('--maestro', help='Optional full path to Maestro CLI')
    args = p.parse_args()
    try: raise SystemExit(execute(args))
    except (AuditError, OSError, ValueError) as e: p.exit(1, f'[FAIL] {e}\n')

if __name__ == '__main__':
    main()
