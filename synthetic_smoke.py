import time
import uuid
import json
from pathlib import Path

import frida
from auditor.device import Device
from auditor.listener import Listener

PACKAGE = "com.sfgg.pushtest"
ADB = r"C:\Users\Dell\AppData\Local\Android\Sdk\platform-tools\adb.exe"

device = Device("emulator-5554", ADB)
device.preflight(PACKAGE, r"tools\frida\frida-server", True)

run_id = "synthetic_smoke_" + uuid.uuid4().hex[:10]
marker = "PLANT_" + uuid.uuid4().hex[:12].upper()

out = Path("runs") / run_id
out.mkdir(parents=True)

listener = Listener(device, run_id, PACKAGE)
session = None
script = None
started = False

print("[RUN]", out)
print("[MARKER]", marker)

try:
    device.launch(PACKAGE)
    time.sleep(2)

    listener.start()
    started = True
    print("[LISTENER] Ready")

    pid = device.pid(PACKAGE)
    assert pid is not None, "App process not running"

    fd = frida.get_device(device.serial, timeout=10)
    session = fd.attach(pid)

    source = Path(
        "frida/build/synthetic_agent.bundle.js"
    ).read_text(encoding="utf-8")

    script = session.create_script(source)
    script.on("message", lambda m, d: print("[FRIDA]", m))
    script.load()

    result = script.exports_sync.inject(marker)

    print("[INJECTION]", json.dumps(result, indent=2))

    (out / "injection.json").write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    deadline = time.monotonic() + 15

    while time.monotonic() < deadline:
        matches = [
            row for row in listener.read()
            if row.get("event") == "notification_posted"
            and marker in str(row.get("text", ""))
        ]

        if matches:
            print("[PASS] Synthetic marker found in Android notification")
            print(json.dumps(matches[0], indent=2))
            break

        time.sleep(0.5)
    else:
        raise RuntimeError("Synthetic notification not observed")

finally:
    if started:
        listener.stop(out / "notifications.jsonl")
    else:
        listener.configure(False)
    if script:
        script.unload()
    if session:
        session.detach()

    print("[EVIDENCE]", out)
