"""Read-only checks that the Windows host has everything installed."""

import argparse
import json
import os
import re
import shutil
import struct
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from .device import AuditError, ROOT
from .environment import discover_tools, probe


def assess_runtime_files(root=ROOT):
    """Check installed pins and compiled bundle files without starting tools."""
    checks = {}

    def record(name, status, detail):
        checks[name] = {"status": status, "detail": detail}

    requirements = root / "requirements.txt"
    try:
        lines = requirements.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        record("python_dependencies", "unavailable", str(exc))
    else:
        problems = []
        missing = False
        incompatible = False
        for line in lines:
            pin = line.partition("#")[0].strip()
            if not pin:
                continue
            match = re.fullmatch(r"([\w.-]+)==([\w.+!-]+)", pin)
            if not match:
                problems.append(f"Unsupported requirement: {pin}")
                continue
            name, expected = match.groups()
            try:
                actual = version(name)
            except PackageNotFoundError:
                missing = True
                problems.append(f"{name} missing (requires {expected})")
            else:
                if actual != expected:
                    incompatible = True
                    problems.append(f"{name} {actual} (requires {expected})")
        status = ("incompatible" if incompatible else "missing" if missing else
                  "unverified" if problems else "ready")
        record("python_dependencies", status, "; ".join(problems) or "Installed versions match pins")
    for name in ("firebase", "synthetic"):
        bundle = root / "frida" / "build" / f"{name}_agent.bundle.js"
        present = bundle.is_file() and bundle.stat().st_size > 0
        record(f"{name}_bundle", "present" if present else "missing", str(bundle))
    return checks


def assess_host(sdk_root=None, adb=None, api=34, root=ROOT, *, check_pip=False,
                check_acceleration=False):
    """Return component statuses. Presence alone is reported as 'present'."""
    tools = discover_tools(sdk_root, adb)
    checks = {}

    def record(name, status, detail):
        checks[name] = {"status": status, "detail": detail}

    def check_command(name, command, pattern=None, compatible=None):
        if not command[0]:
            record(name, "missing", "Executable not found")
            return
        result = probe(command)
        if result["status"] != "ok":
            record(name, result["status"], result["error"] or result["output"])
            return
        output = "\n".join((result["output"], result["error"])).strip()
        if pattern:
            match = re.search(pattern, output, re.MULTILINE)
            status = ("unverified" if not match else
                      "ready" if compatible(int(match[1])) else "incompatible")
        else:
            status = "ready"
        record(name, status, output)

    windows_x64 = (
        tools["host_os"] == "Windows"
        and tools["host_architecture"].lower() in {"amd64", "x86_64"}
    )
    record("platform", "ready" if windows_x64 else "incompatible",
           f'{tools["host_os"]} {tools["host_architecture"]}; requires Windows x86_64')
    bits = struct.calcsize("P") * 8
    python_ready = sys.version_info[:2] == (3, 13) and bits == 64
    record("python", "ready" if python_ready else "incompatible",
           f'{tools["python_version"]} ({bits}-bit); requires Python 3.13 x64')

    java = tools["java"]
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        java = str(Path(java_home) / "bin" / ("java.exe" if os.name == "nt" else "java"))
        if not Path(java).is_file():
            java = None
    javac = shutil.which("javac") if java and not Path(java).is_absolute() else None
    if java and Path(java).is_absolute():
        compiler = Path(java).with_name("javac.exe" if os.name == "nt" else "javac")
        javac = str(compiler) if compiler.is_file() else None
    check_command("java", [java, "-version"], r'version "(\d+)', lambda major: major == 17)
    check_command("javac", [javac, "-version"], r"^javac (\d+)", lambda major: major == 17)
    check_command("node", [tools["node"], "--version"], r"^v(\d+)\.", lambda major: major >= 22)

    # npm.cmd is a batch shim. Invoke npm's JS entry point directly so
    # paths with spaces need no cmd.exe quoting and the probe stays bounded.
    npm = tools["npm"]
    if npm and Path(npm).suffix.lower() == ".cmd":
        cli = Path(npm).parent / "node_modules/npm/bin/npm-cli.js"
        if not cli.is_file() or not tools["node"]:
            record("npm", "unverified", "Cannot locate npm CLI or Node for the npm.cmd shim")
        else:
            check_command("npm", [tools["node"], str(cli), "--version"],
                          r"^(\d+)\.\d+\.\d+", lambda major: major >= 7)
    else:
        check_command("npm", [npm, "--version"], r"^(\d+)\.\d+\.\d+",
                      lambda major: major >= 7)

    checks.update(assess_runtime_files(root))
    if check_pip:
        check_command("pip_consistency", [sys.executable, "-m", "pip", "check"])

    check_command("adb", [tools["adb"], "version"], r"^Android Debug Bridge version (\d+)", bool)
    check_command("emulator", [tools["emulator"], "-version"],
                  r"^Android emulator version (\d+)", bool)
    sdk = Path(tools["sdk_root"]) if tools["sdk_root"] else None
    suffix = ".exe" if os.name == "nt" else ""
    batch = ".bat" if os.name == "nt" else ""
    for name, relative in {
        "sdkmanager": f"cmdline-tools/latest/bin/sdkmanager{batch}",
        "avdmanager": f"cmdline-tools/latest/bin/avdmanager{batch}",
        "android_platform": "platforms/android-35/android.jar",
        "android_build_tools": f"build-tools/34.0.0/aapt2{suffix}",
        "system_image": f"system-images/android-{api}/google_apis/x86_64/system.img",
    }.items():
        record(name, "present" if sdk and (sdk / relative).is_file() else "missing", relative)

    if check_acceleration:
        check_command("acceleration", [tools["emulator"], "-accel-check"],
                      r"^accel:\s*([0-9]+)\s*$", lambda status: status == 0)
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk-root")
    parser.add_argument("--adb")
    parser.add_argument("--api", type=int, choices=(30, 34), default=34)
    parser.add_argument("--check-pip", action="store_true")
    parser.add_argument("--check-acceleration", action="store_true")
    parser.add_argument("--runtime-files", action="store_true")
    args = parser.parse_args()
    try:
        runtime_files = vars(args).pop("runtime_files")
        checks = assess_runtime_files() if runtime_files else assess_host(**vars(args))
    except AuditError as exc:
        parser.error(str(exc))
    print(json.dumps(checks, indent=2))


if __name__ == "__main__":
    main()
