"""Launch a prepared Windows emulator without inheriting terminal handles."""

import argparse
import subprocess
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("log_prefix", type=Path)
    parser.add_argument("launch_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Detached managed emulator startup requires Windows")
    try:
        with (
            args.log_prefix.with_suffix(".stdout.log").open("xb") as stdout,
            args.log_prefix.with_suffix(".stderr.log").open("xb") as stderr,
        ):
            process = subprocess.Popen(
                [str(args.executable), *args.launch_args],
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                close_fds=True,
                creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
            )
    except OSError as exc:
        parser.exit(2, f"[FAIL] Could not launch the managed emulator: {exc}\n")
    print(process.pid)


if __name__ == "__main__":
    main()
