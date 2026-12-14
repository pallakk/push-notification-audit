"""Lock an emulator so only one experiment uses it at a time."""

import re
from contextlib import contextmanager
from pathlib import Path

from .device import AuditError, ROOT


@contextmanager
def device_run_lock(
    serial, run_id, *,
    already_held=False,
    root=None, physical=False
):

    pattern = r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}" if physical else r"emulator-\d+"
    if not re.fullmatch(pattern, serial or "") or (physical and serial.startswith("emulator-")):
        raise AuditError("Invalid device serial")

    if not re.fullmatch(
        r"\d{8}T\d{6}Z_[a-f0-9]{10}", run_id
    ):
        raise AuditError("Invalid experiment ID")

    directory = (
        Path(root) if root is not None
        else ROOT / "runs"
    )

    directory.mkdir(parents=True, exist_ok=True)

    lock = directory / (f"physical-{serial.upper()}.lock" if physical else f"{serial}.lock")

    if already_held:

        if (
            not lock.is_file()
            or lock.read_text(
                encoding="ascii"
            ).strip() != run_id
        ):
            raise AuditError("Experiment lock ownership mismatch")

        yield
        return

    try:

        with lock.open("x", encoding="ascii") as stream:
            stream.write(run_id + "\n")

    except FileExistsError as exc:

        raise AuditError(
            f"Another experiment may be using {serial}. "
            f"Inspect {lock}. Do not remove an active lock."
        ) from exc

    try:

        yield

    finally:

        if lock.is_file():
            if lock.read_text(
                encoding="ascii"
            ).strip() == run_id:
                lock.unlink()
