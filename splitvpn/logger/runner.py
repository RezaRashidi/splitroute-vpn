"""Subprocess command execution with automatic duration, error & redacted logging."""

from __future__ import annotations

import subprocess
import time

from .writer import log_entry


def run_logged(
    cmd: list[str],
    *,
    check: bool = True,
    timeout: int = 25,
    profile: str | None = None,
    category: str = "cmd",
    log_success: bool = True,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute a subprocess command and log command, exit code, duration, and errors."""
    t0 = time.monotonic()
    try:
        res = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        dur = int((time.monotonic() - t0) * 1000)
        log_entry(
            "ERROR",
            category,
            f"Command timed out after {timeout}s",
            profile=profile,
            command=cmd,
            returncode=124,
            duration_ms=dur,
            stderr=str(exc.stderr or ""),
        )
        raise
    except OSError as exc:
        dur = int((time.monotonic() - t0) * 1000)
        log_entry(
            "ERROR",
            category,
            f"OS execution error: {exc}",
            profile=profile,
            command=cmd,
            returncode=127,
            duration_ms=dur,
        )
        raise

    dur = int((time.monotonic() - t0) * 1000)
    if res.returncode != 0:
        level = "ERROR" if check else "WARN"
        if check or res.stderr.strip():
            log_entry(
                level,
                category,
                f"Command exited with code {res.returncode}",
                profile=profile,
                command=cmd,
                returncode=res.returncode,
                duration_ms=dur,
                stdout=res.stdout,
                stderr=res.stderr,
            )
        if check:
            raise subprocess.CalledProcessError(res.returncode, cmd, output=res.stdout, stderr=res.stderr)
    elif log_success:
        log_entry(
            "CMD",
            category,
            "ok",
            profile=profile,
            command=cmd,
            returncode=0,
            duration_ms=dur,
            stdout=res.stdout if len(res.stdout) < 400 else None,
        )
    return res
