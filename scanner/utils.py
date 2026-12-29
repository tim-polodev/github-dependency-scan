"""
scanner.utils — Generic helpers shared across scanner modules.
"""
import os
import re
import subprocess

from scanner.logging_setup import logger

_REDACT_PATTERNS = [
    (re.compile(r"https://x-access-token:[^@\s]+@"), "https://x-access-token:***@"),
    (re.compile(r"https://(?!x-access-token:\*\*\*@)[^:\s/@]+:[^@\s]+@github\.com"), "https://***@github.com"),
    (re.compile(r"(--nvdApiKey|--password|--token)\s+\S+"), r"\1 ***"),
]


def redact_secrets(text):
    """Mask tokens, credentials, and sensitive CLI flags in log output."""
    if not text:
        return text
    redacted = str(text)
    for pattern, replacement in _REDACT_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    github_token = os.getenv("GITHUB_TOKEN")
    if github_token:
        redacted = redacted.replace(github_token, "***")
    return redacted


def _default_cmd_timeout():
    try:
        from scanner.config import CMD_TIMEOUT_SECONDS
        return CMD_TIMEOUT_SECONDS
    except Exception:
        return 600


def run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None):
    """Run a subprocess command with timeout and redacted logging."""
    effective_timeout = _default_cmd_timeout() if timeout is None else timeout
    safe_cmd = redact_secrets(" ".join(str(part) for part in cmd))

    try:
        if capture:
            res = subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                check=False,
                timeout=effective_timeout,
            )
            stdout_str = redact_secrets(res.stdout.strip()) if res.stdout else ""
            stderr_str = redact_secrets(res.stderr.strip()) if res.stderr else ""
        else:
            logger.info(f"Executing: {safe_cmd}")
            res = subprocess.run(
                cmd,
                cwd=cwd,
                stdout=None,
                stderr=None,
                check=False,
                timeout=effective_timeout,
            )
            stdout_str = ""
            stderr_str = ""
    except subprocess.TimeoutExpired:
        logger.warning(f"Command timed out after {effective_timeout}s: {safe_cmd}")
        if check:
            raise
        return subprocess.CompletedProcess(
            cmd,
            returncode=124,
            stdout="",
            stderr="Command timed out",
        )

    if res.returncode != 0:
        logger.warning(
            f"Command failed: {safe_cmd} (Exit Code: {res.returncode})\n"
            f"Stdout: {stdout_str}\n"
            f"Stderr: {stderr_str}"
        )
        if check:
            raise subprocess.CalledProcessError(
                res.returncode,
                cmd,
                output=res.stdout if capture else "",
                stderr=res.stderr if capture else "",
            )
    return res


def get_severity_weight(severity_str):
    """Return the numeric weight for a severity string."""
    from scanner.config import SEVERITY_WEIGHTS  # local import avoids potential early-load issues
    if not severity_str:
        return 0
    return SEVERITY_WEIGHTS.get(severity_str.upper(), 0)
