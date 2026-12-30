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
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1***"),
]

_SECRET_ENV_SUFFIXES = ("_API_KEY", "_TOKEN", "_SECRET")


def redact_secrets(text):
    """Mask tokens, credentials, Bearer headers, and secret env values in log output."""
    if not text:
        return text
    redacted = str(text)
    for pattern, replacement in _REDACT_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    for env_name, env_val in os.environ.items():
        if env_val and len(env_val) >= 8 and (
            env_name == "GITHUB_TOKEN" or env_name.endswith(_SECRET_ENV_SUFFIXES)
        ):
            redacted = redacted.replace(env_val, "***")
    return redacted


def _default_cmd_timeout():
    try:
        from scanner.config import CMD_TIMEOUT_SECONDS
        return CMD_TIMEOUT_SECONDS
    except Exception:
        return 600


def run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None, env=None):
    """Run a subprocess command with timeout, optional env, and redacted logging."""
    effective_timeout = _default_cmd_timeout() if timeout is None else timeout
    safe_cmd_parts = [redact_secrets(str(part)) for part in cmd]
    safe_cmd = " ".join(safe_cmd_parts)

    try:
        if capture:
            res = subprocess.run(
                cmd,
                cwd=cwd,
                env=env,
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
                env=env,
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
            raise subprocess.TimeoutExpired(safe_cmd_parts, effective_timeout) from None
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
                safe_cmd_parts,
                output=stdout_str,
                stderr=stderr_str,
            )
    return res


def get_severity_weight(severity_str):
    """Return the numeric weight for a severity string."""
    from scanner.config import SEVERITY_WEIGHTS  # local import avoids potential early-load issues
    if not severity_str:
        return 0
    return SEVERITY_WEIGHTS.get(severity_str.upper(), 0)
