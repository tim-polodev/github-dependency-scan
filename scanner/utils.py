"""
scanner.utils — Generic helpers shared across scanner modules.
"""
import subprocess

from scanner.logging_setup import logger


def run_cmd(cmd, cwd=None, check=True, capture=True):
    """Run a subprocess command, optionally capturing output or streaming it live to console."""
    if capture:
        res = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False
        )
        stdout_str = res.stdout.strip() if res.stdout else ''
        stderr_str = res.stderr.strip() if res.stderr else ''
    else:
        logger.info(f"Executing: {' '.join(cmd)}")
        res = subprocess.run(
            cmd,
            cwd=cwd,
            stdout=None,
            stderr=None,
            check=False
        )
        stdout_str = ""
        stderr_str = ""

    if res.returncode != 0:
        logger.warning(
            f"Command failed: {' '.join(cmd)} (Exit Code: {res.returncode})\n"
            f"Stdout: {stdout_str}\n"
            f"Stderr: {stderr_str}"
        )
        if check:
            raise subprocess.CalledProcessError(res.returncode, cmd, output=res.stdout if capture else "", stderr=res.stderr if capture else "")
    return res


def get_severity_weight(severity_str):
    """Return the numeric weight for a severity string."""
    from scanner.config import SEVERITY_WEIGHTS  # local import avoids potential early-load issues
    if not severity_str:
        return 0
    return SEVERITY_WEIGHTS.get(severity_str.upper(), 0)
