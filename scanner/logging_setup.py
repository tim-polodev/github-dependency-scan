"""
scanner.logging_setup — Centralised logging configuration for the dependency scanner.

Provides a shared ``logger`` and bounded ``log_buffer`` used across all modules.
``log_buffer`` captures execution logs for persistence to MongoDB.
"""
import datetime
import io
import json
import logging
import os
import sys

# In-memory buffer that accumulates the run log for MongoDB persistence
log_buffer = io.StringIO()

log_formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s')

stdout_handler = logging.StreamHandler(sys.stdout)
stdout_handler.setFormatter(log_formatter)

buffer_handler = logging.StreamHandler(log_buffer)
buffer_handler.setFormatter(log_formatter)

logging.basicConfig(
    level=logging.INFO,
    handlers=[
        stdout_handler,
        buffer_handler
    ]
)

logger = logging.getLogger("dependency-scanner")


def truncate_log_tail(content, max_chars=1_048_576):
    """Return content capped at max_chars, keeping the most recent tail."""
    text = str(content or "")
    if len(text) <= max_chars:
        return text
    marker = f"... [truncated {len(text) - max_chars} earlier chars] ...\n"
    keep = max(0, max_chars - len(marker))
    if keep == 0:
        return text[-max_chars:]
    return marker + text[-keep:]


def get_bounded_logs(max_chars=1_048_576):
    """Return captured logs capped at max_chars, keeping the most recent tail."""
    return truncate_log_tail(log_buffer.getvalue(), max_chars=max_chars)


def _utc_now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


class StageLogCollector:
    """Context manager that captures logger output for a single pipeline stage."""

    def __init__(self, max_chars=65536):
        self.max_chars = max_chars
        self.buffer = io.StringIO()
        self.handler = logging.StreamHandler(self.buffer)
        self.handler.setFormatter(log_formatter)
        self.started_at = ""
        self.ended_at = ""
        self.status = "SUCCESS"
        self._status_overridden = False

    def set_status(self, status):
        self.status = status
        self._status_overridden = True

    def __enter__(self):
        self.started_at = _utc_now_iso()
        logger.addHandler(self.handler)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.ended_at = _utc_now_iso()
        logger.removeHandler(self.handler)
        if exc_type is not None and not self._status_overridden:
            self.status = "FAILED"
        return False

    def to_dict(self, redact_fn=None):
        raw = self.buffer.getvalue()
        if redact_fn is not None:
            raw = redact_fn(raw)
        return {
            "status": self.status,
            "started_at": self.started_at,
            "ended_at": self.ended_at or _utc_now_iso(),
            "logs": truncate_log_tail(raw, max_chars=self.max_chars),
        }


def write_stage_log_file(stage_dir, stage_name, stage_dict):
    """Persist a stage log JSON artifact so downstream job containers can collect it."""
    try:
        os.makedirs(stage_dir, exist_ok=True)
        path = os.path.join(stage_dir, f"{stage_name}.json")
        with open(path, "w") as f:
            json.dump(stage_dict, f)
    except Exception as e:
        logger.warning(f"Failed to write stage log file for '{stage_name}': {str(e)}")


def read_stage_log_files(stage_dir):
    """Load all stage log JSON files from stage_dir into a dict keyed by stage name."""
    stages = {}
    if not stage_dir or not os.path.isdir(stage_dir):
        return stages
    try:
        for filename in sorted(os.listdir(stage_dir)):
            if not filename.endswith(".json"):
                continue
            stage_name = filename[:-5]
            path = os.path.join(stage_dir, filename)
            try:
                with open(path, "r") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    stages[stage_name] = data
            except Exception as e:
                logger.warning(f"Failed to read stage log file '{path}': {str(e)}")
    except Exception as e:
        logger.warning(f"Failed to scan stage log dir '{stage_dir}': {str(e)}")
    return stages
