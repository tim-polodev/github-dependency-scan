"""
scanner.logging_setup — Centralised logging configuration for the dependency scanner.

Provides a shared ``logger`` and bounded ``log_buffer`` used across all modules.
``log_buffer`` captures execution logs for persistence to MongoDB.
"""
import io
import sys
import logging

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


def get_bounded_logs(max_chars=1_048_576):
    """Return captured logs capped at max_chars, keeping the most recent tail."""
    content = log_buffer.getvalue()
    if len(content) <= max_chars:
        return content
    marker = f"... [truncated {len(content) - max_chars} earlier chars] ...\n"
    keep = max(0, max_chars - len(marker))
    if keep == 0:
        return content[-max_chars:]
    return marker + content[-keep:]
