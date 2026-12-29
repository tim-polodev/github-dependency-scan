"""
scanner.__main__ — Entrypoint for ``python -m scanner``.

Orchestrates the full daily dependency-scan run using Trivy:
  1. Fetch repositories
  2. Update local Trivy vulnerability database once
  3. Scan each repository
  4. Send SNS alert if vulnerabilities found
  5. Persist execution logs to MongoDB
"""
import sys
import datetime

from scanner.alerting import send_alert
from scanner.config import TRIVY_CACHE_DIR, validate_scanner_config
from scanner.github import fetch_repositories
from scanner.logging_setup import logger
from scanner.repository import scan_repository
from scanner.storage import save_execution_logs, close_mongo_client
from scanner.utils import run_cmd


def main():
    start_time = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    status = "SUCCESS"

    validate_scanner_config()
    logger.info("Starting Daily Trivy Dependency Scan...")

    try:
        try:
            repos = fetch_repositories()
        except Exception as e:
            logger.error(f"Initialization failure: {str(e)}")
            status = "FAILED"
            sys.exit(1)

        # Download the Trivy vulnerability DB once per run
        logger.info("Updating local Trivy vulnerability database cache...")
        update_cmd = [
            "trivy", "fs",
            "--download-db-only",
            "--cache-dir", TRIVY_CACHE_DIR,
        ]
        try:
            run_cmd(update_cmd, capture=False, timeout=300)
            logger.info("Trivy database cache update completed successfully.")
        except Exception as e:
            logger.warning(
                f"Trivy database cache update failed: {str(e)}. "
                "Attempting scanning run with existing cached data..."
            )

        results = []
        for index, repo in enumerate(repos, 1):
            logger.info(f"[{index}/{len(repos)}] Processing {repo['full_name']}...")
            res = scan_repository(repo)
            if res:
                results.append(res)

        send_alert(results)
        logger.info("Daily scanning job complete.")
    except SystemExit as e:
        if e.code != 0:
            status = "FAILED"
        raise
    except Exception as e:
        logger.error(f"Unexpected execution failure: {str(e)}")
        status = "FAILED"
        raise
    finally:
        save_execution_logs(start_time, status)
        close_mongo_client()


if __name__ == "__main__":
    main()
