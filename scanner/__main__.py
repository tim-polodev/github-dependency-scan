"""
scanner.__main__ — Entrypoint for ``python -m scanner``.

Orchestrates the full daily dependency-scan run:
  1. Fetch repositories
  2. Scan each repository
  3. Send SNS alert if vulnerabilities found
  4. Persist execution logs to MongoDB
"""
import sys
import datetime

from scanner.alerting import send_alert
from scanner.config import DATA_DIR, NVD_API_KEY, NVD_API_ENDPOINT
from scanner.github import fetch_repositories
from scanner.logging_setup import logger
from scanner.repository import scan_repository
from scanner.storage import save_execution_logs
from scanner.utils import run_cmd


def main():
    start_time = datetime.datetime.utcnow().isoformat() + "Z"
    status = "SUCCESS"

    logger.info("Starting Daily OWASP Dependency-Check scan...")

    try:
        try:
            repos = fetch_repositories()
        except Exception as e:
            logger.error(f"Initialization failure: {str(e)}")
            status = "FAILED"
            sys.exit(1)

        # Run a single database update check at the start of the execution
        logger.info("Updating local vulnerability database cache...")
        update_cmd = [
            "dependency-check.sh",
            "--updateonly",
            "--data", DATA_DIR
        ]
        if NVD_API_KEY:
            update_cmd.extend(["--nvdApiKey", NVD_API_KEY])
        if NVD_API_ENDPOINT:
            update_cmd.extend(["--nvdApiEndpoint", NVD_API_ENDPOINT])

        try:
            run_cmd(update_cmd, capture=False)
            logger.info("Database cache update completed successfully.")
        except Exception as e:
            logger.warning(
                f"Database cache update failed: {str(e)}. "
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


if __name__ == "__main__":
    main()
