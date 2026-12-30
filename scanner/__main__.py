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
from scanner.k8s_jobs import reconcile_oomkilled_remediation_jobs
from scanner.logging_setup import logger
from scanner.repository import scan_repository
from scanner.storage import save_execution_logs, close_mongo_client
from scanner.utils import run_cmd


def _build_run_summary(results):
    severity_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "UNSPECIFIED": 0}
    repos_vulnerable = 0
    total_vulns = 0
    prs_created = 0
    ai_jobs_spawned = 0

    for item in results:
        findings = item.get("findings") or []
        if findings:
            repos_vulnerable += 1
        total_vulns += len(findings)
        sb = item.get("severity_breakdown") or {}
        for sev in severity_totals:
            severity_totals[sev] += int(sb.get(sev, 0) or 0)
        action = (item.get("remediation") or {}).get("action")
        if action == "pr_created":
            prs_created += 1
        elif action == "ai_job_spawned":
            ai_jobs_spawned += 1

    return {
        "repos_scanned": len(results),
        "repos_vulnerable": repos_vulnerable,
        "total_vulnerabilities": total_vulns,
        "severity_breakdown": severity_totals,
        "prs_created": prs_created,
        "ai_jobs_spawned": ai_jobs_spawned,
    }


def main():
    start_time = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    status = "SUCCESS"
    results = []

    validate_scanner_config()
    logger.info("Starting Daily Trivy Dependency Scan...")

    try:
        try:
            reconcile_oomkilled_remediation_jobs()
        except Exception as e:
            logger.warning(f"OOMKilled AI remediation Job reconciliation failed: {str(e)}")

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
        save_execution_logs(start_time, status, summary=_build_run_summary(results))
        close_mongo_client()


if __name__ == "__main__":
    main()
