"""
scanner.__main__ — Entrypoint for ``python -m scanner``.

Orchestrates the full daily dependency-scan run using Trivy:
  1. Fetch repositories
  2. Update local Trivy vulnerability database once
  3. Scan each repository
  4. Send SNS alert if vulnerabilities found
  5. Persist execution logs to MongoDB
"""
import os
import sys
import time
import datetime

from scanner import config
from scanner.alerting import send_alert
from scanner.config import TRIVY_CACHE_DIR, validate_scanner_config
from scanner.github import fetch_repositories
from scanner.k8s_jobs import (
    compute_available_job_slots,
    count_active_scan_jobs,
    get_k8s_job_status,
    is_in_cluster,
    load_scanner_cronjob_template,
    reconcile_oomkilled_remediation_jobs,
    resolve_namespace,
    spawn_repo_scan_job,
)
from scanner.logging_setup import logger
from scanner.repository import scan_repository
from scanner.storage import (
    close_mongo_client,
    load_scan_results_by_job_names,
    save_execution_logs,
)
from scanner.utils import run_cmd


def _run_parallel_fanout(repos):
    """Spawn per-repo scan Jobs paced by live cluster availability and wait for results."""
    ns = resolve_namespace()
    template = load_scanner_cronjob_template(namespace=ns)
    queue = list(repos)
    active_jobs = {}  # job_name -> repo_name
    completed_job_names = []
    failed_repos = []

    deadline = time.monotonic() + max(60, config.SCAN_FANOUT_MAX_WAIT_SECONDS)
    poll_interval = max(1, config.SCAN_FANOUT_POLL_SECONDS)

    logger.info(
        f"Starting parallel fan-out for {len(queue)} repositories "
        f"(hard_cap={config.MAX_CONCURRENT_SCAN_JOBS}, namespace={ns})."
    )

    while queue or active_jobs:
        # 1. Poll running jobs
        for job_name in list(active_jobs.keys()):
            repo_name = active_jobs[job_name]
            status = get_k8s_job_status(job_name, namespace=ns)
            if status in ("SUCCEEDED", "FAILED"):
                del active_jobs[job_name]
                if status == "SUCCEEDED":
                    completed_job_names.append(job_name)
                    logger.info(f"[{repo_name}] Parallel scan Job '{job_name}' succeeded.")
                else:
                    failed_repos.append(repo_name)
                    logger.warning(f"[{repo_name}] Parallel scan Job '{job_name}' failed.")

        # 2. Spawn new jobs up to available cluster slots
        if queue:
            try:
                total_active = count_active_scan_jobs(namespace=ns)
            except Exception as e:
                logger.warning(f"Failed to count active scan Jobs ({e}); using local active count.")
                total_active = len(active_jobs)

            slot_info = compute_available_job_slots(
                cpu_request=config.SCAN_JOB_CPU_REQUEST,
                mem_request=config.SCAN_JOB_MEMORY_REQUEST,
                active_jobs=total_active,
                hard_cap=config.MAX_CONCURRENT_SCAN_JOBS,
                namespace=ns,
            )
            slots = slot_info["available_new_slots"]
            if slots > 0:
                to_spawn = min(slots, len(queue))
                for _ in range(to_spawn):
                    repo = queue.pop(0)
                    job_name = spawn_repo_scan_job(repo, namespace=ns, template_job_spec=template)
                    if job_name:
                        active_jobs[job_name] = repo["full_name"]
                    else:
                        failed_repos.append(repo["full_name"])
            else:
                logger.info(
                    f"Parallel fan-out waiting ({len(queue)} queued, {len(active_jobs)} active, "
                    f"mode={slot_info['mode']}, reason={slot_info['reason']})."
                )

        if not queue and not active_jobs:
            break
        if time.monotonic() >= deadline:
            logger.warning(
                f"Parallel fan-out reached SCAN_FANOUT_MAX_WAIT_SECONDS "
                f"({len(queue)} still queued, {len(active_jobs)} still active)."
            )
            break
        time.sleep(poll_interval)

    if failed_repos:
        logger.warning(f"Parallel fan-out completed with {len(failed_repos)} failed repo(s): {failed_repos}")

    return load_scan_results_by_job_names(completed_job_names)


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

        # Determine whether to fan out into parallel per-repo Jobs
        use_fanout = (
            config.PARALLEL_SCAN_ENABLED
            and not config.PARALLEL_SCAN_WORKER
            and is_in_cluster()
            and len(repos) > 1
        )

        # Download the Trivy vulnerability DB once per run (skip if fan-out orchestrator or pre-cached worker)
        if use_fanout:
            logger.info("Parallel fan-out mode active; skipping local Trivy DB download in orchestrator.")
        elif config.SKIP_TRIVY_DB_UPDATE and os.path.isdir(os.path.join(TRIVY_CACHE_DIR, "db")):
            logger.info("SKIP_TRIVY_DB_UPDATE is set and Trivy DB cache exists; skipping update.")
        else:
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

        failed_repos = []
        if use_fanout:
            results = _run_parallel_fanout(repos)
        else:
            for index, repo in enumerate(repos, 1):
                logger.info(f"[{index}/{len(repos)}] Processing {repo['full_name']}...")
                res = scan_repository(repo)
                if res:
                    results.append(res)
                else:
                    failed_repos.append(repo["full_name"])

        if repos and not results:
            logger.error(
                f"All targeted repository scan(s) failed or timed out: "
                f"{failed_repos or [r['full_name'] for r in repos]}"
            )
            status = "FAILED"
            sys.exit(1)

        if not config.SKIP_SNS_ALERT:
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
        if not config.SKIP_EXECUTION_LOG:
            save_execution_logs(start_time, status, summary=_build_run_summary(results))
        close_mongo_client()


if __name__ == "__main__":
    main()
