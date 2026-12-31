"""
scanner.storage — MongoDB persistence for scan results and execution logs.
"""
import sys
import datetime

from pymongo import MongoClient

from scanner.config import (
    MONGO_URI,
    MONGO_DB,
    MONGO_COLLECTION,
    MONGO_LOGS_COLLECTION,
    AI_REMEDIATION_COLLECTION,
    MONGO_REPO_SETTINGS_COLLECTION,
    MONGO_GLOBAL_SETTINGS_COLLECTION,
    MAX_LOG_BUFFER_CHARS,
)
from scanner.logging_setup import logger, get_bounded_logs

_mongo_client = None


def _get_mongo_client():
    """Return a lazily initialized shared MongoClient instance."""
    global _mongo_client
    if _mongo_client is None:
        _mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    return _mongo_client


def close_mongo_client():
    """Close the shared MongoClient if it was initialized."""
    global _mongo_client
    if _mongo_client is not None:
        try:
            _mongo_client.close()
        except Exception:
            pass
        _mongo_client = None


def _compute_duration_seconds(start_time, end_dt):
    """Compute elapsed seconds between ISO start_time and end_dt, returning 0.0 on parse error."""
    try:
        start_dt = datetime.datetime.fromisoformat(str(start_time).replace("Z", "+00:00"))
        return round(max(0.0, (end_dt - start_dt).total_seconds()), 1)
    except Exception:
        return 0.0


def save_to_mongodb(result):
    """Save scan results to MongoDB if MONGO_URI is configured."""
    if not MONGO_URI:
        return

    try:
        client = _get_mongo_client()
        db = client[MONGO_DB]
        collection = db[MONGO_COLLECTION]

        doc = {
            "repo_name": result["repo_name"],
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "total_vulnerabilities": len(result["findings"]),
            "severity_breakdown": result["severity_breakdown"],
            "findings": result["findings"],
            "remediation": result.get("remediation") or {},
        }
        if result.get("stage_logs"):
            doc["stage_logs"] = result["stage_logs"]
        if result.get("trigger_mode"):
            doc["trigger_mode"] = result["trigger_mode"]
        if result.get("job_name"):
            doc["job_name"] = result["job_name"]

        collection.insert_one(doc)
        logger.info(f"Scan report for {result['repo_name']} successfully saved to MongoDB.")
    except Exception as e:
        logger.error(f"Failed to save report to MongoDB for {result['repo_name']}: {str(e)}")


def save_execution_logs(start_time, status, summary=None):
    """Save bounded execution logs and optional summary metrics to MongoDB if MONGO_URI is configured."""
    if not MONGO_URI:
        return

    try:
        client = _get_mongo_client()
        db = client[MONGO_DB]
        collection = db[MONGO_LOGS_COLLECTION]

        now = datetime.datetime.now(datetime.timezone.utc)
        doc = {
            "job_id": f"job_{now.strftime('%Y%m%d_%H%M%S')}",
            "start_time": start_time,
            "end_time": now.isoformat().replace("+00:00", "Z"),
            "duration_seconds": _compute_duration_seconds(start_time, now),
            "status": status,
            "logs": get_bounded_logs(MAX_LOG_BUFFER_CHARS),
        }
        if isinstance(summary, dict):
            doc.update(summary)

        collection.insert_one(doc)
        print(f"Execution logs successfully saved to MongoDB (Collection: {MONGO_LOGS_COLLECTION}).")
    except Exception as e:
        print(f"Failed to save execution logs to MongoDB: {str(e)}", file=sys.stderr)


def get_repo_ai_settings(repo_name):
    """Load merged global AI defaults + per-repo overrides + AGENTS.md from MongoDB.

    Returns an empty dict when MONGO_URI is unset or the lookup fails so scans never block.
    """
    if not MONGO_URI or not repo_name:
        return {}

    try:
        client = _get_mongo_client()
        db = client[MONGO_DB]

        merged = {}
        global_doc = db[MONGO_GLOBAL_SETTINGS_COLLECTION].find_one({"_id": "ai_defaults"})
        if isinstance(global_doc, dict):
            global_ai = global_doc.get("ai_settings") or {}
            if isinstance(global_ai, dict):
                for key, val in global_ai.items():
                    if val is not None and val != "":
                        merged[key] = val

        repo_doc = db[MONGO_REPO_SETTINGS_COLLECTION].find_one({"repo_name": repo_name})
        if isinstance(repo_doc, dict):
            repo_ai = repo_doc.get("ai_settings") or {}
            if isinstance(repo_ai, dict):
                for key, val in repo_ai.items():
                    if val is not None and val != "":
                        merged[key] = val
            agents_md = repo_doc.get("agents_md")
            if isinstance(agents_md, str) and agents_md.strip():
                merged["agents_md"] = agents_md

        return merged
    except Exception as e:
        logger.warning(f"[{repo_name}] Failed to load centralized AI settings from MongoDB: {str(e)}")
        return {}


def has_ai_remediation_record(job_name):
    """Return True if an AI remediation audit record already exists for job_name."""
    if not MONGO_URI or not job_name:
        return False

    try:
        client = _get_mongo_client()
        collection = client[MONGO_DB][AI_REMEDIATION_COLLECTION]
        return collection.find_one({"job_name": job_name}, {"_id": 1}) is not None
    except Exception as e:
        logger.warning(f"Failed to check existing AI remediation record for job '{job_name}': {str(e)}")
        return False


def save_ai_remediation_record(record):
    """Persist an AI remediation audit telemetry document to MongoDB if MONGO_URI is set."""
    if not MONGO_URI:
        return

    try:
        client = _get_mongo_client()
        db = client[MONGO_DB]
        collection = db[AI_REMEDIATION_COLLECTION]

        doc = dict(record or {})
        doc.setdefault(
            "timestamp",
            datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        collection.insert_one(doc)
        logger.info(
            f"[{doc.get('repo_name', 'unknown')}] Saved AI remediation audit record "
            f"(status={doc.get('status')}) to {AI_REMEDIATION_COLLECTION}."
        )
    except Exception as e:
        logger.error(f"Failed to save AI remediation audit record to MongoDB: {str(e)}")


def load_scan_results_by_job_names(job_names):
    """Load scan result documents produced by parallel worker Jobs."""
    names = [n for n in (job_names or []) if n]
    if not MONGO_URI or not names:
        return []
    try:
        client = _get_mongo_client()
        collection = client[MONGO_DB][MONGO_COLLECTION]
        return list(collection.find({"job_name": {"$in": names}}, {"_id": 0}))
    except Exception as e:
        logger.warning(f"Failed to load parallel worker scan results: {str(e)}")
        return []
