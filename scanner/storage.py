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
            "findings": result["findings"]
        }

        collection.insert_one(doc)
        logger.info(f"Scan report for {result['repo_name']} successfully saved to MongoDB.")
    except Exception as e:
        logger.error(f"Failed to save report to MongoDB for {result['repo_name']}: {str(e)}")


def save_execution_logs(start_time, status):
    """Save bounded execution logs to MongoDB if MONGO_URI is configured."""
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
            "status": status,
            "logs": get_bounded_logs(MAX_LOG_BUFFER_CHARS),
        }

        collection.insert_one(doc)
        print(f"Execution logs successfully saved to MongoDB (Collection: {MONGO_LOGS_COLLECTION}).")
    except Exception as e:
        print(f"Failed to save execution logs to MongoDB: {str(e)}", file=sys.stderr)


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
