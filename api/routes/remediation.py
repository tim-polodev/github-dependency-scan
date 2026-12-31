import logging
from fastapi import APIRouter, Query, HTTPException
from api import database

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/remediation/status", response_model=dict)
async def execution_status(
    repo_name: str = Query(None),
    repository: str = Query(None),
):
    """Get execution job status summary."""
    try:
        collection = database.db.get_collection("execution_logs")

        filter_query = {}
        repo_filter = repo_name or repository
        if repo_filter:
            filter_query["repo_name"] = {"$regex": repo_filter, "$options": "i"}

        logs = list(collection.find(filter_query).sort("start_time", -1).limit(20))

        total = collection.count_documents(filter_query)
        succeeded = collection.count_documents({**filter_query, "status": "SUCCESS"})
        failed = collection.count_documents({**filter_query, "status": "FAILED"})

        return {
            "total_jobs": total,
            "succeeded": succeeded,
            "failed": failed,
            "recent_jobs": [
                {
                    "job_id": log.get("job_id", ""),
                    "start_time": log.get("start_time"),
                    "end_time": log.get("end_time"),
                    "status": log.get("status", ""),
                }
                for log in logs[:10]
            ],
        }
    except Exception as e:
        logger.error(f"Error retrieving execution status: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve execution status")


@router.get("/remediation/ai-runs", response_model=dict)
async def list_ai_runs(
    repo_name: str = Query(None),
    limit: int = Query(30, ge=1, le=200),
):
    """List recent Tier-2 AI remediation runs without large raw stage_logs blobs."""
    try:
        collection = database.db.get_collection("ai_remediations")
        filter_query = {}
        if repo_name:
            filter_query["repo_name"] = {"$regex": repo_name, "$options": "i"}

        docs = list(collection.find(filter_query, {"_id": 0}).sort("timestamp", -1).limit(limit))
        runs = []
        for doc in docs:
            stage_logs = doc.get("stage_logs")
            runs.append({
                "repo_name": doc.get("repo_name", ""),
                "job_name": doc.get("job_name", ""),
                "timestamp": doc.get("timestamp", ""),
                "status": doc.get("status", "UNKNOWN"),
                "model": doc.get("model", ""),
                "fallback_used": bool(doc.get("fallback_used", False)),
                "retries": int(doc.get("retries") or 0),
                "input_tokens": int(doc.get("input_tokens") or 0),
                "output_tokens": int(doc.get("output_tokens") or 0),
                "total_tokens": int(doc.get("total_tokens") or 0),
                "max_tokens": int(doc.get("max_tokens") or 0),
                "duration_seconds": float(doc.get("duration_seconds") or 0.0),
                "gates": doc.get("gates") or {},
                "pr_url": doc.get("pr_url", ""),
                "failure_reason": (doc.get("failure_reason") or "")[:400],
                "has_stage_logs": isinstance(stage_logs, dict) and len(stage_logs) > 0,
            })
        return {"runs": runs, "count": len(runs)}
    except Exception as e:
        logger.error(f"Error retrieving AI remediation runs: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve AI remediation runs")


@router.get("/remediation/{job_id}/history", response_model=dict)
async def job_detail(job_id: str):
    """Get a single execution job detail with full logs."""
    try:
        collection = database.db.get_collection("execution_logs")

        job = collection.find_one({"job_id": job_id})

        if not job:
            raise HTTPException(status_code=404, detail="Job not found")

        return {
            "job_id": job.get("job_id", ""),
            "start_time": job.get("start_time"),
            "end_time": job.get("end_time"),
            "status": job.get("status", ""),
            "logs": job.get("logs", "")[:5000],
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error retrieving job {job_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve job")
