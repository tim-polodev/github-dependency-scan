import logging
from fastapi import APIRouter, Query, HTTPException
from api import database

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/remediation/status", response_model=dict)
async def execution_status(
    repo_name: str = Query(None),
):
    """Get execution job status summary."""
    try:
        collection = database.db.get_collection("execution_logs")

        filter_query = {}
        if repo_name:
            filter_query["repo_name"] = {"$regex": repo_name, "$options": "i"}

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
