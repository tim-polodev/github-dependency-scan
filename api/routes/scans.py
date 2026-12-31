import logging
from datetime import datetime
from typing import List
from fastapi import APIRouter, Query, HTTPException
from bson import ObjectId
from api import database
from api.models import ScanMetadata, SeverityBreakdown

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/scans", response_model=List[ScanMetadata])
async def list_scans(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    repo_name: str = Query(None),
    start_date: str = Query(None),
    end_date: str = Query(None),
):
    """List scans with pagination and optional filtering."""
    try:
        collection = database.db.get_collection("scan_results")

        filter_query = {}
        if repo_name:
            filter_query["repo_name"] = {"$regex": repo_name, "$options": "i"}
        if start_date or end_date:
            date_filter = {}
            if start_date:
                date_filter["$gte"] = start_date
            if end_date:
                date_filter["$lte"] = end_date
            filter_query["timestamp"] = date_filter

        scans = list(
            collection.find(filter_query)
            .sort("timestamp", -1)
            .skip(offset)
            .limit(limit)
        )

        results = []
        for scan in scans:
            sb = scan.get("severity_breakdown", {})
            results.append(ScanMetadata(
                _id=str(scan["_id"]),
                repo_name=scan.get("repo_name", "unknown"),
                timestamp=scan.get("timestamp"),
                total_vulnerabilities=scan.get("total_vulnerabilities", 0),
                severity_breakdown=SeverityBreakdown(
                    CRITICAL=sb.get("CRITICAL", 0),
                    HIGH=sb.get("HIGH", 0),
                    MEDIUM=sb.get("MEDIUM", 0),
                    LOW=sb.get("LOW", 0),
                    INFO=sb.get("INFO", 0),
                    UNSPECIFIED=sb.get("UNSPECIFIED", 0),
                ),
                findings_count=len(scan.get("findings", [])),
            ))
        return results
    except Exception as e:
        logger.error(f"Error listing scans: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve scans")


@router.get("/scans/{scan_id}", response_model=dict)
async def get_scan(scan_id: str):
    """Retrieve a single scan with full details including findings."""
    try:
        collection = database.db.get_collection("scan_results")

        try:
            object_id = ObjectId(scan_id)
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid scan ID format")

        scan = collection.find_one({"_id": object_id})

        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")

        scan["_id"] = str(scan["_id"])
        return scan
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error retrieving scan {scan_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve scan")
