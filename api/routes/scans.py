import logging
from datetime import datetime
from typing import List
from fastapi import APIRouter, Query, HTTPException
from bson import ObjectId
from api.database import db
from api.models import ScanMetadata

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/scans", response_model=List[ScanMetadata])
async def list_scans(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    start_date: datetime = Query(None),
    end_date: datetime = Query(None),
    repository: str = Query(None),
):
    """List scans with pagination and optional filtering."""
    try:
        collection = db.get_collection("scan_results")
        
        # Build filter query
        filter_query = {}
        if start_date or end_date:
            date_filter = {}
            if start_date:
                date_filter["$gte"] = start_date
            if end_date:
                date_filter["$lte"] = end_date
            filter_query["timestamp"] = date_filter
        
        if repository:
            filter_query["repository"] = repository
        
        # Query scans
        scans = list(
            collection.find(filter_query)
            .sort("timestamp", -1)
            .skip(offset)
            .limit(limit)
        )
        
        return [
            ScanMetadata(
                _id=str(scan["_id"]),
                timestamp=scan.get("timestamp"),
                repository=scan.get("repository", "unknown"),
                duration_seconds=scan.get("duration_seconds", 0),
                total_vulnerabilities=scan.get("total_vulnerabilities", 0),
                critical_count=scan.get("critical_count", 0),
                high_count=scan.get("high_count", 0),
                medium_count=scan.get("medium_count", 0),
                low_count=scan.get("low_count", 0),
            )
            for scan in scans
        ]
    except Exception as e:
        logger.error(f"Error listing scans: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve scans")


@router.get("/scans/{scan_id}", response_model=dict)
async def get_scan(scan_id: str):
    """Retrieve a single scan with full details."""
    try:
        collection = db.get_collection("scan_results")
        
        # Validate scan_id is a valid MongoDB ObjectId
        try:
            object_id = ObjectId(scan_id)
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid scan ID format")
        
        scan = collection.find_one({"_id": object_id})
        
        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        # Convert ObjectId to string for JSON serialization
        scan["_id"] = str(scan["_id"])
        return scan
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error retrieving scan {scan_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve scan")
