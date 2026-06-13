import logging
from typing import List
from fastapi import APIRouter, Query, HTTPException
from api.database import db
from api.models import VulnerabilitySummary

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/vulnerabilities", response_model=dict)
async def list_vulnerabilities(
    severity: str = Query(None, description="Comma-separated severity levels (CRITICAL,HIGH,MEDIUM,LOW)"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: str = Query(None, description="Search by CVE ID or component name"),
    status: str = Query(None, description="Remediation status (pending, in_progress, resolved)"),
):
    """List vulnerabilities with filtering and pagination."""
    try:
        collection = db.get_collection("scan_results")
        
        # Build filter query
        filter_query = {"vulnerabilities": {"$exists": True}}
        
        vuln_filters = []
        if severity:
            severity_list = [s.strip().upper() for s in severity.split(",")]
            vuln_filters.append({"severity": {"$in": severity_list}})
        
        if search:
            vuln_filters.append({
                "$or": [
                    {"cve_id": {"$regex": search, "$options": "i"}},
                    {"component": {"$regex": search, "$options": "i"}}
                ]
            })
        
        if status:
            vuln_filters.append({"remediation_status": status})
        
        if vuln_filters:
            filter_query["vulnerabilities"] = {"$elemMatch": {"$and": vuln_filters}}
        
        # Get total count
        total = collection.count_documents(filter_query)
        
        # Fetch scans with vulnerabilities
        scans = list(
            collection.find(filter_query)
            .sort("timestamp", -1)
            .skip(offset)
            .limit(limit)
        )
        
        # Flatten vulnerabilities from scans
        vulnerabilities = []
        for scan in scans:
            for vuln in scan.get("vulnerabilities", []):
                # Apply filters to individual vulnerabilities
                if severity:
                    if vuln.get("severity") not in severity_list:
                        continue
                if search:
                    if not (search.lower() in vuln.get("cve_id", "").lower() or 
                           search.lower() in vuln.get("component", "").lower()):
                        continue
                if status:
                    if vuln.get("remediation_status") != status:
                        continue
                
                vulnerabilities.append({
                    "vulnerability_id": str(vuln.get("_id", "")),
                    "cve_id": vuln.get("cve_id", ""),
                    "severity": vuln.get("severity", ""),
                    "component": vuln.get("component", ""),
                    "description": vuln.get("description", ""),
                    "remediation_status": vuln.get("remediation_status", "pending"),
                    "detected_at": vuln.get("detected_at"),
                    "resolved_at": vuln.get("resolved_at"),
                })
        
        return {
            "total": len(vulnerabilities),
            "limit": limit,
            "offset": offset,
            "vulnerabilities": vulnerabilities[:limit]
        }
    except Exception as e:
        logger.error(f"Error listing vulnerabilities: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve vulnerabilities")


@router.get("/vulnerabilities/summary", response_model=VulnerabilitySummary)
async def vulnerability_summary():
    """Get aggregated vulnerability counts by severity."""
    try:
        collection = db.get_collection("scan_results")
        
        # Aggregate all vulnerabilities
        pipeline = [
            {"$match": {"vulnerabilities": {"$exists": True}}},
            {"$unwind": "$vulnerabilities"},
            {
                "$group": {
                    "_id": "$vulnerabilities.severity",
                    "count": {"$sum": 1}
                }
            }
        ]
        
        results = list(collection.aggregate(pipeline))
        
        # Build summary
        summary = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
        
        total = 0
        for result in results:
            severity = result["_id"].lower() if result["_id"] else "unknown"
            count = result["count"]
            total += count
            
            if severity in summary:
                summary[severity] = count
        
        return VulnerabilitySummary(
            total=total,
            critical=summary["critical"],
            high=summary["high"],
            medium=summary["medium"],
            low=summary["low"],
        )
    except Exception as e:
        logger.error(f"Error generating vulnerability summary: {e}")
        raise HTTPException(status_code=500, detail="Failed to generate summary")
