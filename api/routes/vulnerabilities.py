import logging
from datetime import datetime
from typing import List
from fastapi import APIRouter, Query, HTTPException
from api import database
from api.models import VulnerabilityItem, VulnerabilitySummary

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/vulnerabilities", response_model=dict)
async def list_vulnerabilities(
    severity: str = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: str = Query(None),
    repo_name: str = Query(None),
):
    """List vulnerabilities flattened from scan findings."""
    try:
        collection = database.db.get_collection("scan_results")

        # Build filter
        filter_query = {}
        if repo_name:
            filter_query["repo_name"] = {"$regex": repo_name, "$options": "i"}

        # Fetch scans
        scans = list(
            collection.find(filter_query)
            .sort("timestamp", -1)
        )

        # Flatten findings
        vulnerabilities = []
        for scan in scans:
            for finding in scan.get("findings", []):
                f_severity = finding.get("severity", "").upper()
                f_cve = finding.get("cve", "")
                f_dep = finding.get("dependency", "")

                # Apply filters
                if severity:
                    sev_list = [s.strip().upper() for s in severity.split(",")]
                    if f_severity not in sev_list:
                        continue
                if search:
                    if not (search.lower() in f_cve.lower() or
                            search.lower() in f_dep.lower()):
                        continue

                vulnerabilities.append({
                    "vulnerability_id": f"{str(scan['_id'])}_{finding.get('cve', '')}",
                    "cve": f_cve,
                    "dependency": f_dep,
                    "severity": f_severity,
                    "cvssv3_score": finding.get("cvssv3_score", 0),
                    "description": (finding.get("description", "") or "")[:300],
                    "repo_name": scan.get("repo_name", ""),
                    "detected_at": scan.get("timestamp"),
                })

        total = len(vulnerabilities)
        paged = vulnerabilities[offset:offset + limit]

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "vulnerabilities": paged,
        }
    except Exception as e:
        logger.error(f"Error listing vulnerabilities: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve vulnerabilities")


@router.get("/vulnerabilities/summary", response_model=VulnerabilitySummary)
async def vulnerability_summary():
    """Get aggregated vulnerability counts by severity across all scans."""
    try:
        collection = database.db.get_collection("scan_results")

        total = 0
        critical = 0
        high = 0
        medium = 0
        low = 0

        scans = collection.find({})
        for scan in scans:
            sb = scan.get("severity_breakdown", {})
            critical += sb.get("CRITICAL", 0)
            high += sb.get("HIGH", 0)
            medium += sb.get("MEDIUM", 0)
            low += sb.get("LOW", 0)
            total += scan.get("total_vulnerabilities", 0)

        return VulnerabilitySummary(
            total=total,
            critical=critical,
            high=high,
            medium=medium,
            low=low,
        )
    except Exception as e:
        logger.error(f"Error generating vulnerability summary: {e}")
        raise HTTPException(status_code=500, detail="Failed to generate summary")
