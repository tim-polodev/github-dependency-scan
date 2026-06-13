import logging
from typing import List, Optional
from datetime import datetime, timedelta
from fastapi import APIRouter, Query, HTTPException
from api.database import db
from api.models import RemediationStatus

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/remediation/status", response_model=RemediationStatus)
async def remediation_status(
    repository: str = Query(None, description="Filter by repository name"),
):
    """Get remediation status summary."""
    try:
        collection = db.get_collection("scan_results")
        
        # Build filter
        filter_query = {"vulnerabilities": {"$exists": True}}
        if repository:
            filter_query["repository"] = repository
        
        # Get all scans with vulnerabilities
        scans = list(collection.find(filter_query))
        
        total_detected = 0
        total_resolved = 0
        pending = 0
        in_progress = 0
        total_time_to_fix = 0
        resolved_count = 0
        
        for scan in scans:
            for vuln in scan.get("vulnerabilities", []):
                total_detected += 1
                status = vuln.get("remediation_status", "pending")
                
                if status == "resolved":
                    total_resolved += 1
                    resolved_count += 1
                    
                    # Calculate time to fix if dates available
                    detected_at = vuln.get("detected_at")
                    resolved_at = vuln.get("resolved_at")
                    if detected_at and resolved_at:
                        delta = resolved_at - detected_at
                        total_time_to_fix += delta.days
                
                elif status == "in_progress":
                    in_progress += 1
                elif status == "pending":
                    pending += 1
        
        remediation_rate = (
            (total_resolved / total_detected * 100) if total_detected > 0 else 0
        )
        
        avg_time_to_fix = (
            (total_time_to_fix / resolved_count) if resolved_count > 0 else None
        )
        
        return RemediationStatus(
            total_detected=total_detected,
            total_resolved=total_resolved,
            pending=pending,
            in_progress=in_progress,
            remediation_rate_percent=round(remediation_rate, 2),
            avg_time_to_fix_days=avg_time_to_fix,
        )
    except Exception as e:
        logger.error(f"Error retrieving remediation status: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve remediation status")


@router.get("/remediation/{vulnerability_id}/history", response_model=dict)
async def remediation_history(vulnerability_id: str):
    """Get remediation history/timeline for a specific vulnerability."""
    try:
        collection = db.get_collection("scan_results")
        
        # Find vulnerability in any scan
        scan = collection.find_one({
            "vulnerabilities._id": vulnerability_id
        })
        
        if not scan:
            raise HTTPException(status_code=404, detail="Vulnerability not found")
        
        # Find the specific vulnerability
        vulnerability = None
        for vuln in scan.get("vulnerabilities", []):
            if str(vuln.get("_id")) == vulnerability_id:
                vulnerability = vuln
                break
        
        if not vulnerability:
            raise HTTPException(status_code=404, detail="Vulnerability not found")
        
        # Build timeline
        timeline = {
            "vulnerability_id": vulnerability_id,
            "cve_id": vulnerability.get("cve_id", ""),
            "component": vulnerability.get("component", ""),
            "timeline": []
        }
        
        # Add events
        if vulnerability.get("detected_at"):
            timeline["timeline"].append({
                "event": "detected",
                "timestamp": vulnerability["detected_at"],
                "details": f"Vulnerability detected in {vulnerability.get('component', 'unknown')}"
            })
        
        if vulnerability.get("remediation_started_at"):
            timeline["timeline"].append({
                "event": "remediation_started",
                "timestamp": vulnerability["remediation_started_at"],
                "details": "Remediation effort started"
            })
        
        if vulnerability.get("resolved_at"):
            timeline["timeline"].append({
                "event": "resolved",
                "timestamp": vulnerability["resolved_at"],
                "details": f"Vulnerability resolved"
            })
        
        # Sort timeline by timestamp
        timeline["timeline"] = sorted(
            timeline["timeline"],
            key=lambda x: x["timestamp"]
        )
        
        return timeline
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error retrieving remediation history: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve remediation history")
