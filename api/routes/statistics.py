import logging
from datetime import datetime, timedelta
from typing import List
from fastapi import APIRouter, Query, HTTPException
from api.database import db
from api.models import TrendPoint, RepositoryStats

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/statistics/trends", response_model=List[TrendPoint])
async def vulnerability_trends(
    days: int = Query(30, ge=1, le=365),
    start_date: datetime = Query(None),
    end_date: datetime = Query(None),
):
    """Get daily vulnerability trend data."""
    try:
        collection = db.get_collection("scan_results")
        
        # Determine date range
        if not end_date:
            end_date = datetime.utcnow()
        if not start_date:
            start_date = end_date - timedelta(days=days)
        
        # Pipeline to get daily counts
        pipeline = [
            {
                "$match": {
                    "timestamp": {"$gte": start_date, "$lte": end_date},
                    "vulnerabilities": {"$exists": True}
                }
            },
            {"$unwind": "$vulnerabilities"},
            {
                "$group": {
                    "_id": {
                        "date": {"$dateToString": {"format": "%Y-%m-%d", "date": "$timestamp"}},
                        "severity": "$vulnerabilities.severity"
                    },
                    "count": {"$sum": 1}
                }
            },
            {"$sort": {"_id.date": 1}}
        ]
        
        results = list(collection.aggregate(pipeline))
        
        # Organize by date
        trends_by_date = {}
        for result in results:
            date_str = result["_id"]["date"]
            severity = result["_id"]["severity"].lower() if result["_id"]["severity"] else "unknown"
            count = result["count"]
            
            if date_str not in trends_by_date:
                trends_by_date[date_str] = {
                    "date": date_str,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "total": 0
                }
            
            if severity in trends_by_date[date_str]:
                trends_by_date[date_str][severity] = count
            trends_by_date[date_str]["total"] += count
        
        # Convert to list of TrendPoint objects
        trend_points = [
            TrendPoint(**trend_data)
            for trend_data in sorted(trends_by_date.values(), key=lambda x: x["date"])
        ]
        
        return trend_points
    except Exception as e:
        logger.error(f"Error retrieving vulnerability trends: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve trends")


@router.get("/statistics/by_repo", response_model=List[RepositoryStats])
async def repository_statistics():
    """Get per-repository vulnerability breakdown."""
    try:
        collection = db.get_collection("scan_results")
        
        # Pipeline to get per-repo stats
        pipeline = [
            {
                "$match": {"vulnerabilities": {"$exists": True}}
            },
            {"$unwind": "$vulnerabilities"},
            {
                "$group": {
                    "_id": {
                        "repository": "$repository",
                        "severity": "$vulnerabilities.severity"
                    },
                    "count": {"$sum": 1}
                }
            }
        ]
        
        results = list(collection.aggregate(pipeline))
        
        # Organize by repository
        repo_stats = {}
        for result in results:
            repo = result["_id"].get("repository", "unknown")
            severity = result["_id"].get("severity", "unknown")
            count = result["count"]
            
            if repo not in repo_stats:
                repo_stats[repo] = {
                    "repository": repo,
                    "total_vulnerabilities": 0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0
                }
            
            severity_lower = severity.lower() if severity else "unknown"
            if severity_lower in repo_stats[repo]:
                repo_stats[repo][severity_lower] = count
            repo_stats[repo]["total_vulnerabilities"] += count
        
        # Convert to list of RepositoryStats
        stats_list = [
            RepositoryStats(**repo_data)
            for repo_data in repo_stats.values()
        ]
        
        # Sort by total vulnerabilities descending
        stats_list.sort(key=lambda x: x.total_vulnerabilities, reverse=True)
        
        return stats_list
    except Exception as e:
        logger.error(f"Error retrieving repository statistics: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve statistics")


@router.get("/statistics/remediation_rate", response_model=dict)
async def remediation_rate_statistics():
    """Get overall remediation rate and metrics."""
    try:
        collection = db.get_collection("scan_results")
        
        pipeline = [
            {"$match": {"vulnerabilities": {"$exists": True}}},
            {"$unwind": "$vulnerabilities"},
            {
                "$group": {
                    "_id": "$vulnerabilities.remediation_status",
                    "count": {"$sum": 1}
                }
            }
        ]
        
        results = list(collection.aggregate(pipeline))
        
        total_detected = 0
        status_counts = {"resolved": 0, "in_progress": 0, "pending": 0}
        
        for result in results:
            status = result["_id"]
            count = result["count"]
            total_detected += count
            
            if status in status_counts:
                status_counts[status] = count
        
        remediation_rate = (
            (status_counts["resolved"] / total_detected * 100)
            if total_detected > 0 else 0
        )
        
        return {
            "total_detected": total_detected,
            "total_resolved": status_counts["resolved"],
            "pending": status_counts["pending"],
            "in_progress": status_counts["in_progress"],
            "remediation_rate_percent": round(remediation_rate, 2)
        }
    except Exception as e:
        logger.error(f"Error calculating remediation rate: {e}")
        raise HTTPException(status_code=500, detail="Failed to calculate remediation rate")
