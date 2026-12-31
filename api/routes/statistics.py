import logging
from datetime import datetime, timedelta
from typing import List
from fastapi import APIRouter, Query, HTTPException
from api import database
from api.models import TrendPoint, RepoStats

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/statistics/trends", response_model=List[TrendPoint])
async def vulnerability_trends(
    days: int = Query(30, ge=1, le=365),
    start_date: str = Query(None),
    end_date: str = Query(None),
):
    """Get daily vulnerability trend from scan_results."""
    try:
        collection = database.db.get_collection("scan_results")

        # Determine date range
        if not end_date:
            latest_docs = list(collection.find({}).sort("timestamp", -1).limit(1))
            latest = latest_docs[0] if latest_docs else None
            if latest and latest.get("timestamp"):
                end_dt = datetime.fromisoformat(str(latest["timestamp"]).replace("Z", "+00:00"))
                end_date = end_dt.strftime("%Y-%m-%d")
            else:
                end_date = datetime.utcnow().strftime("%Y-%m-%d")
        if not start_date:
            end_dt = datetime.strptime(end_date, "%Y-%m-%d")
            start_date = (end_dt - timedelta(days=days)).strftime("%Y-%m-%d")

        # Get all scans in date range
        scans = list(collection.find({
            "timestamp": {"$gte": start_date, "$lte": end_date + "T23:59:59"}
        }))

        # Aggregate by date
        trends_by_date = {}
        for scan in scans:
            ts = scan.get("timestamp")
            if isinstance(ts, str):
                date_str = ts[:10]  # YYYY-MM-DD
            elif isinstance(ts, datetime):
                date_str = ts.strftime("%Y-%m-%d")
            else:
                continue

            if date_str not in trends_by_date:
                trends_by_date[date_str] = {
                    "date": date_str,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "total": 0,
                }

            sb = scan.get("severity_breakdown", {})
            trends_by_date[date_str]["critical"] += sb.get("CRITICAL", 0)
            trends_by_date[date_str]["high"] += sb.get("HIGH", 0)
            trends_by_date[date_str]["medium"] += sb.get("MEDIUM", 0)
            trends_by_date[date_str]["low"] += sb.get("LOW", 0)
            trends_by_date[date_str]["total"] += scan.get("total_vulnerabilities", 0)

        trend_points = sorted(trends_by_date.values(), key=lambda x: x["date"])
        return [TrendPoint(**t) for t in trend_points]
    except Exception as e:
        logger.error(f"Error retrieving vulnerability trends: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve trends")


@router.get("/statistics/by_repo", response_model=List[RepoStats])
async def repository_statistics():
    """Get per-repository vulnerability breakdown."""
    try:
        collection = database.db.get_collection("scan_results")

        all_scans = list(collection.find({}))
        repos = {
            scan.get("repo_name")
            for scan in all_scans
            if scan.get("repo_name") is not None
        }
        stats = []

        for repo in repos:
            scans = [scan for scan in all_scans if scan.get("repo_name") == repo]

            critical = 0
            high = 0
            medium = 0
            low = 0
            total_vulns = 0

            for scan in scans:
                sb = scan.get("severity_breakdown", {})
                critical += sb.get("CRITICAL", 0)
                high += sb.get("HIGH", 0)
                medium += sb.get("MEDIUM", 0)
                low += sb.get("LOW", 0)
                total_vulns += scan.get("total_vulnerabilities", 0)

            stats.append(RepoStats(
                repository=repo,
                scan_count=len(scans),
                total_vulnerabilities=total_vulns,
                critical=critical,
                high=high,
                medium=medium,
                low=low,
            ))

        stats.sort(key=lambda x: x.total_vulnerabilities, reverse=True)
        return stats
    except Exception as e:
        logger.error(f"Error retrieving repository statistics: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve statistics")


@router.get("/statistics/remediation_rate", response_model=dict)
async def overall_stats():
    """Overall scan statistics."""
    try:
        collection = database.db.get_collection("scan_results")

        total_scans = collection.count_documents({})
        repos = collection.distinct("repo_name")

        total_vulns = 0
        for scan in collection.find({}):
            total_vulns += scan.get("total_vulnerabilities", 0)

        latest = collection.find_one({}, sort=[("timestamp", -1)])

        return {
            "total_scans": total_scans,
            "total_repositories": len(repos),
            "total_vulnerabilities": total_vulns,
            "latest_scan": str(latest["timestamp"]) if latest else "N/A",
        }
    except Exception as e:
        logger.error(f"Error calculating overall stats: {e}")
        raise HTTPException(status_code=500, detail="Failed to calculate statistics")
