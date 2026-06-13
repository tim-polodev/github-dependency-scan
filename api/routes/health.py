from datetime import datetime
from fastapi import APIRouter
from api.database import db
from api.models import HealthStatus

router = APIRouter()


@router.get("/health", response_model=HealthStatus)
async def health_check():
    """Health check endpoint for liveness probes."""
    health_status = await db.health_check()
    return HealthStatus(
        status=health_status["status"],
        mongodb=health_status["mongodb"],
        timestamp=datetime.utcnow().isoformat()
    )
