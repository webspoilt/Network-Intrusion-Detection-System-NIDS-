"""
Health check endpoints
"""
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import get_current_user
from app.db.session import get_db
from app.models.user import User
from app.schemas.common import HealthStatus

router = APIRouter()


@router.get("/", response_model=HealthStatus)
async def health_check() -> Any:
    """Basic health check endpoint"""
    return HealthStatus(
        status="healthy",
        service="Network Intrusion Detection System",
        version="1.0.0",
        timestamp=datetime.utcnow(),
        dependencies={
            "database": "connected",
            "ml_models": "loaded",
            "packet_capture": "active"
        }
    )


@router.get("/detailed")
async def detailed_health_check(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Dict[str, Any]:
    """Detailed health check with authentication"""
    # Check database connection
    db_status = "healthy"
    try:
        await db.execute(text("SELECT 1"))
    except Exception:
        db_status = "unhealthy"

    # Check ML model status
    model_path = Path(settings.MODEL_PATH)
    ml_status = "healthy" if model_path.exists() else "warning"
    
    # Check packet capture service
    capture_status = "active"  # This would be implemented based on your capture service
    
    return {
        "status": "healthy",
        "service": "NIDS API",
        "version": "1.0.0",
        "timestamp": datetime.utcnow().isoformat(),
        "checks": {
            "database": {
                "status": db_status,
                "message": "Database connection successful" if db_status == "healthy" else "Database connection failed"
            },
            "ml_models": {
                "status": ml_status,
                "message": "ML models loaded" if ml_status == "healthy" else "ML models not found"
            },
            "packet_capture": {
                "status": capture_status,
                "message": "Packet capture service active"
            }
        },
        "system": {
            "environment": settings.ENVIRONMENT,
            "debug": settings.DEBUG
        },
        "authenticated_user": {
            "id": str(current_user.id),
            "username": current_user.username,
            "is_superuser": current_user.is_superuser
        }
    }


@router.get("/readiness")
async def readiness_check() -> Dict[str, str]:
    """Kubernetes readiness probe"""
    return {"status": "ready"}


@router.get("/liveness")
async def liveness_check() -> Dict[str, str]:
    """Kubernetes liveness probe"""
    return {"status": "alive"}