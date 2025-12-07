"""
API v1 router
"""
from fastapi import APIRouter

from app.api.v1.endpoints import (
    auth,
    traffic,
    alerts,
    system_logs,
    network_interfaces,
    ml_analysis,
    health,
    websocket
)

api_router = APIRouter()

# Include endpoint routers
api_router.include_router(auth.router, prefix="/auth", tags=["authentication"])
api_router.include_router(traffic.router, prefix="/traffic", tags=["traffic"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["alerts"])
api_router.include_router(system_logs.router, prefix="/logs", tags=["logs"])
api_router.include_router(network_interfaces.router, prefix="/interfaces", tags=["interfaces"])
api_router.include_router(ml_analysis.router, prefix="/ml", tags=["ml"])
api_router.include_router(health.router, prefix="/health", tags=["health"])
api_router.include_router(websocket.router, prefix="/realtime", tags=["websocket"])