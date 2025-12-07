"""
Main FastAPI application for Network Intrusion Detection System
"""
import logging
import sys
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
from starlette.responses import Response

from app.api.v1.api import api_router
from app.core.config import settings
from app.core.logging import setup_logging
from app.core.middleware import (
    RateLimitMiddleware,
    RequestLoggingMiddleware,
    SecurityHeadersMiddleware,
)
from app.core.websocket import ws_manager
from app.db.session import engine
from app.models import base

# Setup logging
setup_logging()
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan events"""
    logger.info("Starting NIDS application...")

    # Startup
    try:
        # Create database tables
        async with engine.begin() as conn:
            await conn.run_sync(base.Base.metadata.create_all)
        logger.info("Database tables created successfully")

        # Start WebSocket heartbeat
        await ws_manager.start_heartbeat(interval=settings.WEBSOCKET_HEARTBEAT_INTERVAL)
        logger.info("WebSocket heartbeat started")

    except Exception as e:
        logger.error(f"Database startup error: {e}")
        raise

    yield

    # Shutdown
    logger.info("Shutting down NIDS application...")
    ws_manager.stop_heartbeat()


# Create FastAPI app
app = FastAPI(
    title="Network Intrusion Detection System API",
    description="""
## NIDS API - Network Intrusion Detection System

A comprehensive API for real-time network monitoring and anomaly detection.

### Features
- **Real-time Packet Capture**: Monitor network traffic in real-time
- **ML-powered Anomaly Detection**: Detect network anomalies using Isolation Forest
- **Alert Management**: Create, track, and resolve security alerts
- **WebSocket Support**: Real-time updates for dashboards
- **Comprehensive Logging**: Full system and network event logging

### Authentication
All endpoints require JWT authentication. Obtain a token via `/api/v1/auth/login`.
    """,
    version="1.0.0",
    docs_url="/docs" if settings.ENVIRONMENT == "development" else None,
    redoc_url="/redoc" if settings.ENVIRONMENT == "development" else None,
    lifespan=lifespan,
    openapi_tags=[
        {"name": "authentication", "description": "User authentication and authorization"},
        {"name": "traffic", "description": "Network traffic monitoring and analysis"},
        {"name": "alerts", "description": "Security alert management"},
        {"name": "logs", "description": "System log management"},
        {"name": "interfaces", "description": "Network interface management"},
        {"name": "ml", "description": "Machine learning analysis"},
        {"name": "health", "description": "Health check endpoints"},
        {"name": "websocket", "description": "Real-time WebSocket endpoints"},
    ]
)

# Add middleware (order matters - first added is last executed)
app.add_middleware(SecurityHeadersMiddleware)

app.add_middleware(
    RateLimitMiddleware,
    requests_per_window=settings.RATE_LIMIT_REQUESTS,
    window_seconds=settings.RATE_LIMIT_WINDOW
)

app.add_middleware(RequestLoggingMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_HOSTS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if settings.ENVIRONMENT == "production":
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=settings.ALLOWED_HOSTS
    )

# Health check endpoint
@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "NIDS API",
        "version": "1.0.0"
    }

# Metrics endpoint for monitoring
@app.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint"""
    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST
    )

# API routes
app.include_router(api_router, prefix=settings.API_V1_STR)

# Global exception handler
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Global exception handler"""
    logger.error(f"Global exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}
    )

if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.ENVIRONMENT == "development"
    )