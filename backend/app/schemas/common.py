"""
Common response schemas
"""
from datetime import datetime
from typing import Optional, Any, List
from pydantic import BaseModel, Field


class ResponseMessage(BaseModel):
    """Standard response message"""
    message: str
    success: bool = True
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class ErrorResponse(BaseModel):
    """Error response schema"""
    detail: str
    error_code: Optional[str] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class PaginationParams(BaseModel):
    """Pagination parameters"""
    page: int = Field(default=1, ge=1)
    size: int = Field(default=20, ge=1, le=100)


class PaginatedResponse(BaseModel):
    """Base paginated response"""
    items: List[Any]
    total: int
    page: int
    size: int
    pages: int
    has_next: bool
    has_prev: bool


class HealthStatus(BaseModel):
    """Health status response"""
    status: str
    service: str
    version: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    dependencies: dict = {}


class MetricsResponse(BaseModel):
    """Metrics response schema"""
    timestamp: datetime
    metrics: dict
    labels: Optional[dict] = None