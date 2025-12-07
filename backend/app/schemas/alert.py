"""
Pydantic schemas for security alerts
"""
from datetime import datetime
from typing import Optional, List
from enum import Enum
from pydantic import BaseModel, Field, validator


class AlertSeverity(str, Enum):
    """Alert severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    """Alert status types"""
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class AlertBase(BaseModel):
    """Base alert schema"""
    title: str = Field(..., max_length=200)
    description: str = Field(..., max_length=2000)
    severity: AlertSeverity
    category: Optional[str] = Field(None, max_length=50)
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    affected_interface: Optional[str] = Field(None, max_length=50)
    confidence: Optional[float] = Field(None, ge=0.0, le=1.0)
    affected_systems: Optional[List[str]] = None
    recommended_actions: Optional[str] = None
    raw_data: Optional[dict] = None
    evidence: Optional[dict] = None
    
    @validator('confidence')
    def validate_confidence(cls, v):
        if v is not None and not (0.0 <= v <= 1.0):
            raise ValueError('Confidence must be between 0.0 and 1.0')
        return v


class AlertCreate(AlertBase):
    """Alert creation schema"""
    first_seen: datetime = Field(default_factory=datetime.utcnow)
    created_by_user_id: Optional[str] = None


class AlertUpdate(BaseModel):
    """Alert update schema"""
    status: Optional[AlertStatus] = None
    assigned_to_user_id: Optional[str] = None
    recommended_actions: Optional[str] = None
    last_seen: Optional[datetime] = None
    
    @validator('last_seen')
    def validate_last_seen(cls, v):
        if v is not None and v > datetime.utcnow():
            raise ValueError('Last seen cannot be in the future')
        return v


class Alert(AlertBase):
    """Alert response schema"""
    id: str
    status: AlertStatus
    first_seen: datetime
    last_seen: Optional[datetime] = None
    acknowledged_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    assigned_to_user_id: Optional[str] = None
    created_by_user_id: Optional[str] = None
    created_at: datetime
    
    class Config:
        from_attributes = True


class AlertResponse(BaseModel):
    """Paginated alert response"""
    items: List[Alert]
    total: int
    page: int
    size: int
    pages: int


class AlertStatistics(BaseModel):
    """Alert statistics schema"""
    total_alerts: int
    new_alerts: int
    acknowledged_alerts: int
    investigating_alerts: int
    resolved_alerts: int
    false_positive_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    alerts_by_category: dict
    alerts_by_source_ip: dict
    resolution_time_avg: float
    time_range: dict


class AlertSummary(BaseModel):
    """Alert summary for dashboard"""
    total_count: int
    critical_count: int
    high_count: int
    new_count: int
    last_alert_time: Optional[datetime] = None
    top_sources: List[dict]
    categories: List[dict]


class AlertSummaryResponse(AlertSummary):
    """Alert summary response (alias for AlertSummary)"""
    pass