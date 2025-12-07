"""
Pydantic schemas for system logs
"""
from datetime import datetime
from typing import Optional, List
from enum import Enum
from pydantic import BaseModel, Field


class LogLevel(str, Enum):
    """Log levels"""
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class LogSource(str, Enum):
    """Log sources"""
    APPLICATION = "application"
    NETWORK = "network"
    SECURITY = "security"
    SYSTEM = "system"
    USER = "user"


class SystemLogBase(BaseModel):
    """Base system log schema"""
    level: LogLevel
    source: LogSource
    message: str = Field(..., max_length=2000)
    component: Optional[str] = Field(None, max_length=100)
    user_id: Optional[str] = None
    session_id: Optional[str] = Field(None, max_length=100)
    context: Optional[dict] = None
    exception: Optional[str] = None
    stack_trace: Optional[str] = None


class SystemLogCreate(SystemLogBase):
    """System log creation schema"""
    pass


class SystemLog(SystemLogBase):
    """System log response schema"""
    id: str
    created_at: datetime
    
    class Config:
        from_attributes = True


class SystemLogResponse(BaseModel):
    """Paginated system log response"""
    items: List[SystemLog]
    total: int
    page: int
    size: int
    pages: int


class SystemStatistics(BaseModel):
    """System statistics schema"""
    total_logs: int
    logs_by_level: dict
    logs_by_source: dict
    error_count: int
    critical_count: int
    time_range: dict
    top_components: List[dict]