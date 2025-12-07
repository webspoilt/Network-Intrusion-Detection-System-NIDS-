"""
System log model for application and system events
"""
from datetime import datetime
from enum import Enum
from typing import Optional

from sqlalchemy import Column, String, Integer, Boolean, DateTime, Text, JSON, Enum as SQLEnum
from sqlalchemy.orm import relationship

from app.models.base import BaseModel


class LogLevel(Enum):
    """Log levels"""
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class LogSource(Enum):
    """Log sources"""
    APPLICATION = "application"
    NETWORK = "network"
    SECURITY = "security"
    SYSTEM = "system"
    USER = "user"


class SystemLog(BaseModel):
    """System log model"""
    __tablename__ = "system_logs"
    
    # Log details
    level = Column(SQLEnum(LogLevel), nullable=False, index=True)
    source = Column(SQLEnum(LogSource), nullable=False, index=True)
    message = Column(Text, nullable=False)
    
    # Context information
    component = Column(String(100))  # e.g., "packet_capture", "ml_detection"
    user_id = Column(String)  # User associated with this log
    session_id = Column(String(100))  # Session identifier
    
    # Additional context
    context = Column(JSON)  # Additional context data
    exception = Column(Text)  # Exception details if any
    stack_trace = Column(Text)  # Stack trace for errors
    
    # Relationships
    user = relationship("User", back_populates="system_logs")
    
    def __repr__(self) -> str:
        return f"<SystemLog(id={self.id}, level='{self.level.value}', source='{self.source.value}')>"