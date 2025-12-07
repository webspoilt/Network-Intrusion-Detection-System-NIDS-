"""
Alert model for security notifications
"""
from datetime import datetime
from enum import Enum
from typing import Optional

from sqlalchemy import Column, String, Integer, Boolean, DateTime, Text, Float, JSON, Enum as SQLEnum
from sqlalchemy.orm import relationship

from app.models.base import BaseModel


class AlertSeverity(Enum):
    """Alert severity levels"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(Enum):
    """Alert status types"""
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Alert(BaseModel):
    """Security alert model"""
    __tablename__ = "alerts"
    
    # Alert identification
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    
    # Alert classification
    severity = Column(SQLEnum(AlertSeverity), nullable=False, index=True)
    status = Column(SQLEnum(AlertStatus), default=AlertStatus.NEW, index=True)
    category = Column(String(50), index=True)  # intrusion, malware, anomaly, etc.
    
    # Source information
    source_ip = Column(String(45), index=True)  # Attacker/source IP
    target_ip = Column(String(45), index=True)  # Target IP
    affected_interface = Column(String(50))
    
    # Alert details
    confidence = Column(Float)  # ML model confidence score
    affected_systems = Column(JSON)  # List of affected systems
    recommended_actions = Column(Text)
    
    # Timestamps
    first_seen = Column(DateTime, nullable=False, index=True)
    last_seen = Column(DateTime, index=True)
    acknowledged_at = Column(DateTime)
    resolved_at = Column(DateTime)
    
    # User association
    assigned_to_user_id = Column(String)
    created_by_user_id = Column(String)
    
    # Additional data
    raw_data = Column(JSON)  # Store additional context data
    evidence = Column(JSON)  # Evidence supporting the alert
    
    # Relationships
    user = relationship("User", back_populates="alerts")
    
    def __repr__(self) -> str:
        return f"<Alert(id={self.id}, title='{self.title}', severity='{self.severity.value}')>"