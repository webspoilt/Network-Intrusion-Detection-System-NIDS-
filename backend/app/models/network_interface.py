"""
Network interface model
"""
from typing import Optional
from datetime import datetime

from sqlalchemy import Column, String, Boolean, DateTime, Text, Integer, Float, JSON
from sqlalchemy.orm import relationship

from app.models.base import BaseModel


class NetworkInterface(BaseModel):
    """Network interface model"""
    __tablename__ = "network_interfaces"
    
    # Interface identification
    name = Column(String(50), unique=True, nullable=False, index=True)
    description = Column(String(200))
    
    # Interface status
    is_active = Column(Boolean, default=False, index=True)
    is_monitoring = Column(Boolean, default=False, index=True)
    
    # Interface details
    ip_address = Column(String(45))  # Support IPv6
    mac_address = Column(String(17))
    interface_type = Column(String(20))  # ethernet, wireless, loopback, etc.
    
    # Monitoring statistics
    packets_captured = Column(Integer, default=0)
    bytes_captured = Column(Integer, default=0)
    anomalies_detected = Column(Integer, default=0)
    alerts_generated = Column(Integer, default=0)
    
    # Performance metrics
    cpu_usage = Column(Float)
    memory_usage = Column(Float)
    packet_loss_rate = Column(Float)
    
    # Configuration
    capture_filter = Column(Text)  # BPF filter for packet capture
    buffer_size = Column(Integer, default=1024)
    
    # Timestamps
    last_capture_start = Column(DateTime)
    last_capture_stop = Column(DateTime)
    
    def __repr__(self) -> str:
        return f"<NetworkInterface(name='{self.name}', ip='{self.ip_address}', active={self.is_active})>"