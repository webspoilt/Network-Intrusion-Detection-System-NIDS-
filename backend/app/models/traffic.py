"""
Network traffic log model
"""
from typing import Optional
from datetime import datetime
import ipaddress

from sqlalchemy import Column, String, Integer, Boolean, DateTime, Text, Float, JSON
from sqlalchemy.orm import relationship

from app.models.base import BaseModel


class TrafficLog(BaseModel):
    """Network traffic log model"""
    __tablename__ = "traffic_logs"
    
    # Packet information
    timestamp = Column(DateTime, nullable=False, index=True)
    interface = Column(String(50), nullable=False, index=True)
    
    # Source information
    src_ip = Column(String(45), nullable=False, index=True)  # Support IPv6
    src_port = Column(Integer)
    
    # Destination information  
    dst_ip = Column(String(45), nullable=False, index=True)  # Support IPv6
    dst_port = Column(Integer)
    
    # Protocol information
    protocol = Column(String(10), nullable=False, index=True)  # TCP, UDP, ICMP, etc.
    
    # Packet details
    packet_size = Column(Integer)
    payload_size = Column(Integer)
    
    # ML analysis results
    is_anomaly = Column(Boolean, default=False, index=True)
    anomaly_score = Column(Float)
    anomaly_type = Column(String(50))  # DDOS, PortScan, etc.
    confidence = Column(Float)
    
    # Additional data
    headers = Column(JSON)  # Store packet headers as JSON
    raw_data = Column(Text)  # Optional: raw packet data (be careful with size)
    
    # User association
    user_id = Column(String, nullable=True)  # Made nullable for anonymized logs
    
    # Relationships
    user = relationship("User", back_populates="traffic_logs")
    
    def __repr__(self) -> str:
        return f"<TrafficLog(id={self.id}, src='{self.src_ip}:{self.src_port}', dst='{self.dst_ip}:{self.dst_port}', protocol='{self.protocol}')>"