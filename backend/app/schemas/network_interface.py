"""
Pydantic schemas for network interfaces
"""
from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field, validator


class NetworkInterfaceBase(BaseModel):
    """Base network interface schema"""
    name: str = Field(..., max_length=50)
    description: Optional[str] = Field(None, max_length=200)
    is_active: bool = False
    is_monitoring: bool = False
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    interface_type: Optional[str] = Field(None, max_length=20)
    capture_filter: Optional[str] = None
    buffer_size: int = Field(default=1024, ge=1, le=10000)


class NetworkInterfaceCreate(NetworkInterfaceBase):
    """Network interface creation schema"""
    pass


class NetworkInterfaceUpdate(BaseModel):
    """Network interface update schema"""
    description: Optional[str] = None
    is_active: Optional[bool] = None
    is_monitoring: Optional[bool] = None
    capture_filter: Optional[str] = None
    buffer_size: Optional[int] = Field(None, ge=1, le=10000)


class NetworkInterface(NetworkInterfaceBase):
    """Network interface response schema"""
    id: str
    packets_captured: int
    bytes_captured: int
    anomalies_detected: int
    alerts_generated: int
    cpu_usage: Optional[float] = None
    memory_usage: Optional[float] = None
    packet_loss_rate: Optional[float] = None
    last_capture_start: Optional[datetime] = None
    last_capture_stop: Optional[datetime] = None
    created_at: datetime
    
    class Config:
        from_attributes = True


class InterfaceStatus(BaseModel):
    """Interface status information"""
    name: str
    is_up: bool
    is_running: bool
    mtu: Optional[int] = None
    speed: Optional[int] = None
    addresses: List[str] = []


class InterfaceStatistics(BaseModel):
    """Interface statistics"""
    name: str
    total_packets: int
    total_bytes: int
    packets_per_second: float
    bytes_per_second: float
    error_packets: int
    dropped_packets: int
    packet_loss_rate: float
    anomalies_detected: int
    alerts_generated: int