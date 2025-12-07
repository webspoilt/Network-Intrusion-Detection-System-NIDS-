"""
Pydantic schemas for network traffic data
"""
from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field, validator
import ipaddress


class TrafficLogBase(BaseModel):
    """Base traffic log schema"""
    timestamp: datetime
    interface: str = Field(..., max_length=50)
    src_ip: str
    src_port: Optional[int] = None
    dst_ip: str
    dst_port: Optional[int] = None
    protocol: str = Field(..., max_length=10)
    packet_size: Optional[int] = None
    payload_size: Optional[int] = None
    headers: Optional[dict] = None
    
    @validator('src_ip', 'dst_ip')
    def validate_ip_address(cls, v):
        try:
            ipaddress.ip_address(v)
            return v
        except ValueError:
            raise ValueError('Invalid IP address format')
    
    @validator('src_port', 'dst_port')
    def validate_port(cls, v):
        if v is not None and not (1 <= v <= 65535):
            raise ValueError('Port must be between 1 and 65535')
        return v


class TrafficLogCreate(TrafficLogBase):
    """Traffic log creation schema"""
    is_anomaly: bool = False
    anomaly_score: Optional[float] = None
    anomaly_type: Optional[str] = None
    confidence: Optional[float] = None
    user_id: Optional[str] = None


class TrafficLogUpdate(BaseModel):
    """Traffic log update schema"""
    is_anomaly: Optional[bool] = None
    anomaly_score: Optional[float] = None
    anomaly_type: Optional[str] = None
    confidence: Optional[float] = None


class TrafficLog(TrafficLogBase):
    """Traffic log response schema"""
    id: str
    is_anomaly: bool
    anomaly_score: Optional[float] = None
    anomaly_type: Optional[str] = None
    confidence: Optional[float] = None
    user_id: Optional[str] = None
    created_at: datetime
    
    class Config:
        from_attributes = True


class TrafficLogResponse(BaseModel):
    """Single traffic log response"""
    id: str
    timestamp: datetime
    interface: str
    src_ip: str
    src_port: Optional[int] = None
    dst_ip: str
    dst_port: Optional[int] = None
    protocol: str
    packet_size: Optional[int] = None
    payload_size: Optional[int] = None
    is_anomaly: bool
    anomaly_score: Optional[float] = None
    anomaly_type: Optional[str] = None
    confidence: Optional[float] = None
    created_at: datetime

    class Config:
        from_attributes = True


class TrafficLogListResponse(BaseModel):
    """Paginated traffic log response"""
    items: List[TrafficLog]
    total: int
    page: int
    size: int
    pages: int
    has_next: bool
    has_prev: bool


class TrafficStatsResponse(BaseModel):
    """Traffic statistics response"""
    total_packets: int
    total_bytes: int
    packets_per_second: float
    bytes_per_second: float
    unique_sources: int
    unique_destinations: int
    protocols: dict
    top_sources: List[dict]
    top_destinations: List[dict]
    anomalies_detected: int
    time_range: dict


class TrafficStats(BaseModel):
    """Traffic statistics schema"""
    total_packets: int
    total_bytes: int
    packets_per_second: float
    bytes_per_second: float
    unique_sources: int
    unique_destinations: int
    protocols: dict
    top_sources: List[dict]
    top_destinations: List[dict]
    anomalies_detected: int
    time_range: dict


class PacketCaptureRequest(BaseModel):
    """Packet capture request schema"""
    interface: str = Field(..., max_length=50)
    duration: int = Field(default=60, ge=1, le=3600)  # 1 sec to 1 hour
    filter: Optional[str] = None  # BPF filter
    max_packets: Optional[int] = Field(default=1000, ge=1, le=10000)
    
    @validator('interface')
    def validate_interface(cls, v):
        if not v or len(v.strip()) == 0:
            raise ValueError('Interface name cannot be empty')
        return v.strip()


class TrafficAnalysisRequest(BaseModel):
    """Traffic analysis request schema"""
    time_range: dict
    interface: Optional[str] = None
    protocol: Optional[str] = None
    anomaly_only: bool = False
    limit: int = Field(default=100, ge=1, le=1000)