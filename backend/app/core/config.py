"""
Configuration settings for the NIDS application
"""
import secrets
from typing import List, Optional
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings"""
    
    # API Configuration
    API_V1_STR: str = "/api/v1"
    SECRET_KEY: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    
    # Security
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 30
    
    # Database
    DATABASE_URL: str = "sqlite+aiosqlite:///./nids.db"
    
    # Environment
    ENVIRONMENT: str = Field(default="development")
    DEBUG: bool = Field(default=True)
    
    # CORS
    ALLOWED_HOSTS: List[str] = Field(default=["*"])
    
    # Network Configuration
    DEFAULT_INTERFACE: str = "eth0"
    PACKET_BUFFER_SIZE: int = 1000
    MAX_PACKET_SIZE: int = 65535
    
    # ML Model Configuration
    MODEL_PATH: str = "./ml_models/anomaly_model.pkl"
    ANOMALY_THRESHOLD: float = 0.7
    TRAINING_DATA_PATH: str = "./data/training_dataset.csv"
    
    # Redis Configuration
    REDIS_URL: str = "redis://localhost:6379"
    
    # WebSocket Configuration
    WEBSOCKET_RECONNECT_ATTEMPTS: int = 3
    WEBSOCKET_HEARTBEAT_INTERVAL: int = 30
    
    # Alerting Configuration
    ALERT_COOLDOWN_MINUTES: int = 5
    MAX_ALERTS_PER_HOUR: int = 100
    
    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"
    
    # Rate Limiting
    RATE_LIMIT_REQUESTS: int = 100
    RATE_LIMIT_WINDOW: int = 60
    
    class Config:
        env_file = ".env"
        case_sensitive = True


# Create settings instance
settings = Settings()