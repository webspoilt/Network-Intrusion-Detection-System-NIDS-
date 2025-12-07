"""
ML analysis model
"""
from datetime import datetime
from typing import Optional, List, Dict, Any

from sqlalchemy import Column, String, Boolean, DateTime, Text, Float, JSON, Integer
from sqlalchemy.orm import relationship

from app.models.base import BaseModel


class MLAnalysis(BaseModel):
    """ML analysis result model"""
    __tablename__ = "ml_analyses"
    
    # Analysis identification
    analysis_type = Column(String(50), nullable=False, index=True)  # anomaly_detection, classification
    model_name = Column(String(100), nullable=False)
    model_version = Column(String(20), nullable=False)
    
    # Input data
    input_data_hash = Column(String(64), index=True)  # Hash of input for reproducibility
    input_features = Column(JSON)  # Features used for analysis
    
    # Analysis results
    result = Column(JSON, nullable=False)  # Analysis results
    confidence_score = Column(Float)  # Model confidence
    anomaly_score = Column(Float)  # Anomaly score if applicable
    
    # Performance metrics
    processing_time_ms = Column(Integer)  # Time taken for analysis
    memory_usage_mb = Column(Float)
    
    # Metadata
    training_data_version = Column(String(50))
    model_parameters = Column(JSON)
    
    # Timestamps
    analysis_timestamp = Column(DateTime, nullable=False, index=True, default=datetime.utcnow)
    
    def __repr__(self) -> str:
        return f"<MLAnalysis(id={self.id}, type='{self.analysis_type}', model='{self.model_name}')>"