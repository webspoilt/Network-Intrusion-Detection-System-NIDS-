"""
Pydantic schemas for ML analysis
"""
from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, validator


class MLAnalysisBase(BaseModel):
    """Base ML analysis schema"""
    analysis_type: str = Field(..., max_length=50)
    model_name: str = Field(..., max_length=100)
    model_version: str = Field(..., max_length=20)
    input_features: Optional[dict] = None
    result: dict
    confidence_score: Optional[float] = Field(None, ge=0.0, le=1.0)
    anomaly_score: Optional[float] = Field(None, ge=0.0, le=1.0)
    processing_time_ms: Optional[int] = Field(None, ge=0)
    memory_usage_mb: Optional[float] = Field(None, ge=0.0)
    training_data_version: Optional[str] = Field(None, max_length=50)
    model_parameters: Optional[dict] = None
    analysis_timestamp: datetime = Field(default_factory=datetime.utcnow)


class MLAnalysisCreate(MLAnalysisBase):
    """ML analysis creation schema"""
    input_data_hash: str = Field(..., max_length=64)


class MLAnalysis(MLAnalysisBase):
    """ML analysis response schema"""
    id: str
    input_data_hash: str
    created_at: datetime
    
    class Config:
        from_attributes = True


class AnomalyDetectionRequest(BaseModel):
    """Anomaly detection request schema"""
    features: dict
    model_name: Optional[str] = None
    threshold: Optional[float] = Field(None, ge=0.0, le=1.0)


class AnomalyDetectionResult(BaseModel):
    """Anomaly detection result schema"""
    is_anomaly: bool
    anomaly_score: float
    confidence: float
    anomaly_type: Optional[str] = None
    model_name: str
    model_version: str
    processing_time_ms: int
    features_used: List[str]


class ModelTrainingRequest(BaseModel):
    """Model training request schema"""
    model_name: str
    training_data_path: str
    validation_split: float = Field(default=0.2, ge=0.0, le=0.5)
    hyperparameters: Optional[dict] = None


class ModelInfo(BaseModel):
    """Model information schema"""
    name: str
    version: str
    type: str
    accuracy: Optional[float] = None
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    last_trained: datetime
    training_samples: int
    features: List[str]
    is_active: bool


class ModelInfoResponse(BaseModel):
    """Model info response"""
    models: List[dict]
    default_model: str
    anomaly_threshold: float


class AnomalyDetectionResponse(AnomalyDetectionResult):
    """Anomaly detection response (alias)"""
    analysis_id: Optional[str] = None


class RetrainRequest(BaseModel):
    """Model retrain request"""
    force: bool = False
    data_source: Optional[str] = None