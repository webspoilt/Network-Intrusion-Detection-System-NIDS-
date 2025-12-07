"""
Machine Learning service for anomaly detection
"""
import asyncio
import hashlib
import json
import logging
import pickle
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import load, dump
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.logging import get_logger
from app.models.ml_analysis import MLAnalysis

logger = get_logger("ml")


class MLDetectionService:
    """Service for ML-based network anomaly detection"""
    
    def __init__(self, db_session_factory):
        self.db_session_factory = db_session_factory
        self.model = None
        self.scaler = StandardScaler()
        self.label_encoders = {}
        self.feature_names = []
        self.is_trained = False
        self.model_path = Path(settings.MODEL_PATH)
        self.model_metadata = {}
        
        # Feature configuration
        self.categorical_features = ['protocol']
        self.numerical_features = [
            'packet_size', 'payload_size', 'src_port', 'dst_port',
            'hour', 'day_of_week', 'is_weekend', 'is_business_hours'
        ]
        
    async def initialize(self):
        """Initialize the ML service"""
        try:
            # Try to load existing model
            if self.model_path.exists():
                await self._load_model()
                logger.info("ML model loaded from file", model_path=str(self.model_path))
            else:
                # Create and train new model with synthetic data
                await self._create_and_train_model()
                logger.info("New ML model created and trained")
                
        except Exception as e:
            logger.error("ML service initialization error", error=str(e))
            # Fallback: create a simple model
            await self._create_fallback_model()
    
    async def _load_model(self):
        """Load model from file"""
        try:
            # Load model
            model_data = load(self.model_path)
            self.model = model_data['model']
            self.scaler = model_data['scaler']
            self.label_encoders = model_data.get('label_encoders', {})
            self.feature_names = model_data.get('feature_names', [])
            self.model_metadata = model_data.get('metadata', {})
            self.is_trained = True
            
        except Exception as e:
            logger.error("Model loading error", error=str(e))
            raise
    
    async def _save_model(self):
        """Save model to file"""
        try:
            model_data = {
                'model': self.model,
                'scaler': self.scaler,
                'label_encoders': self.label_encoders,
                'feature_names': self.feature_names,
                'metadata': self.model_metadata,
                'trained_at': datetime.utcnow().isoformat()
            }
            
            # Ensure directory exists
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            
            # Save model
            dump(model_data, self.model_path)
            logger.info("ML model saved", model_path=str(self.model_path))
            
        except Exception as e:
            logger.error("Model saving error", error=str(e))
    
    async def _create_and_train_model(self):
        """Create and train a new anomaly detection model"""
        try:
            # Generate synthetic training data
            training_data = await self._generate_synthetic_data(10000)
            
            # Prepare features
            X, y = await self._prepare_training_data(training_data)
            
            if X is None or len(X) == 0:
                raise ValueError("No valid training data prepared")
            
            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
            
            # Scale features
            X_train_scaled = self.scaler.fit_transform(X_train)
            X_test_scaled = self.scaler.transform(X_test)
            
            # Train Isolation Forest model
            self.model = IsolationForest(
                contamination=0.1,  # Expect 10% anomalies
                random_state=42,
                n_estimators=100
            )
            
            self.model.fit(X_train_scaled)
            
            # Evaluate model
            predictions = self.model.predict(X_test_scaled)
            accuracy = accuracy_score(y_test, predictions)
            
            self.model_metadata = {
                'accuracy': accuracy,
                'training_samples': len(X_train),
                'test_samples': len(X_test),
                'contamination': 0.1,
                'feature_count': len(self.feature_names)
            }
            
            self.is_trained = True
            await self._save_model()
            
            logger.info("Model trained successfully", 
                       accuracy=accuracy, 
                       training_samples=len(X_train))
            
        except Exception as e:
            logger.error("Model training error", error=str(e))
            raise
    
    async def _create_fallback_model(self):
        """Create a simple fallback model for basic anomaly detection"""
        try:
            logger.warning("Creating fallback ML model")
            
            # Create a simple Isolation Forest with default parameters
            self.model = IsolationForest(
                contamination=0.1,
                random_state=42
            )
            
            # Create simple synthetic data for initial training
            synthetic_data = await self._generate_synthetic_data(1000)
            X, y = await self._prepare_training_data(synthetic_data)
            
            if X is not None and len(X) > 0:
                X_scaled = self.scaler.fit_transform(X)
                self.model.fit(X_scaled)
                self.is_trained = True
                await self._save_model()
            
        except Exception as e:
            logger.error("Fallback model creation error", error=str(e))
            # Set model to None if we can't create a fallback
            self.model = None
    
    async def _generate_synthetic_data(self, num_samples: int) -> pd.DataFrame:
        """Generate synthetic network traffic data for training"""
        try:
            np.random.seed(42)
            
            # Generate normal traffic patterns
            normal_data = []
            for _ in range(num_samples * 9 // 10):  # 90% normal
                data = {
                    'packet_size': np.random.normal(500, 200),
                    'payload_size': np.random.normal(400, 150),
                    'src_port': np.random.choice([80, 443, 21, 22, 25, 53, 123, 993, 587, 993]),
                    'dst_port': np.random.choice([80, 443, 21, 22, 25, 53, 123, 993, 587, 993]),
                    'protocol': np.random.choice(['TCP', 'UDP', 'ICMP']),
                    'hour': np.random.randint(0, 24),
                    'day_of_week': np.random.randint(0, 7),
                    'is_anomaly': False
                }
                normal_data.append(data)
            
            # Generate anomalous traffic patterns
            anomaly_data = []
            for _ in range(num_samples // 10):  # 10% anomalous
                # Various anomaly types
                anomaly_type = np.random.choice(['ddos', 'port_scan', 'malicious', 'suspicious'])
                
                if anomaly_type == 'ddos':
                    data = {
                        'packet_size': np.random.normal(100, 50),  # Small packets
                        'payload_size': np.random.normal(50, 20),
                        'src_port': np.random.randint(1, 65535),  # Random ports
                        'dst_port': 80,  # Target web servers
                        'protocol': 'TCP',
                        'hour': np.random.randint(0, 24),
                        'day_of_week': np.random.randint(0, 7),
                        'is_anomaly': True
                    }
                elif anomaly_type == 'port_scan':
                    data = {
                        'packet_size': np.random.normal(60, 20),  # Very small packets
                        'payload_size': np.random.normal(20, 10),
                        'src_port': np.random.randint(1, 65535),
                        'dst_port': np.random.randint(1, 1024),  # Well-known ports
                        'protocol': 'TCP',
                        'hour': np.random.randint(0, 24),
                        'day_of_week': np.random.randint(0, 7),
                        'is_anomaly': True
                    }
                else:  # malicious or suspicious
                    data = {
                        'packet_size': np.random.normal(1000, 500),  # Variable sizes
                        'payload_size': np.random.normal(800, 400),
                        'src_port': np.random.randint(1, 65535),
                        'dst_port': np.random.randint(1, 65535),
                        'protocol': np.random.choice(['TCP', 'UDP', 'ICMP']),
                        'hour': np.random.randint(0, 24),
                        'day_of_week': np.random.randint(0, 7),
                        'is_anomaly': True
                    }
                
                anomaly_data.append(data)
            
            # Combine data
            all_data = normal_data + anomaly_data
            return pd.DataFrame(all_data)
            
        except Exception as e:
            logger.error("Synthetic data generation error", error=str(e))
            return pd.DataFrame()
    
    async def _prepare_training_data(self, data: pd.DataFrame) -> Tuple[Optional[np.ndarray], Optional[np.ndarray]]:
        """Prepare training data for model"""
        try:
            if data.empty:
                return None, None
            
            # Add derived features
            data['is_weekend'] = data['day_of_week'].isin([5, 6]).astype(int)
            data['is_business_hours'] = ((data['hour'] >= 9) & (data['hour'] <= 17)).astype(int)
            
            # Prepare features
            feature_columns = self.numerical_features + self.categorical_features + ['is_weekend', 'is_business_hours']
            
            # Encode categorical features
            for col in self.categorical_features:
                if col in data.columns:
                    if col not in self.label_encoders:
                        self.label_encoders[col] = LabelEncoder()
                        data[col] = self.label_encoders[col].fit_transform(data[col].astype(str))
                    else:
                        try:
                            data[col] = self.label_encoders[col].transform(data[col].astype(str))
                        except ValueError:
                            # Handle unknown categories
                            data[col] = 0
            
            # Select features
            X = data[feature_columns].fillna(0)
            y = data['is_anomaly'].astype(int)
            
            # Store feature names
            self.feature_names = feature_columns
            
            return X.values, y.values
            
        except Exception as e:
            logger.error("Training data preparation error", error=str(e))
            return None, None
    
    async def detect_anomaly(self, features: Dict[str, Any]) -> Optional['AnomalyDetectionResult']:
        """Detect anomaly in network traffic"""
        if not self.is_trained or self.model is None:
            logger.warning("ML model not trained, cannot detect anomalies")
            return None
        
        try:
            start_time = datetime.utcnow()
            
            # Prepare features
            processed_features = await self._process_features(features)
            if processed_features is None:
                return None
            
            # Scale features
            features_scaled = self.scaler.transform([processed_features])
            
            # Predict anomaly
            prediction = self.model.predict(features_scaled)[0]
            anomaly_score = self.model.decision_function(features_scaled)[0]
            
            # Calculate confidence (convert anomaly score to confidence)
            confidence = min(max((anomaly_score + 0.5) / 1.0, 0.0), 1.0)
            is_anomaly = prediction == -1
            
            # Determine anomaly type
            anomaly_type = self._classify_anomaly_type(features, anomaly_score)
            
            # Calculate processing time
            processing_time = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            # Create result
            result = type('AnomalyDetectionResult', (), {
                'is_anomaly': is_anomaly,
                'anomaly_score': abs(anomaly_score),
                'confidence': confidence,
                'anomaly_type': anomaly_type,
                'model_name': 'IsolationForest',
                'model_version': '1.0',
                'processing_time_ms': int(processing_time),
                'features_used': self.feature_names
            })()
            
            # Log analysis result
            logger.info("Anomaly detection completed",
                       is_anomaly=is_anomaly,
                       anomaly_score=anomaly_score,
                       confidence=confidence,
                       processing_time_ms=processing_time)
            
            return result
            
        except Exception as e:
            logger.error("Anomaly detection error", error=str(e))
            return None
    
    async def _process_features(self, features: Dict[str, Any]) -> Optional[List[float]]:
        """Process features for ML model"""
        try:
            # Add derived features
            processed = features.copy()
            
            # Add time-based features
            if 'hour' not in processed and 'timestamp' in features:
                processed['hour'] = features['timestamp'].hour
            if 'day_of_week' not in processed and 'timestamp' in features:
                processed['day_of_week'] = features['timestamp'].weekday()
            
            # Add derived features
            processed['is_weekend'] = 1 if processed.get('day_of_week', 0) in [5, 6] else 0
            processed['is_business_hours'] = 1 if 9 <= processed.get('hour', 12) <= 17 else 0
            
            # Prepare feature vector
            feature_vector = []
            for feature_name in self.feature_names:
                value = processed.get(feature_name, 0)
                
                if feature_name in self.categorical_features:
                    # Encode categorical features
                    if feature_name in self.label_encoders:
                        try:
                            value = self.label_encoders[feature_name].transform([str(value)])[0]
                        except ValueError:
                            value = 0  # Default for unknown categories
                    else:
                        value = 0
                
                feature_vector.append(float(value))
            
            return feature_vector
            
        except Exception as e:
            logger.error("Feature processing error", error=str(e))
            return None
    
    def _classify_anomaly_type(self, features: Dict[str, Any], anomaly_score: float) -> Optional[str]:
        """Classify the type of anomaly based on features"""
        try:
            packet_size = features.get('packet_size', 0)
            src_port = features.get('src_port', 0)
            dst_port = features.get('dst_port', 0)
            protocol = features.get('protocol', 'TCP')
            
            # Simple classification rules
            if packet_size < 100 and dst_port in [80, 443]:
                return 'ddos'
            elif packet_size < 80 and src_port > 1024 and dst_port < 1024:
                return 'port_scan'
            elif protocol == 'ICMP':
                return 'icmp_anomaly'
            else:
                return 'suspicious_traffic'
                
        except Exception:
            return 'unknown'
    
    async def retrain_model(self, new_data: pd.DataFrame) -> bool:
        """Retrain model with new data"""
        try:
            logger.info("Starting model retraining")
            
            # Prepare new data
            X, y = await self._prepare_training_data(new_data)
            if X is None:
                return False
            
            # Combine with existing synthetic data for better training
            additional_data = await self._generate_synthetic_data(len(new_data))
            X_additional, y_additional = await self._prepare_training_data(additional_data)
            
            if X_additional is not None:
                X_combined = np.vstack([X, X_additional])
                y_combined = np.hstack([y, y_additional])
            else:
                X_combined, y_combined = X, y
            
            # Split and scale data
            X_train, X_test, y_train, y_test = train_test_split(
                X_combined, y_combined, test_size=0.2, random_state=42
            )
            
            X_train_scaled = self.scaler.fit_transform(X_train)
            X_test_scaled = self.scaler.transform(X_test)
            
            # Retrain model
            self.model = IsolationForest(
                contamination=0.1,
                random_state=42,
                n_estimators=100
            )
            self.model.fit(X_train_scaled)
            
            # Evaluate
            predictions = self.model.predict(X_test_scaled)
            accuracy = accuracy_score(y_test, predictions)
            
            self.model_metadata = {
                'accuracy': accuracy,
                'training_samples': len(X_train),
                'test_samples': len(X_test),
                'retrained_at': datetime.utcnow().isoformat()
            }
            
            await self._save_model()
            
            logger.info("Model retrained successfully", accuracy=accuracy)
            return True
            
        except Exception as e:
            logger.error("Model retraining error", error=str(e))
            return False
    
    def get_model_info(self) -> Dict[str, Any]:
        """Get information about the current model"""
        return {
            'is_trained': self.is_trained,
            'model_type': 'IsolationForest' if self.model else None,
            'feature_names': self.feature_names,
            'metadata': self.model_metadata,
            'model_path': str(self.model_path) if self.model_path.exists() else None
        }