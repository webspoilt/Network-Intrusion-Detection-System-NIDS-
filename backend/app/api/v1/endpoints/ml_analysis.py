"""
Machine Learning analysis endpoints
"""
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status, BackgroundTasks
from sqlalchemy import func, desc
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.config import settings
from app.core.security import get_current_user
from app.core.logging import get_logger
from app.db.session import get_db
from app.models.ml_analysis import MLAnalysis
from app.models.user import User
from app.schemas.ml_analysis import (
    AnomalyDetectionRequest,
    AnomalyDetectionResponse,
    ModelInfoResponse,
    RetrainRequest,
)

logger = get_logger("ml_analysis")
router = APIRouter()


@router.get("/models")
async def get_model_info(
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get information about loaded ML models"""
    from pathlib import Path

    model_path = Path(settings.MODEL_PATH)

    return {
        "models": [
            {
                "name": "IsolationForest",
                "version": "1.0",
                "type": "anomaly_detection",
                "is_loaded": model_path.exists(),
                "model_path": str(model_path),
                "threshold": settings.ANOMALY_THRESHOLD,
                "features": [
                    "packet_size", "payload_size", "src_port", "dst_port",
                    "protocol", "hour", "day_of_week", "is_weekend", "is_business_hours"
                ],
                "description": "Isolation Forest model for detecting network traffic anomalies"
            }
        ],
        "default_model": "IsolationForest",
        "anomaly_threshold": settings.ANOMALY_THRESHOLD
    }


@router.post("/detect")
async def detect_anomaly(
    request: AnomalyDetectionRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Detect anomalies in provided network traffic features"""
    from app.services.ml import MLDetectionService
    from app.db.session import AsyncSessionLocal

    try:
        # Initialize ML service
        ml_service = MLDetectionService(AsyncSessionLocal)
        await ml_service.initialize()

        # Perform detection
        result = await ml_service.detect_anomaly(request.features)

        if result is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="ML model not available or detection failed"
            )

        # Store analysis result
        analysis = MLAnalysis(
            analysis_type="anomaly_detection",
            model_name=result.model_name,
            model_version=result.model_version,
            input_features=request.features,
            result={
                "is_anomaly": result.is_anomaly,
                "anomaly_type": result.anomaly_type,
                "features_used": result.features_used
            },
            confidence_score=result.confidence,
            anomaly_score=result.anomaly_score,
            processing_time_ms=result.processing_time_ms,
            analysis_timestamp=datetime.utcnow()
        )

        db.add(analysis)
        await db.commit()

        return {
            "is_anomaly": result.is_anomaly,
            "anomaly_score": result.anomaly_score,
            "confidence": result.confidence,
            "anomaly_type": result.anomaly_type,
            "model_name": result.model_name,
            "model_version": result.model_version,
            "processing_time_ms": result.processing_time_ms,
            "features_used": result.features_used,
            "analysis_id": str(analysis.id)
        }

    except Exception as e:
        logger.error("Anomaly detection error", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Detection failed: {str(e)}"
        )


@router.post("/batch-detect")
async def batch_detect_anomalies(
    requests: List[AnomalyDetectionRequest],
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Batch detect anomalies in multiple traffic samples"""
    from app.services.ml import MLDetectionService
    from app.db.session import AsyncSessionLocal

    if len(requests) > 100:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maximum 100 samples per batch"
        )

    try:
        ml_service = MLDetectionService(AsyncSessionLocal)
        await ml_service.initialize()

        results = []
        for request in requests:
            result = await ml_service.detect_anomaly(request.features)
            if result:
                results.append({
                    "is_anomaly": result.is_anomaly,
                    "anomaly_score": result.anomaly_score,
                    "confidence": result.confidence,
                    "anomaly_type": result.anomaly_type
                })
            else:
                results.append({
                    "error": "Detection failed"
                })

        anomaly_count = sum(1 for r in results if r.get("is_anomaly", False))

        return {
            "total_samples": len(requests),
            "anomalies_detected": anomaly_count,
            "anomaly_rate": anomaly_count / len(requests) * 100 if requests else 0,
            "results": results
        }

    except Exception as e:
        logger.error("Batch anomaly detection error", error=str(e))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Batch detection failed: {str(e)}"
        )


@router.post("/retrain")
async def retrain_model(
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Trigger model retraining (admin only)"""

    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions"
        )

    async def retrain_task():
        from app.services.ml import MLDetectionService
        from app.db.session import AsyncSessionLocal

        try:
            ml_service = MLDetectionService(AsyncSessionLocal)
            await ml_service.initialize()

            # Generate new training data and retrain
            import pandas as pd
            new_data = await ml_service._generate_synthetic_data(5000)
            success = await ml_service.retrain_model(new_data)

            if success:
                logger.info("Model retrained successfully")
            else:
                logger.error("Model retraining failed")

        except Exception as e:
            logger.error("Retraining error", error=str(e))

    background_tasks.add_task(retrain_task)

    return {
        "message": "Model retraining started in background",
        "status": "processing"
    }


@router.get("/history")
async def get_analysis_history(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Items per page"),
    anomalies_only: bool = Query(False, description="Show only anomalous results"),
    hours: int = Query(24, ge=1, le=168, description="Hours to look back"),
) -> Any:
    """Get history of ML analysis results"""

    start_time = datetime.utcnow() - timedelta(hours=hours)

    query = select(MLAnalysis).filter(MLAnalysis.analysis_timestamp >= start_time)
    count_query = select(func.count(MLAnalysis.id)).filter(MLAnalysis.analysis_timestamp >= start_time)

    if anomalies_only:
        # Filter where result contains is_anomaly: true
        query = query.filter(MLAnalysis.anomaly_score >= settings.ANOMALY_THRESHOLD)
        count_query = count_query.filter(MLAnalysis.anomaly_score >= settings.ANOMALY_THRESHOLD)

    # Get total count
    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    # Apply pagination
    offset = (page - 1) * size
    query = query.order_by(desc(MLAnalysis.analysis_timestamp)).offset(offset).limit(size)

    result = await db.execute(query)
    items = result.scalars().all()

    pages = (total + size - 1) // size

    return {
        "items": items,
        "total": total,
        "page": page,
        "size": size,
        "pages": pages,
        "has_next": page < pages,
        "has_prev": page > 1
    }


@router.get("/stats")
async def get_ml_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    hours: int = Query(24, ge=1, le=168, description="Hours to analyze"),
) -> Any:
    """Get ML analysis statistics"""

    start_time = datetime.utcnow() - timedelta(hours=hours)

    # Total analyses
    total_query = select(func.count(MLAnalysis.id)).filter(
        MLAnalysis.analysis_timestamp >= start_time
    )
    total = (await db.execute(total_query)).scalar() or 0

    # Anomalies detected
    anomaly_query = select(func.count(MLAnalysis.id)).filter(
        MLAnalysis.analysis_timestamp >= start_time,
        MLAnalysis.anomaly_score >= settings.ANOMALY_THRESHOLD
    )
    anomalies = (await db.execute(anomaly_query)).scalar() or 0

    # Average processing time
    avg_time_query = select(func.avg(MLAnalysis.processing_time_ms)).filter(
        MLAnalysis.analysis_timestamp >= start_time
    )
    avg_time = (await db.execute(avg_time_query)).scalar() or 0

    # Average confidence
    avg_confidence_query = select(func.avg(MLAnalysis.confidence_score)).filter(
        MLAnalysis.analysis_timestamp >= start_time
    )
    avg_confidence = (await db.execute(avg_confidence_query)).scalar() or 0

    return {
        "total_analyses": total,
        "anomalies_detected": anomalies,
        "anomaly_rate": (anomalies / total * 100) if total > 0 else 0,
        "average_processing_time_ms": round(avg_time, 2) if avg_time else 0,
        "average_confidence": round(avg_confidence, 4) if avg_confidence else 0,
        "time_range": {
            "start_time": start_time.isoformat(),
            "end_time": datetime.utcnow().isoformat(),
            "hours": hours
        }
    }


@router.get("/{analysis_id}")
async def get_analysis(
    analysis_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get a specific ML analysis result"""

    result = await db.execute(select(MLAnalysis).filter(MLAnalysis.id == analysis_id))
    analysis = result.scalar_one_or_none()

    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found"
        )

    return analysis
