"""
Security alerts endpoints
"""
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, desc, and_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.config import settings
from app.core.security import get_current_user
from app.core.logging import get_logger
from app.db.session import get_db
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.models.user import User
from app.schemas.alert import (
    AlertCreate,
    AlertUpdate,
    AlertResponse,
    AlertSummaryResponse,
)
from app.schemas.common import PaginatedResponse

logger = get_logger("alerts")
router = APIRouter()


@router.get("/")
async def list_alerts(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Items per page"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status"),
    category: Optional[str] = Query(None, description="Filter by category"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    start_time: Optional[datetime] = Query(None, description="Start time filter"),
    end_time: Optional[datetime] = Query(None, description="End time filter"),
) -> Any:
    """Get paginated list of alerts with filters"""

    # Build query
    query = select(Alert)
    count_query = select(func.count(Alert.id))

    # Apply filters
    if severity:
        try:
            severity_enum = AlertSeverity(severity.lower())
            query = query.filter(Alert.severity == severity_enum)
            count_query = count_query.filter(Alert.severity == severity_enum)
        except ValueError:
            pass

    if status_filter:
        try:
            status_enum = AlertStatus(status_filter.lower())
            query = query.filter(Alert.status == status_enum)
            count_query = count_query.filter(Alert.status == status_enum)
        except ValueError:
            pass

    if category:
        query = query.filter(Alert.category == category)
        count_query = count_query.filter(Alert.category == category)

    if source_ip:
        query = query.filter(Alert.source_ip == source_ip)
        count_query = count_query.filter(Alert.source_ip == source_ip)

    if start_time:
        query = query.filter(Alert.first_seen >= start_time)
        count_query = count_query.filter(Alert.first_seen >= start_time)

    if end_time:
        query = query.filter(Alert.first_seen <= end_time)
        count_query = count_query.filter(Alert.first_seen <= end_time)

    # Get total count
    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    # Apply pagination
    offset = (page - 1) * size
    query = query.order_by(desc(Alert.first_seen)).offset(offset).limit(size)

    # Execute query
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


@router.get("/summary", response_model=AlertSummaryResponse)
async def get_alert_summary(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    hours: int = Query(24, ge=1, le=168, description="Hours to analyze"),
) -> Any:
    """Get summary of alerts for dashboard"""

    start_time = datetime.utcnow() - timedelta(hours=hours)

    # Get counts by severity and status
    total_query = select(func.count(Alert.id)).filter(Alert.first_seen >= start_time)
    critical_query = select(func.count(Alert.id)).filter(
        and_(Alert.first_seen >= start_time, Alert.severity == AlertSeverity.CRITICAL)
    )
    high_query = select(func.count(Alert.id)).filter(
        and_(Alert.first_seen >= start_time, Alert.severity == AlertSeverity.HIGH)
    )
    new_query = select(func.count(Alert.id)).filter(
        and_(Alert.first_seen >= start_time, Alert.status == AlertStatus.NEW)
    )

    total = (await db.execute(total_query)).scalar() or 0
    critical = (await db.execute(critical_query)).scalar() or 0
    high = (await db.execute(high_query)).scalar() or 0
    new_count = (await db.execute(new_query)).scalar() or 0

    # Get last alert time
    last_alert_query = select(Alert.first_seen).filter(
        Alert.first_seen >= start_time
    ).order_by(desc(Alert.first_seen)).limit(1)
    last_alert_result = await db.execute(last_alert_query)
    last_alert = last_alert_result.scalar_one_or_none()

    # Get top sources
    top_sources_query = select(
        Alert.source_ip,
        func.count(Alert.id).label("count")
    ).filter(
        and_(Alert.first_seen >= start_time, Alert.source_ip.isnot(None))
    ).group_by(Alert.source_ip).order_by(desc(func.count(Alert.id))).limit(5)

    sources_result = await db.execute(top_sources_query)
    top_sources = [{"ip": row[0], "count": row[1]} for row in sources_result.all()]

    # Get categories
    categories_query = select(
        Alert.category,
        func.count(Alert.id).label("count")
    ).filter(
        and_(Alert.first_seen >= start_time, Alert.category.isnot(None))
    ).group_by(Alert.category).order_by(desc(func.count(Alert.id)))

    categories_result = await db.execute(categories_query)
    categories = [{"category": row[0], "count": row[1]} for row in categories_result.all()]

    return {
        "total_count": total,
        "critical_count": critical,
        "high_count": high,
        "new_count": new_count,
        "last_alert_time": last_alert.isoformat() if last_alert else None,
        "top_sources": top_sources,
        "categories": categories
    }


@router.post("/", status_code=status.HTTP_201_CREATED)
async def create_alert(
    alert_data: AlertCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Create a new security alert"""

    alert = Alert(
        title=alert_data.title,
        description=alert_data.description,
        severity=AlertSeverity(alert_data.severity),
        status=AlertStatus.NEW,
        category=alert_data.category,
        source_ip=alert_data.source_ip,
        target_ip=alert_data.target_ip,
        affected_interface=alert_data.affected_interface,
        confidence=alert_data.confidence,
        affected_systems=alert_data.affected_systems,
        recommended_actions=alert_data.recommended_actions,
        first_seen=datetime.utcnow(),
        created_by_user_id=str(current_user.id),
        raw_data=alert_data.raw_data,
        evidence=alert_data.evidence
    )

    db.add(alert)
    await db.commit()
    await db.refresh(alert)

    logger.info("Alert created", alert_id=str(alert.id), severity=alert_data.severity)

    return alert


@router.get("/{alert_id}")
async def get_alert(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get a specific alert by ID"""

    result = await db.execute(select(Alert).filter(Alert.id == alert_id))
    alert = result.scalar_one_or_none()

    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    return alert


@router.patch("/{alert_id}")
async def update_alert(
    alert_id: str,
    alert_update: AlertUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Update an alert's status or details"""

    result = await db.execute(select(Alert).filter(Alert.id == alert_id))
    alert = result.scalar_one_or_none()

    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    update_data = alert_update.dict(exclude_unset=True)

    # Handle status changes
    if "status" in update_data:
        new_status = AlertStatus(update_data["status"])
        update_data["status"] = new_status

        if new_status == AlertStatus.ACKNOWLEDGED:
            update_data["acknowledged_at"] = datetime.utcnow()
        elif new_status == AlertStatus.RESOLVED:
            update_data["resolved_at"] = datetime.utcnow()

    for field, value in update_data.items():
        setattr(alert, field, value)

    await db.commit()
    await db.refresh(alert)

    logger.info("Alert updated", alert_id=alert_id, changes=list(update_data.keys()))

    return alert


@router.post("/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Acknowledge an alert"""

    result = await db.execute(select(Alert).filter(Alert.id == alert_id))
    alert = result.scalar_one_or_none()

    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    alert.status = AlertStatus.ACKNOWLEDGED
    alert.acknowledged_at = datetime.utcnow()
    alert.assigned_to_user_id = str(current_user.id)

    await db.commit()
    await db.refresh(alert)

    return {"message": "Alert acknowledged", "alert": alert}


@router.post("/{alert_id}/resolve")
async def resolve_alert(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    resolution_notes: Optional[str] = None,
) -> Any:
    """Mark an alert as resolved"""

    result = await db.execute(select(Alert).filter(Alert.id == alert_id))
    alert = result.scalar_one_or_none()

    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    alert.status = AlertStatus.RESOLVED
    alert.resolved_at = datetime.utcnow()

    if resolution_notes:
        existing_evidence = alert.evidence or {}
        existing_evidence["resolution_notes"] = resolution_notes
        alert.evidence = existing_evidence

    await db.commit()
    await db.refresh(alert)

    return {"message": "Alert resolved", "alert": alert}


@router.delete("/{alert_id}")
async def delete_alert(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Delete an alert (admin only)"""

    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions"
        )

    result = await db.execute(select(Alert).filter(Alert.id == alert_id))
    alert = result.scalar_one_or_none()

    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    await db.delete(alert)
    await db.commit()

    return {"message": "Alert deleted successfully"}
