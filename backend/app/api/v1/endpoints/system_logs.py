"""
System logs endpoints
"""
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, desc
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.config import settings
from app.core.security import get_current_user
from app.db.session import get_db
from app.models.system_log import SystemLog, LogLevel, LogSource
from app.models.user import User
from app.schemas.system_log import SystemLogCreate, SystemLogResponse

router = APIRouter()


@router.get("/")
async def list_system_logs(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(50, ge=1, le=200, description="Items per page"),
    level: Optional[str] = Query(None, description="Filter by log level"),
    source: Optional[str] = Query(None, description="Filter by log source"),
    component: Optional[str] = Query(None, description="Filter by component"),
    search: Optional[str] = Query(None, description="Search in message"),
    start_time: Optional[datetime] = Query(None, description="Start time filter"),
    end_time: Optional[datetime] = Query(None, description="End time filter"),
) -> Any:
    """Get paginated list of system logs with filters"""

    # Build query
    query = select(SystemLog)
    count_query = select(func.count(SystemLog.id))

    # Apply filters
    if level:
        try:
            level_enum = LogLevel(level.lower())
            query = query.filter(SystemLog.level == level_enum)
            count_query = count_query.filter(SystemLog.level == level_enum)
        except ValueError:
            pass

    if source:
        try:
            source_enum = LogSource(source.lower())
            query = query.filter(SystemLog.source == source_enum)
            count_query = count_query.filter(SystemLog.source == source_enum)
        except ValueError:
            pass

    if component:
        query = query.filter(SystemLog.component == component)
        count_query = count_query.filter(SystemLog.component == component)

    if search:
        query = query.filter(SystemLog.message.ilike(f"%{search}%"))
        count_query = count_query.filter(SystemLog.message.ilike(f"%{search}%"))

    if start_time:
        query = query.filter(SystemLog.created_at >= start_time)
        count_query = count_query.filter(SystemLog.created_at >= start_time)

    if end_time:
        query = query.filter(SystemLog.created_at <= end_time)
        count_query = count_query.filter(SystemLog.created_at <= end_time)

    # Get total count
    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    # Apply pagination
    offset = (page - 1) * size
    query = query.order_by(desc(SystemLog.created_at)).offset(offset).limit(size)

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


@router.get("/stats")
async def get_log_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    hours: int = Query(24, ge=1, le=168, description="Hours to analyze"),
) -> Any:
    """Get log statistics for monitoring"""

    start_time = datetime.utcnow() - timedelta(hours=hours)

    # Count by level
    level_counts = {}
    for level in LogLevel:
        count_query = select(func.count(SystemLog.id)).filter(
            SystemLog.created_at >= start_time,
            SystemLog.level == level
        )
        result = await db.execute(count_query)
        level_counts[level.value] = result.scalar() or 0

    # Count by source
    source_counts = {}
    for source in LogSource:
        count_query = select(func.count(SystemLog.id)).filter(
            SystemLog.created_at >= start_time,
            SystemLog.source == source
        )
        result = await db.execute(count_query)
        source_counts[source.value] = result.scalar() or 0

    # Total count
    total_query = select(func.count(SystemLog.id)).filter(
        SystemLog.created_at >= start_time
    )
    total_result = await db.execute(total_query)
    total = total_result.scalar() or 0

    # Error rate
    error_count = level_counts.get("error", 0) + level_counts.get("critical", 0)
    error_rate = (error_count / total * 100) if total > 0 else 0

    return {
        "total_logs": total,
        "by_level": level_counts,
        "by_source": source_counts,
        "error_rate": round(error_rate, 2),
        "time_range": {
            "start_time": start_time.isoformat(),
            "end_time": datetime.utcnow().isoformat(),
            "hours": hours
        }
    }


@router.get("/components")
async def get_log_components(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get list of unique log components"""

    query = select(SystemLog.component).distinct().filter(
        SystemLog.component.isnot(None)
    )
    result = await db.execute(query)
    components = [row[0] for row in result.all()]

    return {"components": components}


@router.post("/", status_code=status.HTTP_201_CREATED)
async def create_log(
    log_data: SystemLogCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Create a new system log entry"""

    log = SystemLog(
        level=LogLevel(log_data.level),
        source=LogSource(log_data.source),
        message=log_data.message,
        component=log_data.component,
        user_id=str(current_user.id),
        session_id=log_data.session_id,
        context=log_data.context,
        exception=log_data.exception,
        stack_trace=log_data.stack_trace
    )

    db.add(log)
    await db.commit()
    await db.refresh(log)

    return log


@router.get("/{log_id}")
async def get_log(
    log_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get a specific log entry by ID"""

    result = await db.execute(select(SystemLog).filter(SystemLog.id == log_id))
    log = result.scalar_one_or_none()

    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Log entry not found"
        )

    return log


@router.delete("/clear")
async def clear_old_logs(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    days_to_keep: int = Query(30, ge=1, le=365, description="Days of logs to keep"),
) -> Any:
    """Clear system logs older than specified days (admin only)"""

    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions"
        )

    cutoff_date = datetime.utcnow() - timedelta(days=days_to_keep)

    # Count logs to be deleted
    count_query = select(func.count(SystemLog.id)).filter(SystemLog.created_at < cutoff_date)
    count_result = await db.execute(count_query)
    deleted_count = count_result.scalar() or 0

    # Delete old logs
    delete_query = select(SystemLog).filter(SystemLog.created_at < cutoff_date)
    result = await db.execute(delete_query)
    logs_to_delete = result.scalars().all()

    for log in logs_to_delete:
        await db.delete(log)

    await db.commit()

    return {
        "message": f"Deleted {deleted_count} log entries older than {days_to_keep} days",
        "deleted_count": deleted_count
    }


@router.get("/export/csv")
async def export_logs_csv(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    hours: int = Query(24, ge=1, le=168, description="Hours of logs to export"),
    level: Optional[str] = Query(None, description="Filter by log level"),
) -> Any:
    """Export logs as CSV (returns data, client handles file download)"""

    start_time = datetime.utcnow() - timedelta(hours=hours)

    query = select(SystemLog).filter(SystemLog.created_at >= start_time)

    if level:
        try:
            level_enum = LogLevel(level.lower())
            query = query.filter(SystemLog.level == level_enum)
        except ValueError:
            pass

    query = query.order_by(desc(SystemLog.created_at))
    result = await db.execute(query)
    logs = result.scalars().all()

    # Format as CSV data
    csv_data = [
        ["ID", "Timestamp", "Level", "Source", "Component", "Message"]
    ]

    for log in logs:
        csv_data.append([
            str(log.id),
            log.created_at.isoformat() if log.created_at else "",
            log.level.value if log.level else "",
            log.source.value if log.source else "",
            log.component or "",
            log.message or ""
        ])

    return {"data": csv_data, "filename": f"system_logs_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"}
