"""
Traffic monitoring endpoints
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
from app.models.traffic import TrafficLog
from app.models.user import User
from app.schemas.traffic import (
    TrafficLogCreate,
    TrafficLogResponse,
    TrafficStatsResponse,
    TrafficLogListResponse,
)
from app.schemas.common import PaginatedResponse

router = APIRouter()


@router.get("/", response_model=TrafficLogListResponse)
async def list_traffic_logs(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Items per page"),
    interface: Optional[str] = Query(None, description="Filter by interface"),
    protocol: Optional[str] = Query(None, description="Filter by protocol"),
    src_ip: Optional[str] = Query(None, description="Filter by source IP"),
    dst_ip: Optional[str] = Query(None, description="Filter by destination IP"),
    anomaly_only: bool = Query(False, description="Show only anomalies"),
    start_time: Optional[datetime] = Query(None, description="Start time filter"),
    end_time: Optional[datetime] = Query(None, description="End time filter"),
) -> Any:
    """Get paginated list of traffic logs with filters"""

    # Build query
    query = select(TrafficLog)
    count_query = select(func.count(TrafficLog.id))

    # Apply filters
    if interface:
        query = query.filter(TrafficLog.interface == interface)
        count_query = count_query.filter(TrafficLog.interface == interface)
    if protocol:
        query = query.filter(TrafficLog.protocol == protocol)
        count_query = count_query.filter(TrafficLog.protocol == protocol)
    if src_ip:
        query = query.filter(TrafficLog.src_ip == src_ip)
        count_query = count_query.filter(TrafficLog.src_ip == src_ip)
    if dst_ip:
        query = query.filter(TrafficLog.dst_ip == dst_ip)
        count_query = count_query.filter(TrafficLog.dst_ip == dst_ip)
    if anomaly_only:
        query = query.filter(TrafficLog.is_anomaly == True)
        count_query = count_query.filter(TrafficLog.is_anomaly == True)
    if start_time:
        query = query.filter(TrafficLog.timestamp >= start_time)
        count_query = count_query.filter(TrafficLog.timestamp >= start_time)
    if end_time:
        query = query.filter(TrafficLog.timestamp <= end_time)
        count_query = count_query.filter(TrafficLog.timestamp <= end_time)

    # Get total count
    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    # Apply pagination
    offset = (page - 1) * size
    query = query.order_by(desc(TrafficLog.timestamp)).offset(offset).limit(size)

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


@router.get("/stats", response_model=TrafficStatsResponse)
async def get_traffic_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    hours: int = Query(24, ge=1, le=168, description="Hours to analyze"),
    interface: Optional[str] = Query(None, description="Filter by interface"),
) -> Any:
    """Get traffic statistics for the specified time period"""

    start_time = datetime.utcnow() - timedelta(hours=hours)

    # Build base query
    base_filter = TrafficLog.timestamp >= start_time
    if interface:
        base_filter = base_filter & (TrafficLog.interface == interface)

    # Get total packets and bytes
    stats_query = select(
        func.count(TrafficLog.id).label("total_packets"),
        func.sum(TrafficLog.packet_size).label("total_bytes"),
        func.count(TrafficLog.id).filter(TrafficLog.is_anomaly == True).label("anomalies_detected"),
        func.count(func.distinct(TrafficLog.src_ip)).label("unique_sources"),
        func.count(func.distinct(TrafficLog.dst_ip)).label("unique_destinations"),
    ).filter(base_filter)

    result = await db.execute(stats_query)
    stats = result.one()

    # Get protocol distribution
    protocol_query = select(
        TrafficLog.protocol,
        func.count(TrafficLog.id).label("count")
    ).filter(base_filter).group_by(TrafficLog.protocol)

    protocol_result = await db.execute(protocol_query)
    protocols = {row[0]: row[1] for row in protocol_result.all()}

    # Get top sources
    top_sources_query = select(
        TrafficLog.src_ip,
        func.count(TrafficLog.id).label("count")
    ).filter(base_filter).group_by(TrafficLog.src_ip).order_by(
        desc(func.count(TrafficLog.id))
    ).limit(10)

    sources_result = await db.execute(top_sources_query)
    total_packets = stats.total_packets or 1
    top_sources = [
        {"ip": row[0], "count": row[1], "percentage": (row[1] / total_packets) * 100}
        for row in sources_result.all()
    ]

    # Get top destinations
    top_dests_query = select(
        TrafficLog.dst_ip,
        func.count(TrafficLog.id).label("count")
    ).filter(base_filter).group_by(TrafficLog.dst_ip).order_by(
        desc(func.count(TrafficLog.id))
    ).limit(10)

    dests_result = await db.execute(top_dests_query)
    top_destinations = [
        {"ip": row[0], "count": row[1], "percentage": (row[1] / total_packets) * 100}
        for row in dests_result.all()
    ]

    duration_seconds = hours * 3600

    return {
        "total_packets": stats.total_packets or 0,
        "total_bytes": stats.total_bytes or 0,
        "packets_per_second": (stats.total_packets or 0) / duration_seconds,
        "bytes_per_second": (stats.total_bytes or 0) / duration_seconds,
        "unique_sources": stats.unique_sources or 0,
        "unique_destinations": stats.unique_destinations or 0,
        "protocols": protocols,
        "top_sources": top_sources,
        "top_destinations": top_destinations,
        "anomalies_detected": stats.anomalies_detected or 0,
        "time_range": {
            "start_time": start_time.isoformat(),
            "end_time": datetime.utcnow().isoformat(),
            "duration_seconds": duration_seconds
        }
    }


@router.get("/timeline")
async def get_traffic_timeline(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    hours: int = Query(24, ge=1, le=168, description="Hours to analyze"),
    interval_minutes: int = Query(60, ge=5, le=1440, description="Interval in minutes"),
    interface: Optional[str] = Query(None, description="Filter by interface"),
) -> Any:
    """Get traffic timeline data for charts"""

    start_time = datetime.utcnow() - timedelta(hours=hours)

    # This is a simplified version - in production, you'd use date_trunc or similar
    base_filter = TrafficLog.timestamp >= start_time
    if interface:
        base_filter = base_filter & (TrafficLog.interface == interface)

    query = select(TrafficLog).filter(base_filter).order_by(TrafficLog.timestamp)
    result = await db.execute(query)
    logs = result.scalars().all()

    # Aggregate by interval
    timeline = []
    current_interval_start = start_time
    interval_delta = timedelta(minutes=interval_minutes)

    while current_interval_start < datetime.utcnow():
        interval_end = current_interval_start + interval_delta
        interval_logs = [
            log for log in logs
            if current_interval_start <= log.timestamp < interval_end
        ]

        packets = len(interval_logs)
        bytes_total = sum(log.packet_size or 0 for log in interval_logs)
        anomalies = sum(1 for log in interval_logs if log.is_anomaly)

        timeline.append({
            "timestamp": current_interval_start.isoformat(),
            "packets": packets,
            "bytes": bytes_total,
            "anomalies": anomalies,
            "anomaly_rate": (anomalies / packets * 100) if packets > 0 else 0
        })

        current_interval_start = interval_end

    return {"timeline": timeline}


@router.get("/{log_id}", response_model=TrafficLogResponse)
async def get_traffic_log(
    log_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get a specific traffic log by ID"""

    result = await db.execute(select(TrafficLog).filter(TrafficLog.id == log_id))
    log = result.scalar_one_or_none()

    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Traffic log not found"
        )

    return log


@router.delete("/{log_id}")
async def delete_traffic_log(
    log_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Delete a traffic log (admin only)"""

    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions"
        )

    result = await db.execute(select(TrafficLog).filter(TrafficLog.id == log_id))
    log = result.scalar_one_or_none()

    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Traffic log not found"
        )

    await db.delete(log)
    await db.commit()

    return {"message": "Traffic log deleted successfully"}


@router.post("/clear")
async def clear_old_traffic_logs(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    days_to_keep: int = Query(30, ge=1, le=365, description="Days of logs to keep"),
) -> Any:
    """Clear traffic logs older than specified days (admin only)"""

    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions"
        )

    cutoff_date = datetime.utcnow() - timedelta(days=days_to_keep)

    # Count logs to be deleted
    count_query = select(func.count(TrafficLog.id)).filter(TrafficLog.timestamp < cutoff_date)
    count_result = await db.execute(count_query)
    deleted_count = count_result.scalar() or 0

    # Delete old logs
    delete_query = select(TrafficLog).filter(TrafficLog.timestamp < cutoff_date)
    result = await db.execute(delete_query)
    logs_to_delete = result.scalars().all()

    for log in logs_to_delete:
        await db.delete(log)

    await db.commit()

    return {
        "message": f"Deleted {deleted_count} traffic logs older than {days_to_keep} days",
        "deleted_count": deleted_count
    }


@router.post("/export/pcap")
async def export_traffic_pcap(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    hours: int = Query(24, ge=1, le=168, description="Hours of traffic to export"),
    interface: Optional[str] = Query(None, description="Filter by interface"),
    protocol: Optional[str] = Query(None, description="Filter by protocol"),
    anomaly_only: bool = Query(False, description="Export only anomalies"),
    max_packets: int = Query(10000, ge=1, le=100000, description="Maximum packets"),
) -> Any:
    """Export traffic logs to PCAP format"""

    from app.services.pcap_export import pcap_service

    start_time = datetime.utcnow() - timedelta(hours=hours)

    result = await pcap_service.export_traffic_to_pcap(
        db=db,
        start_time=start_time,
        interface=interface,
        protocol=protocol,
        anomaly_only=anomaly_only,
        max_packets=max_packets
    )

    if not result["success"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result.get("error", "Export failed")
        )

    return result


@router.get("/export/stats")
async def get_export_stats(
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get statistics about PCAP exports"""

    from app.services.pcap_export import pcap_service

    return pcap_service.get_export_stats()


@router.post("/export/cleanup")
async def cleanup_exports(
    current_user: User = Depends(get_current_user),
    max_age_hours: int = Query(24, ge=1, le=168, description="Max age in hours"),
) -> Any:
    """Clean up old PCAP export files (admin only)"""

    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions"
        )

    from app.services.pcap_export import pcap_service

    deleted_count = pcap_service.cleanup_old_exports(max_age_hours)

    return {
        "message": f"Deleted {deleted_count} export files older than {max_age_hours} hours",
        "deleted_count": deleted_count
    }
