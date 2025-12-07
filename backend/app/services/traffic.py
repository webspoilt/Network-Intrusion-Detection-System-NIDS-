"""
Traffic log service for managing network traffic data
"""
import logging
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any, Tuple
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import and_, desc, func, or_, text

from app.core.config import settings
from app.core.logging import get_logger
from app.models.traffic import TrafficLog
from app.schemas.traffic import TrafficLogCreate, TrafficStats, TrafficAnalysisRequest

logger = get_logger("traffic")


class TrafficService:
    """Service for managing network traffic logs and statistics"""
    
    def __init__(self, db_session_factory):
        self.db_session_factory = db_session_factory
    
    async def create_traffic_log(self, traffic_data: TrafficLogCreate) -> TrafficLog:
        """Create a new traffic log entry"""
        try:
            async with self.db_session_factory() as db:
                traffic_log = TrafficLog(**traffic_data.dict())
                db.add(traffic_log)
                await db.commit()
                await db.refresh(traffic_log)
                
                logger.debug("Traffic log created", 
                           id=str(traffic_log.id),
                           src=f"{traffic_log.src_ip}:{traffic_log.src_port}",
                           dst=f"{traffic_log.dst_ip}:{traffic_log.dst_port}")
                
                return traffic_log
                
        except Exception as e:
            logger.error("Traffic log creation error", error=str(e))
            raise
    
    async def get_traffic_log(self, log_id: UUID) -> Optional[TrafficLog]:
        """Get traffic log by ID"""
        async with self.db_session_factory() as db:
            result = await db.execute(select(TrafficLog).filter(TrafficLog.id == log_id))
            return result.scalar_one_or_none()
    
    async def get_traffic_logs(
        self,
        page: int = 1,
        size: int = 20,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        interface: Optional[str] = None,
        protocol: Optional[str] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        anomaly_only: bool = False
    ) -> Dict[str, Any]:
        """Get paginated traffic logs with filters"""
        async with self.db_session_factory() as db:
            # Build base query
            query = select(TrafficLog)
            
            # Apply time filter
            if start_time:
                query = query.filter(TrafficLog.timestamp >= start_time)
            if end_time:
                query = query.filter(TrafficLog.timestamp <= end_time)
            
            # Apply interface filter
            if interface:
                query = query.filter(TrafficLog.interface == interface)
            
            # Apply protocol filter
            if protocol:
                query = query.filter(TrafficLog.protocol == protocol)
            
            # Apply IP filters
            if src_ip:
                query = query.filter(TrafficLog.src_ip.like(f"%{src_ip}%"))
            if dst_ip:
                query = query.filter(TrafficLog.dst_ip.like(f"%{dst_ip}%"))
            
            # Apply anomaly filter
            if anomaly_only:
                query = query.filter(TrafficLog.is_anomaly == True)
            
            # Get total count
            count_query = select(func.count(TrafficLog.id)).select_from(query.subquery())
            total_result = await db.execute(count_query)
            total = total_result.scalar()
            
            # Apply pagination and ordering
            offset = (page - 1) * size
            query = query.order_by(desc(TrafficLog.timestamp)).offset(offset).limit(size)
            
            # Execute query
            result = await db.execute(query)
            traffic_logs = result.scalars().all()
            
            return {
                'items': traffic_logs,
                'total': total,
                'page': page,
                'size': size,
                'pages': (total + size - 1) // size
            }
    
    async def get_traffic_statistics(
        self,
        interface: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> TrafficStats:
        """Get traffic statistics"""
        async with self.db_session_factory() as db:
            # Default time range: last hour
            if not start_time:
                start_time = datetime.utcnow() - timedelta(hours=1)
            if not end_time:
                end_time = datetime.utcnow()
            
            # Build base query
            query = select(TrafficLog).filter(
                and_(
                    TrafficLog.timestamp >= start_time,
                    TrafficLog.timestamp <= end_time
                )
            )
            
            # Apply interface filter
            if interface:
                query = query.filter(TrafficLog.interface == interface)
            
            # Get all traffic logs for analysis
            result = await db.execute(query)
            traffic_logs = result.scalars().all()
            
            if not traffic_logs:
                return TrafficStats(
                    total_packets=0,
                    total_bytes=0,
                    packets_per_second=0.0,
                    bytes_per_second=0.0,
                    unique_sources=0,
                    unique_destinations=0,
                    protocols={},
                    top_sources=[],
                    top_destinations=[],
                    anomalies_detected=0,
                    time_range={
                        'start_time': start_time.isoformat(),
                        'end_time': end_time.isoformat()
                    }
                )
            
            # Calculate basic statistics
            total_packets = len(traffic_logs)
            total_bytes = sum(log.packet_size or 0 for log in traffic_logs)
            time_diff = (end_time - start_time).total_seconds()
            packets_per_second = total_packets / time_diff if time_diff > 0 else 0
            bytes_per_second = total_bytes / time_diff if time_diff > 0 else 0
            
            # Get unique sources and destinations
            unique_sources = len(set(log.src_ip for log in traffic_logs if log.src_ip))
            unique_destinations = len(set(log.dst_ip for log in traffic_logs if log.dst_ip))
            
            # Protocol distribution
            protocols = {}
            for log in traffic_logs:
                protocol = log.protocol or 'UNKNOWN'
                protocols[protocol] = protocols.get(protocol, 0) + 1
            
            # Top sources
            source_counts = {}
            for log in traffic_logs:
                if log.src_ip:
                    source_counts[log.src_ip] = source_counts.get(log.src_ip, 0) + 1
            
            top_sources = [
                {'ip': ip, 'count': count, 'percentage': (count / total_packets) * 100}
                for ip, count in sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:10]
            ]
            
            # Top destinations
            dest_counts = {}
            for log in traffic_logs:
                if log.dst_ip:
                    dest_counts[log.dst_ip] = dest_counts.get(log.dst_ip, 0) + 1
            
            top_destinations = [
                {'ip': ip, 'count': count, 'percentage': (count / total_packets) * 100}
                for ip, count in sorted(dest_counts.items(), key=lambda x: x[1], reverse=True)[:10]
            ]
            
            # Count anomalies
            anomalies_detected = sum(1 for log in traffic_logs if log.is_anomaly)
            
            return TrafficStats(
                total_packets=total_packets,
                total_bytes=total_bytes,
                packets_per_second=packets_per_second,
                bytes_per_second=bytes_per_second,
                unique_sources=unique_sources,
                unique_destinations=unique_destinations,
                protocols=protocols,
                top_sources=top_sources,
                top_destinations=top_destinations,
                anomalies_detected=anomalies_detected,
                time_range={
                    'start_time': start_time.isoformat(),
                    'end_time': end_time.isoformat(),
                    'duration_seconds': time_diff
                }
            )
    
    async def get_traffic_trends(
        self,
        interface: Optional[str] = None,
        hours: int = 24
    ) -> List[Dict[str, Any]]:
        """Get traffic trends over time"""
        async with self.db_session_factory() as db:
            end_time = datetime.utcnow()
            start_time = end_time - timedelta(hours=hours)
            
            # Build query with time grouping
            query = select(
                func.strftime('%Y-%m-%d %H:00:00', TrafficLog.timestamp).label('hour'),
                func.count(TrafficLog.id).label('packet_count'),
                func.sum(TrafficLog.packet_size).label('total_bytes'),
                func.sum(func.case([(TrafficLog.is_anomaly == True, 1)], else_=0)).label('anomaly_count')
            ).filter(
                and_(
                    TrafficLog.timestamp >= start_time,
                    TrafficLog.timestamp <= end_time
                )
            )
            
            # Apply interface filter
            if interface:
                query = query.filter(TrafficLog.interface == interface)
            
            # Group by hour and get results
            query = query.group_by('hour').order_by('hour')
            
            result = await db.execute(query)
            trends = result.all()
            
            # Format results
            formatted_trends = []
            for trend in trends:
                formatted_trends.append({
                    'timestamp': trend.hour,
                    'packets': trend.packet_count,
                    'bytes': trend.total_bytes or 0,
                    'anomalies': trend.anomaly_count,
                    'anomaly_rate': (trend.anomaly_count / trend.packet_count * 100) if trend.packet_count > 0 else 0
                })
            
            return formatted_trends
    
    async def get_anomaly_details(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        min_score: Optional[float] = None,
        anomaly_type: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Get detailed anomaly information"""
        async with self.db_session_factory() as db:
            # Default time range: last 24 hours
            if not start_time:
                start_time = datetime.utcnow() - timedelta(hours=24)
            if not end_time:
                end_time = datetime.utcnow()
            
            # Build query
            query = select(TrafficLog).filter(
                and_(
                    TrafficLog.timestamp >= start_time,
                    TrafficLog.timestamp <= end_time,
                    TrafficLog.is_anomaly == True
                )
            )
            
            # Apply additional filters
            if min_score:
                query = query.filter(TrafficLog.anomaly_score >= min_score)
            
            if anomaly_type:
                query = query.filter(TrafficLog.anomaly_type == anomaly_type)
            
            # Order by anomaly score (highest first)
            query = query.order_by(desc(TrafficLog.anomaly_score)).limit(100)
            
            result = await db.execute(query)
            anomalies = result.scalars().all()
            
            # Format anomaly details
            anomaly_details = []
            for anomaly in anomalies:
                anomaly_details.append({
                    'id': str(anomaly.id),
                    'timestamp': anomaly.timestamp.isoformat(),
                    'interface': anomaly.interface,
                    'src_ip': anomaly.src_ip,
                    'src_port': anomaly.src_port,
                    'dst_ip': anomaly.dst_ip,
                    'dst_port': anomaly.dst_port,
                    'protocol': anomaly.protocol,
                    'packet_size': anomaly.packet_size,
                    'anomaly_score': anomaly.anomaly_score,
                    'confidence': anomaly.confidence,
                    'anomaly_type': anomaly.anomaly_type,
                    'headers': anomaly.headers
                })
            
            return anomaly_details
    
    async def delete_traffic_logs(
        self,
        before_date: datetime,
        keep_anomalies: bool = True
    ) -> int:
        """Delete old traffic logs (cleanup function)"""
        async with self.db_session_factory() as db:
            # Build delete query
            query = select(TrafficLog).filter(TrafficLog.timestamp < before_date)
            
            if keep_anomalies:
                query = query.filter(TrafficLog.is_anomaly == False)
            
            result = await db.execute(query)
            logs_to_delete = result.scalars().all()
            
            # Delete logs
            count = 0
            for log in logs_to_delete:
                await db.delete(log)
                count += 1
            
            await db.commit()
            
            logger.info("Traffic logs deleted", 
                       count=count, 
                       before_date=before_date.isoformat(),
                       keep_anomalies=keep_anomalies)
            
            return count
    
    async def update_anomaly_flags(
        self,
        log_ids: List[UUID],
        is_anomaly: bool,
        anomaly_score: Optional[float] = None,
        anomaly_type: Optional[str] = None
    ) -> int:
        """Update anomaly flags for multiple traffic logs"""
        async with self.db_session_factory() as db:
            # Get logs to update
            result = await db.execute(select(TrafficLog).filter(TrafficLog.id.in_(log_ids)))
            logs = result.scalars().all()
            
            # Update each log
            count = 0
            for log in logs:
                log.is_anomaly = is_anomaly
                if anomaly_score is not None:
                    log.anomaly_score = anomaly_score
                if anomaly_type is not None:
                    log.anomaly_type = anomaly_type
                count += 1
            
            await db.commit()
            
            logger.info("Anomaly flags updated", 
                       count=count, 
                       is_anomaly=is_anomaly,
                       log_ids=[str(id) for id in log_ids])
            
            return count