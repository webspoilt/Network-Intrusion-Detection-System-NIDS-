"""
Alert management service
"""
import logging
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import and_, desc, func, or_, Text

from app.core.config import settings
from app.core.logging import get_logger
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.schemas.alert import AlertCreate, AlertUpdate, AlertStatistics, AlertSummary

logger = get_logger("alerts")


class AlertService:
    """Service for managing security alerts"""
    
    def __init__(self, db_session_factory):
        self.db_session_factory = db_session_factory
        self.alert_cooldown = timedelta(minutes=settings.ALERT_COOLDOWN_MINUTES)
        self.max_alerts_per_hour = settings.MAX_ALERTS_PER_HOUR
    
    async def create_alert(self, alert_data: AlertCreate) -> Alert:
        """Create a new alert"""
        try:
            async with self.db_session_factory() as db:
                # Check for duplicate alerts (cooldown period)
                recent_alerts = await self._check_recent_alerts(
                    db, alert_data.source_ip, alert_data.category
                )
                
                if recent_alerts:
                    # Update existing alert instead of creating new one
                    alert = recent_alerts[0]
                    await self._update_existing_alert(db, alert, alert_data)
                else:
                    # Create new alert
                    alert = Alert(**alert_data.dict())
                    db.add(alert)
                    await db.commit()
                    await db.refresh(alert)
                    
                    logger.info("Alert created", 
                              alert_id=str(alert.id), 
                              title=alert.title,
                              severity=alert.severity.value)
                
                return alert
                
        except Exception as e:
            logger.error("Alert creation error", error=str(e))
            raise
    
    async def _check_recent_alerts(
        self, 
        db: AsyncSession, 
        source_ip: Optional[str], 
        category: Optional[str]
    ) -> List[Alert]:
        """Check for recent similar alerts"""
        cutoff_time = datetime.utcnow() - self.alert_cooldown
        
        query = select(Alert).filter(
            and_(
                Alert.first_seen >= cutoff_time,
                Alert.status != AlertStatus.RESOLVED
            )
        )
        
        if source_ip:
            query = query.filter(Alert.source_ip == source_ip)
        
        if category:
            query = query.filter(Alert.category == category)
        
        result = await db.execute(query.order_by(desc(Alert.first_seen)))
        return result.scalars().all()
    
    async def _update_existing_alert(
        self, 
        db: AsyncSession, 
        alert: Alert, 
        new_alert_data: AlertCreate
    ):
        """Update existing alert with new information"""
        try:
            # Update last seen timestamp
            alert.last_seen = datetime.utcnow()
            
            # Update description to include latest incident
            current_time = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
            updated_description = f"{alert.description}\n\n[{current_time}] Latest incident: {new_alert_data.description}"
            alert.description = updated_description
            
            # Update confidence if new one is higher
            if (new_alert_data.confidence and 
                (not alert.confidence or new_alert_data.confidence > alert.confidence)):
                alert.confidence = new_alert_data.confidence
            
            # Update evidence if provided
            if new_alert_data.evidence:
                if alert.evidence is None:
                    alert.evidence = {}
                alert.evidence.update(new_alert_data.evidence)
            
            await db.commit()
            logger.info("Alert updated", 
                       alert_id=str(alert.id), 
                       last_seen=alert.last_seen)
            
        except Exception as e:
            logger.error("Alert update error", error=str(e), alert_id=str(alert.id))
            raise
    
    async def get_alert(self, alert_id: UUID) -> Optional[Alert]:
        """Get alert by ID"""
        async with self.db_session_factory() as db:
            result = await db.execute(select(Alert).filter(Alert.id == alert_id))
            return result.scalar_one_or_none()
    
    async def get_alerts(
        self,
        page: int = 1,
        size: int = 20,
        status: Optional[AlertStatus] = None,
        severity: Optional[AlertSeverity] = None,
        category: Optional[str] = None,
        source_ip: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None
    ) -> Dict[str, Any]:
        """Get paginated list of alerts with filters"""
        async with self.db_session_factory() as db:
            # Build query
            query = select(Alert)
            
            # Apply filters
            if status:
                query = query.filter(Alert.status == status)
            
            if severity:
                query = query.filter(Alert.severity == severity)
            
            if category:
                query = query.filter(Alert.category == category)
            
            if source_ip:
                query = query.filter(Alert.source_ip == source_ip)
            
            if start_date:
                query = query.filter(Alert.first_seen >= start_date)
            
            if end_date:
                query = query.filter(Alert.first_seen <= end_date)
            
            # Get total count
            count_query = select(func.count(Alert.id)).select_from(query.subquery())
            total_result = await db.execute(count_query)
            total = total_result.scalar()
            
            # Apply pagination
            offset = (page - 1) * size
            query = query.order_by(desc(Alert.first_seen)).offset(offset).limit(size)
            
            # Execute query
            result = await db.execute(query)
            alerts = result.scalars().all()
            
            return {
                'items': alerts,
                'total': total,
                'page': page,
                'size': size,
                'pages': (total + size - 1) // size
            }
    
    async def update_alert(
        self, 
        alert_id: UUID, 
        alert_update: AlertUpdate
    ) -> Optional[Alert]:
        """Update alert"""
        async with self.db_session_factory() as db:
            # Get alert
            result = await db.execute(select(Alert).filter(Alert.id == alert_id))
            alert = result.scalar_one_or_none()
            
            if not alert:
                return None
            
            # Update fields
            update_data = alert_update.dict(exclude_unset=True)
            
            # Handle status changes
            if 'status' in update_data:
                old_status = alert.status
                alert.status = update_data['status']
                
                # Update timestamps based on status
                if old_status != AlertStatus.ACKNOWLEDGED and alert.status == AlertStatus.ACKNOWLEDGED:
                    alert.acknowledged_at = datetime.utcnow()
                elif old_status != AlertStatus.RESOLVED and alert.status == AlertStatus.RESOLVED:
                    alert.resolved_at = datetime.utcnow()
            
            # Update other fields
            for field, value in update_data.items():
                if field != 'status' and hasattr(alert, field):
                    setattr(alert, field, value)
            
            await db.commit()
            await db.refresh(alert)
            
            logger.info("Alert updated", alert_id=str(alert_id), status=alert.status.value)
            return alert
    
    async def delete_alert(self, alert_id: UUID) -> bool:
        """Delete alert"""
        async with self.db_session_factory() as db:
            result = await db.execute(select(Alert).filter(Alert.id == alert_id))
            alert = result.scalar_one_or_none()
            
            if not alert:
                return False
            
            await db.delete(alert)
            await db.commit()
            
            logger.info("Alert deleted", alert_id=str(alert_id))
            return True
    
    async def get_alert_statistics(
        self,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None
    ) -> AlertStatistics:
        """Get alert statistics"""
        async with self.db_session_factory() as db:
            # Default date range: last 24 hours
            if not start_date:
                start_date = datetime.utcnow() - timedelta(days=1)
            if not end_date:
                end_date = datetime.utcnow()
            
            # Base query with date filter
            base_query = select(Alert).filter(
                and_(
                    Alert.first_seen >= start_date,
                    Alert.first_seen <= end_date
                )
            )
            
            # Get total counts
            total_result = await db.execute(select(func.count(Alert.id)).select_from(base_query.subquery()))
            total_alerts = total_result.scalar()
            
            # Status counts
            status_counts = {}
            for status in AlertStatus:
                count_result = await db.execute(
                    select(func.count(Alert.id)).select_from(
                        base_query.filter(Alert.status == status).subquery()
                    )
                )
                status_counts[status.value] = count_result.scalar()
            
            # Severity counts
            severity_counts = {}
            for severity in AlertSeverity:
                count_result = await db.execute(
                    select(func.count(Alert.id)).select_from(
                        base_query.filter(Alert.severity == severity).subquery()
                    )
                )
                severity_counts[severity.value] = count_result.scalar()
            
            # Category counts
            category_query = select(
                Alert.category,
                func.count(Alert.id)
            ).select_from(base_query).group_by(Alert.category)
            
            category_result = await db.execute(category_query)
            alerts_by_category = dict(category_result.all())
            
            # Source IP counts (top 10)
            source_query = select(
                Alert.source_ip,
                func.count(Alert.id)
            ).select_from(base_query).group_by(Alert.source_ip).order_by(
                desc(func.count(Alert.id))
            ).limit(10)
            
            source_result = await db.execute(source_query)
            alerts_by_source_ip = dict(source_result.all())
            
            # Calculate average resolution time
            resolved_query = select(
                func.avg(func.extract('epoch', Alert.resolved_at - Alert.first_seen))
            ).select_from(base_query.filter(
                and_(
                    Alert.status == AlertStatus.RESOLVED,
                    Alert.resolved_at.isnot(None)
                )
            ))
            
            resolution_result = await db.execute(resolved_query)
            resolution_time_avg = resolution_result.scalar() or 0
            
            return AlertStatistics(
                total_alerts=total_alerts,
                new_alerts=status_counts.get('new', 0),
                acknowledged_alerts=status_counts.get('acknowledged', 0),
                investigating_alerts=status_counts.get('investigating', 0),
                resolved_alerts=status_counts.get('resolved', 0),
                false_positive_alerts=status_counts.get('false_positive', 0),
                critical_alerts=severity_counts.get('critical', 0),
                high_alerts=severity_counts.get('high', 0),
                medium_alerts=severity_counts.get('medium', 0),
                low_alerts=severity_counts.get('low', 0),
                alerts_by_category=alerts_by_category,
                alerts_by_source_ip=alerts_by_source_ip,
                resolution_time_avg=resolution_time_avg,
                time_range={
                    'start_date': start_date.isoformat(),
                    'end_date': end_date.isoformat()
                }
            )
    
    async def get_alert_summary(self) -> AlertSummary:
        """Get alert summary for dashboard"""
        async with self.db_session_factory() as db:
            # Recent alerts (last 24 hours)
            recent_cutoff = datetime.utcnow() - timedelta(days=1)
            recent_query = select(Alert).filter(Alert.first_seen >= recent_cutoff)
            recent_result = await db.execute(recent_query)
            recent_alerts = recent_result.scalars().all()
            
            # Calculate counts
            total_count = len(recent_alerts)
            critical_count = sum(1 for alert in recent_alerts if alert.severity == AlertSeverity.CRITICAL)
            high_count = sum(1 for alert in recent_alerts if alert.severity == AlertSeverity.HIGH)
            new_count = sum(1 for alert in recent_alerts if alert.status == AlertStatus.NEW)
            
            # Get last alert time
            last_alert_time = max(alert.first_seen for alert in recent_alerts) if recent_alerts else None
            
            # Get top sources
            source_counts = {}
            for alert in recent_alerts:
                if alert.source_ip:
                    source_counts[alert.source_ip] = source_counts.get(alert.source_ip, 0) + 1
            
            top_sources = [
                {'ip': ip, 'count': count} 
                for ip, count in sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:5]
            ]
            
            # Get categories
            category_counts = {}
            for alert in recent_alerts:
                if alert.category:
                    category_counts[alert.category] = category_counts.get(alert.category, 0) + 1
            
            categories = [
                {'category': cat, 'count': count}
                for cat, count in sorted(category_counts.items(), key=lambda x: x[1], reverse=True)[:5]
            ]
            
            return AlertSummary(
                total_count=total_count,
                critical_count=critical_count,
                high_count=high_count,
                new_count=new_count,
                last_alert_time=last_alert_time,
                top_sources=top_sources,
                categories=categories
            )
    
    async def acknowledge_alert(self, alert_id: UUID, user_id: str) -> bool:
        """Acknowledge alert"""
        async with self.db_session_factory() as db:
            result = await db.execute(select(Alert).filter(Alert.id == alert_id))
            alert = result.scalar_one_or_none()
            
            if not alert:
                return False
            
            alert.status = AlertStatus.ACKNOWLEDGED
            alert.acknowledged_at = datetime.utcnow()
            alert.assigned_to_user_id = user_id
            
            await db.commit()
            
            logger.info("Alert acknowledged", alert_id=str(alert_id), user_id=user_id)
            return True
    
    async def resolve_alert(self, alert_id: UUID, user_id: str) -> bool:
        """Resolve alert"""
        async with self.db_session_factory() as db:
            result = await db.execute(select(Alert).filter(Alert.id == alert_id))
            alert = result.scalar_one_or_none()
            
            if not alert:
                return False
            
            alert.status = AlertStatus.RESOLVED
            alert.resolved_at = datetime.utcnow()
            alert.assigned_to_user_id = user_id
            
            await db.commit()
            
            logger.info("Alert resolved", alert_id=str(alert_id), user_id=user_id)
            return True