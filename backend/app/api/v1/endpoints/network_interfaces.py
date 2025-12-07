"""
Network interfaces endpoints
"""
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.config import settings
from app.core.security import get_current_user
from app.core.logging import get_logger
from app.db.session import get_db
from app.models.network_interface import NetworkInterface
from app.models.user import User
from app.schemas.network_interface import (
    NetworkInterfaceCreate,
    NetworkInterfaceUpdate,
    NetworkInterfaceResponse,
)

logger = get_logger("network_interfaces")
router = APIRouter()


@router.get("/")
async def list_interfaces(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    active_only: bool = Query(False, description="Show only active interfaces"),
    monitoring_only: bool = Query(False, description="Show only monitoring interfaces"),
) -> Any:
    """Get list of all network interfaces"""

    query = select(NetworkInterface)

    if active_only:
        query = query.filter(NetworkInterface.is_active == True)

    if monitoring_only:
        query = query.filter(NetworkInterface.is_monitoring == True)

    result = await db.execute(query)
    interfaces = result.scalars().all()

    return {"interfaces": interfaces}


@router.get("/available")
async def get_available_interfaces(
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get list of available system network interfaces"""
    import psutil

    interfaces = []

    try:
        # Get interface stats
        stats = psutil.net_if_stats()

        # Get interface addresses
        addrs = psutil.net_if_addrs()

        for name, stat in stats.items():
            if name == 'lo':  # Skip loopback
                continue

            interface_addrs = addrs.get(name, [])
            ip_addresses = [
                addr.address for addr in interface_addrs
                if addr.family.name in ['AF_INET', 'AF_INET6']
            ]
            mac_addresses = [
                addr.address for addr in interface_addrs
                if addr.family.name == 'AF_PACKET'
            ]

            interfaces.append({
                "name": name,
                "is_up": stat.isup,
                "speed": stat.speed,
                "mtu": stat.mtu,
                "ip_addresses": ip_addresses,
                "mac_address": mac_addresses[0] if mac_addresses else None,
                "duplex": stat.duplex.name if hasattr(stat.duplex, 'name') else str(stat.duplex)
            })
    except Exception as e:
        logger.error("Error getting system interfaces", error=str(e))

    return {"interfaces": interfaces}


@router.post("/", status_code=status.HTTP_201_CREATED)
async def create_interface(
    interface_data: NetworkInterfaceCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Register a network interface for monitoring"""

    # Check if interface already exists
    existing = await db.execute(
        select(NetworkInterface).filter(NetworkInterface.name == interface_data.name)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Interface already registered"
        )

    interface = NetworkInterface(
        name=interface_data.name,
        description=interface_data.description,
        is_active=True,
        is_monitoring=False,
        ip_address=interface_data.ip_address,
        mac_address=interface_data.mac_address,
        interface_type=interface_data.interface_type,
        capture_filter=interface_data.capture_filter,
        buffer_size=interface_data.buffer_size or 1024
    )

    db.add(interface)
    await db.commit()
    await db.refresh(interface)

    logger.info("Interface registered", interface_name=interface.name)

    return interface


@router.get("/{interface_id}")
async def get_interface(
    interface_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get a specific interface by ID"""

    result = await db.execute(
        select(NetworkInterface).filter(NetworkInterface.id == interface_id)
    )
    interface = result.scalar_one_or_none()

    if not interface:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Interface not found"
        )

    return interface


@router.patch("/{interface_id}")
async def update_interface(
    interface_id: str,
    interface_update: NetworkInterfaceUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Update interface configuration"""

    result = await db.execute(
        select(NetworkInterface).filter(NetworkInterface.id == interface_id)
    )
    interface = result.scalar_one_or_none()

    if not interface:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Interface not found"
        )

    update_data = interface_update.dict(exclude_unset=True)

    for field, value in update_data.items():
        setattr(interface, field, value)

    await db.commit()
    await db.refresh(interface)

    return interface


@router.post("/{interface_id}/start-monitoring")
async def start_monitoring(
    interface_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
    capture_filter: Optional[str] = Query(None, description="BPF filter for capture"),
) -> Any:
    """Start packet capture on interface"""

    result = await db.execute(
        select(NetworkInterface).filter(NetworkInterface.id == interface_id)
    )
    interface = result.scalar_one_or_none()

    if not interface:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Interface not found"
        )

    if interface.is_monitoring:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Interface is already being monitored"
        )

    # Update interface status
    interface.is_monitoring = True
    interface.last_capture_start = datetime.utcnow()
    if capture_filter:
        interface.capture_filter = capture_filter

    await db.commit()
    await db.refresh(interface)

    logger.info("Started monitoring interface", interface_name=interface.name)

    return {
        "message": f"Started monitoring on interface {interface.name}",
        "interface": interface
    }


@router.post("/{interface_id}/stop-monitoring")
async def stop_monitoring(
    interface_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Stop packet capture on interface"""

    result = await db.execute(
        select(NetworkInterface).filter(NetworkInterface.id == interface_id)
    )
    interface = result.scalar_one_or_none()

    if not interface:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Interface not found"
        )

    if not interface.is_monitoring:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Interface is not being monitored"
        )

    # Update interface status
    interface.is_monitoring = False
    interface.last_capture_stop = datetime.utcnow()

    await db.commit()
    await db.refresh(interface)

    logger.info("Stopped monitoring interface", interface_name=interface.name)

    return {
        "message": f"Stopped monitoring on interface {interface.name}",
        "interface": interface
    }


@router.get("/{interface_id}/stats")
async def get_interface_stats(
    interface_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Get statistics for a specific interface"""

    result = await db.execute(
        select(NetworkInterface).filter(NetworkInterface.id == interface_id)
    )
    interface = result.scalar_one_or_none()

    if not interface:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Interface not found"
        )

    # Calculate monitoring duration
    monitoring_duration = None
    if interface.last_capture_start:
        end_time = interface.last_capture_stop or datetime.utcnow()
        monitoring_duration = (end_time - interface.last_capture_start).total_seconds()

    return {
        "interface_name": interface.name,
        "is_monitoring": interface.is_monitoring,
        "packets_captured": interface.packets_captured or 0,
        "bytes_captured": interface.bytes_captured or 0,
        "anomalies_detected": interface.anomalies_detected or 0,
        "alerts_generated": interface.alerts_generated or 0,
        "cpu_usage": interface.cpu_usage,
        "memory_usage": interface.memory_usage,
        "packet_loss_rate": interface.packet_loss_rate,
        "monitoring_duration_seconds": monitoring_duration,
        "last_capture_start": interface.last_capture_start.isoformat() if interface.last_capture_start else None,
        "last_capture_stop": interface.last_capture_stop.isoformat() if interface.last_capture_stop else None
    }


@router.delete("/{interface_id}")
async def delete_interface(
    interface_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Any:
    """Remove an interface from monitoring (admin only)"""

    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough permissions"
        )

    result = await db.execute(
        select(NetworkInterface).filter(NetworkInterface.id == interface_id)
    )
    interface = result.scalar_one_or_none()

    if not interface:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Interface not found"
        )

    if interface.is_monitoring:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete interface while monitoring is active"
        )

    await db.delete(interface)
    await db.commit()

    return {"message": "Interface removed successfully"}
