"""
Packet capture service using Scapy
"""
import asyncio
import json
import logging
from datetime import datetime
from threading import Thread
from typing import Dict, List, Optional, Callable
from collections import defaultdict

import psutil
from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.logging import get_logger
from app.models.traffic import TrafficLog
from app.models.network_interface import NetworkInterface
from app.services.ml import MLDetectionService

logger = get_logger("packet_capture")


class PacketCaptureService:
    """Service for capturing and processing network packets"""
    
    def __init__(self, db_session_factory, ml_service: MLDetectionService):
        self.db_session_factory = db_session_factory
        self.ml_service = ml_service
        self.active_captures: Dict[str, dict] = {}
        self.packet_callbacks: List[Callable] = []
        self.stats: Dict[str, dict] = defaultdict(lambda: {
            "packets_captured": 0,
            "bytes_captured": 0,
            "start_time": None,
            "last_packet_time": None
        })
    
    def add_packet_callback(self, callback: Callable):
        """Add a callback function to be called for each captured packet"""
        self.packet_callbacks.append(callback)
    
    def get_available_interfaces(self) -> List[Dict[str, any]]:
        """Get list of available network interfaces"""
        interfaces = psutil.net_if_stats()
        available = []
        
        for name, stats in interfaces.items():
            if stats.isup and name != 'lo':  # Skip loopback
                available.append({
                    "name": name,
                    "is_up": stats.isup,
                    "speed": stats.speed,
                    "mtu": stats.mtu
                })
        
        return available
    
    def start_capture(
        self, 
        interface: str, 
        filter_str: Optional[str] = None,
        packet_count: Optional[int] = None
    ) -> str:
        """Start packet capture on specified interface"""
        capture_id = f"{interface}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        
        try:
            # Configure capture parameters
            conf.use_pcap = True
            if filter_str:
                filter_expr = filter_str
            else:
                filter_expr = "ip or ip6"  # Default: capture IP and IPv6 traffic
            
            # Start capture in background thread
            capture_thread = Thread(
                target=self._capture_packets,
                args=(interface, filter_expr, capture_id, packet_count),
                daemon=True
            )
            capture_thread.start()
            
            # Store capture info
            self.active_captures[capture_id] = {
                "interface": interface,
                "filter": filter_expr,
                "start_time": datetime.utcnow(),
                "status": "running",
                "thread": capture_thread
            }
            
            # Update interface status
            asyncio.create_task(self._update_interface_status(interface, True))
            
            logger.info("Packet capture started", capture_id=capture_id, interface=interface)
            return capture_id
            
        except Exception as e:
            logger.error("Failed to start packet capture", error=str(e), interface=interface)
            raise
    
    def stop_capture(self, capture_id: str) -> bool:
        """Stop packet capture"""
        if capture_id not in self.active_captures:
            return False
        
        capture_info = self.active_captures[capture_id]
        interface = capture_info["interface"]
        
        try:
            # Update capture status
            self.active_captures[capture_id]["status"] = "stopped"
            
            # Update interface status
            asyncio.create_task(self._update_interface_status(interface, False))
            
            logger.info("Packet capture stopped", capture_id=capture_id, interface=interface)
            return True
            
        except Exception as e:
            logger.error("Failed to stop packet capture", error=str(e), capture_id=capture_id)
            return False
    
    def _capture_packets(
        self, 
        interface: str, 
        filter_expr: str, 
        capture_id: str,
        packet_count: Optional[int] = None
    ):
        """Background packet capture function"""
        
        def packet_handler(packet):
            try:
                # Process packet
                traffic_log = self._parse_packet(packet, interface)
                
                if traffic_log:
                    # Perform ML analysis
                    asyncio.create_task(self._process_packet_with_ml(traffic_log))
                    
                    # Call registered callbacks
                    for callback in self.packet_callbacks:
                        try:
                            callback(traffic_log)
                        except Exception as e:
                            logger.warning("Packet callback error", error=str(e))
                    
                    # Update statistics
                    self.stats[interface]["packets_captured"] += 1
                    self.stats[interface]["bytes_captured"] += traffic_log.packet_size or 0
                    self.stats[interface]["last_packet_time"] = datetime.utcnow()
                
                # Check if we've reached the packet limit
                if packet_count and self.stats[interface]["packets_captured"] >= packet_count:
                    self.stop_capture(capture_id)
                    
            except Exception as e:
                logger.error("Packet processing error", error=str(e), interface=interface)
        
        # Start capture
        if self.stats[interface]["start_time"] is None:
            self.stats[interface]["start_time"] = datetime.utcnow()
        
        try:
            sniff(
                iface=interface,
                filter=filter_expr,
                prn=packet_handler,
                store=0,
                stop_filter=lambda x: self.active_captures.get(capture_id, {}).get("status") == "stopped"
            )
        except Exception as e:
            logger.error("Packet capture error", error=str(e), interface=interface)
    
    def _parse_packet(self, packet, interface: str) -> Optional[TrafficLog]:
        """Parse packet and create TrafficLog object"""
        try:
            # Extract basic information
            timestamp = datetime.utcnow()
            protocol = "UNKNOWN"
            src_ip = dst_ip = src_port = dst_port = None
            packet_size = len(packet)
            
            # Parse based on layers
            if IP in packet:
                protocol = packet[IP].proto
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                packet_size = len(packet[IP])
                
                if TCP in packet:
                    protocol = "TCP"
                    src_port = packet[TCP].sport
                    dst_port = packet[TCP].dport
                elif UDP in packet:
                    protocol = "UDP"
                    src_port = packet[UDP].sport
                    dst_port = packet[UDP].dport
                elif ICMP in packet:
                    protocol = "ICMP"
            elif IPv6 in packet:
                protocol = "IPv6"
                src_ip = packet[IPv6].src
                dst_ip = packet[IPv6].dst
                packet_size = len(packet[IPv6])
            
            # Create TrafficLog object (without saving to database yet)
            return TrafficLog(
                timestamp=timestamp,
                interface=interface,
                src_ip=src_ip or "unknown",
                src_port=src_port,
                dst_ip=dst_ip or "unknown",
                dst_port=dst_port,
                protocol=protocol,
                packet_size=packet_size,
                payload_size=max(0, packet_size - (40 if src_ip and dst_ip else 0))
            )
            
        except Exception as e:
            logger.error("Packet parsing error", error=str(e))
            return None
    
    async def _process_packet_with_ml(self, traffic_log: TrafficLog):
        """Process packet with ML analysis"""
        try:
            # Prepare features for ML analysis
            features = {
                "packet_size": traffic_log.packet_size or 0,
                "payload_size": traffic_log.payload_size or 0,
                "protocol": traffic_log.protocol,
                "src_port": traffic_log.src_port or 0,
                "dst_port": traffic_log.dst_port or 0,
                "hour": traffic_log.timestamp.hour,
                "day_of_week": traffic_log.timestamp.weekday()
            }
            
            # Perform ML analysis
            result = await self.ml_service.detect_anomaly(features)
            
            if result:
                traffic_log.is_anomaly = result.is_anomaly
                traffic_log.anomaly_score = result.anomaly_score
                traffic_log.confidence = result.confidence
                if hasattr(result, 'anomaly_type') and result.anomaly_type:
                    traffic_log.anomaly_type = result.anomaly_type
            
            # Save to database
            async with self.db_session_factory() as db:
                db.add(traffic_log)
                await db.commit()
                
        except Exception as e:
            logger.error("ML processing error", error=str(e))
    
    async def _update_interface_status(self, interface: str, is_monitoring: bool):
        """Update interface monitoring status in database"""
        try:
            from app.db.session import AsyncSessionLocal
            
            async with AsyncSessionLocal() as db:
                # This would need to be implemented based on your NetworkInterface model
                # For now, just log the status change
                logger.info("Interface monitoring status changed", 
                          interface=interface, is_monitoring=is_monitoring)
                
        except Exception as e:
            logger.error("Interface status update error", error=str(e), interface=interface)
    
    def get_capture_stats(self, interface: str) -> Dict[str, any]:
        """Get capture statistics for interface"""
        return dict(self.stats.get(interface, {}))
    
    def get_all_stats(self) -> Dict[str, dict]:
        """Get statistics for all interfaces"""
        return {k: dict(v) for k, v in self.stats.items()}


# Global instance
packet_capture_service = None

def get_packet_capture_service(db_session_factory, ml_service: MLDetectionService):
    """Get or create global packet capture service instance"""
    global packet_capture_service
    if packet_capture_service is None:
        packet_capture_service = PacketCaptureService(db_session_factory, ml_service)
    return packet_capture_service