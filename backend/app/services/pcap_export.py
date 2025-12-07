"""
PCAP export service for traffic data
"""
import os
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional, Dict, Any

from scapy.all import wrpcap, Ether, IP, TCP, UDP, ICMP, Raw
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.config import settings
from app.core.logging import get_logger
from app.models.traffic import TrafficLog

logger = get_logger("pcap_export")


class PCAPExportService:
    """Service for exporting traffic data to PCAP format"""

    def __init__(self, export_dir: Optional[str] = None):
        self.export_dir = Path(export_dir or tempfile.gettempdir()) / "nids_exports"
        self.export_dir.mkdir(parents=True, exist_ok=True)

    async def export_traffic_to_pcap(
        self,
        db: AsyncSession,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        interface: Optional[str] = None,
        protocol: Optional[str] = None,
        anomaly_only: bool = False,
        max_packets: int = 10000,
        filename: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Export traffic logs to PCAP file format.

        Args:
            db: Database session
            start_time: Start of time range
            end_time: End of time range
            interface: Filter by interface
            protocol: Filter by protocol
            anomaly_only: Export only anomalous traffic
            max_packets: Maximum packets to export
            filename: Custom filename (optional)

        Returns:
            Dictionary with export details including file path
        """
        try:
            # Build query
            query = select(TrafficLog)

            if start_time:
                query = query.filter(TrafficLog.timestamp >= start_time)
            if end_time:
                query = query.filter(TrafficLog.timestamp <= end_time)
            if interface:
                query = query.filter(TrafficLog.interface == interface)
            if protocol:
                query = query.filter(TrafficLog.protocol == protocol)
            if anomaly_only:
                query = query.filter(TrafficLog.is_anomaly == True)

            query = query.order_by(TrafficLog.timestamp).limit(max_packets)

            # Execute query
            result = await db.execute(query)
            traffic_logs = result.scalars().all()

            if not traffic_logs:
                return {
                    "success": False,
                    "error": "No traffic logs found matching criteria",
                    "packet_count": 0
                }

            # Generate filename
            if not filename:
                timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
                filename = f"nids_export_{timestamp}.pcap"

            file_path = self.export_dir / filename

            # Convert traffic logs to packets
            packets = self._create_packets_from_logs(traffic_logs)

            # Write PCAP file
            wrpcap(str(file_path), packets)

            # Calculate file size
            file_size = file_path.stat().st_size

            logger.info(
                "PCAP export completed",
                file_path=str(file_path),
                packet_count=len(packets),
                file_size=file_size
            )

            return {
                "success": True,
                "file_path": str(file_path),
                "filename": filename,
                "packet_count": len(packets),
                "file_size": file_size,
                "time_range": {
                    "start": traffic_logs[0].timestamp.isoformat() if traffic_logs else None,
                    "end": traffic_logs[-1].timestamp.isoformat() if traffic_logs else None
                }
            }

        except Exception as e:
            logger.error("PCAP export failed", error=str(e))
            return {
                "success": False,
                "error": str(e),
                "packet_count": 0
            }

    def _create_packets_from_logs(self, traffic_logs: List[TrafficLog]) -> List:
        """Create Scapy packets from traffic logs"""
        packets = []

        for log in traffic_logs:
            try:
                # Build packet based on protocol
                if log.protocol == "TCP":
                    packet = self._create_tcp_packet(log)
                elif log.protocol == "UDP":
                    packet = self._create_udp_packet(log)
                elif log.protocol == "ICMP":
                    packet = self._create_icmp_packet(log)
                else:
                    packet = self._create_ip_packet(log)

                if packet:
                    packets.append(packet)

            except Exception as e:
                logger.warning("Failed to create packet", log_id=str(log.id), error=str(e))
                continue

        return packets

    def _create_tcp_packet(self, log: TrafficLog):
        """Create a TCP packet from log data"""
        ip_layer = IP(src=log.src_ip, dst=log.dst_ip)
        tcp_layer = TCP(sport=log.src_port or 0, dport=log.dst_port or 0)

        # Add payload if we have size info
        if log.payload_size and log.payload_size > 0:
            payload = Raw(b'\x00' * min(log.payload_size, 1460))
            return ip_layer / tcp_layer / payload

        return ip_layer / tcp_layer

    def _create_udp_packet(self, log: TrafficLog):
        """Create a UDP packet from log data"""
        ip_layer = IP(src=log.src_ip, dst=log.dst_ip)
        udp_layer = UDP(sport=log.src_port or 0, dport=log.dst_port or 0)

        if log.payload_size and log.payload_size > 0:
            payload = Raw(b'\x00' * min(log.payload_size, 1472))
            return ip_layer / udp_layer / payload

        return ip_layer / udp_layer

    def _create_icmp_packet(self, log: TrafficLog):
        """Create an ICMP packet from log data"""
        ip_layer = IP(src=log.src_ip, dst=log.dst_ip)
        icmp_layer = ICMP()

        return ip_layer / icmp_layer

    def _create_ip_packet(self, log: TrafficLog):
        """Create a basic IP packet from log data"""
        return IP(src=log.src_ip, dst=log.dst_ip)

    def cleanup_old_exports(self, max_age_hours: int = 24) -> int:
        """Remove export files older than specified hours"""
        cutoff_time = datetime.utcnow() - timedelta(hours=max_age_hours)
        deleted_count = 0

        for file_path in self.export_dir.glob("*.pcap"):
            try:
                file_mtime = datetime.fromtimestamp(file_path.stat().st_mtime)
                if file_mtime < cutoff_time:
                    file_path.unlink()
                    deleted_count += 1
            except Exception as e:
                logger.warning("Failed to delete old export", file=str(file_path), error=str(e))

        logger.info("Cleaned up old exports", deleted_count=deleted_count)
        return deleted_count

    def get_export_stats(self) -> Dict[str, Any]:
        """Get statistics about export files"""
        files = list(self.export_dir.glob("*.pcap"))
        total_size = sum(f.stat().st_size for f in files)

        return {
            "export_directory": str(self.export_dir),
            "file_count": len(files),
            "total_size_bytes": total_size,
            "files": [
                {
                    "name": f.name,
                    "size": f.stat().st_size,
                    "created": datetime.fromtimestamp(f.stat().st_mtime).isoformat()
                }
                for f in sorted(files, key=lambda x: x.stat().st_mtime, reverse=True)[:10]
            ]
        }


# Global service instance
pcap_service = PCAPExportService()
