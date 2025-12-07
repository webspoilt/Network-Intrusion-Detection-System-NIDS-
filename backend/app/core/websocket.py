"""
WebSocket manager for real-time updates
"""
import asyncio
import json
from datetime import datetime
from typing import Dict, List, Set, Optional, Any
from enum import Enum

from fastapi import WebSocket, WebSocketDisconnect
from jose import jwt, JWTError

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger("websocket")


class WebSocketMessageType(str, Enum):
    """WebSocket message types"""
    TRAFFIC_UPDATE = "traffic_update"
    ALERT = "alert"
    SYSTEM_LOG = "system_log"
    HEARTBEAT = "heartbeat"
    CONNECTION = "connection"
    ERROR = "error"
    STATS_UPDATE = "stats_update"
    ML_RESULT = "ml_result"


class ConnectionManager:
    """
    WebSocket connection manager for handling multiple client connections.
    Supports channel-based subscriptions for different event types.
    """

    def __init__(self):
        # Active connections: websocket -> user_info
        self.active_connections: Dict[WebSocket, Dict[str, Any]] = {}
        # Channel subscriptions: channel_name -> set of websockets
        self.channels: Dict[str, Set[WebSocket]] = {
            "traffic": set(),
            "alerts": set(),
            "logs": set(),
            "stats": set(),
            "ml": set(),
            "all": set()
        }
        self._heartbeat_task: Optional[asyncio.Task] = None

    async def connect(
        self,
        websocket: WebSocket,
        user_id: Optional[str] = None,
        channels: Optional[List[str]] = None
    ) -> bool:
        """Accept a new WebSocket connection"""
        try:
            await websocket.accept()

            # Store connection info
            self.active_connections[websocket] = {
                "user_id": user_id,
                "connected_at": datetime.utcnow().isoformat(),
                "channels": channels or ["all"]
            }

            # Subscribe to channels
            for channel in (channels or ["all"]):
                if channel in self.channels:
                    self.channels[channel].add(websocket)

            logger.info(
                "WebSocket connected",
                user_id=user_id,
                channels=channels,
                total_connections=len(self.active_connections)
            )

            # Send connection confirmation
            await self.send_personal_message(
                websocket,
                WebSocketMessageType.CONNECTION,
                {"status": "connected", "channels": channels or ["all"]}
            )

            return True

        except Exception as e:
            logger.error("WebSocket connection error", error=str(e))
            return False

    def disconnect(self, websocket: WebSocket):
        """Remove a WebSocket connection"""
        if websocket in self.active_connections:
            # Remove from channels
            for channel_sockets in self.channels.values():
                channel_sockets.discard(websocket)

            # Remove from active connections
            user_info = self.active_connections.pop(websocket, {})

            logger.info(
                "WebSocket disconnected",
                user_id=user_info.get("user_id"),
                total_connections=len(self.active_connections)
            )

    async def send_personal_message(
        self,
        websocket: WebSocket,
        message_type: WebSocketMessageType,
        data: Any
    ):
        """Send a message to a specific client"""
        try:
            message = {
                "type": message_type.value,
                "data": data,
                "timestamp": datetime.utcnow().isoformat()
            }
            await websocket.send_json(message)
        except Exception as e:
            logger.error("Error sending personal message", error=str(e))
            self.disconnect(websocket)

    async def broadcast(
        self,
        message_type: WebSocketMessageType,
        data: Any,
        channel: str = "all"
    ):
        """Broadcast a message to all clients in a channel"""
        message = {
            "type": message_type.value,
            "data": data,
            "timestamp": datetime.utcnow().isoformat()
        }

        # Get subscribers for the channel
        subscribers = self.channels.get(channel, set()) | self.channels.get("all", set())

        disconnected = []
        for websocket in subscribers:
            try:
                await websocket.send_json(message)
            except Exception as e:
                logger.warning("Error broadcasting to client", error=str(e))
                disconnected.append(websocket)

        # Clean up disconnected clients
        for websocket in disconnected:
            self.disconnect(websocket)

    async def broadcast_traffic_update(self, traffic_data: Dict[str, Any]):
        """Broadcast a traffic update to subscribers"""
        await self.broadcast(
            WebSocketMessageType.TRAFFIC_UPDATE,
            traffic_data,
            channel="traffic"
        )

    async def broadcast_alert(self, alert_data: Dict[str, Any]):
        """Broadcast an alert to subscribers"""
        await self.broadcast(
            WebSocketMessageType.ALERT,
            alert_data,
            channel="alerts"
        )

    async def broadcast_system_log(self, log_data: Dict[str, Any]):
        """Broadcast a system log entry to subscribers"""
        await self.broadcast(
            WebSocketMessageType.SYSTEM_LOG,
            log_data,
            channel="logs"
        )

    async def broadcast_stats_update(self, stats_data: Dict[str, Any]):
        """Broadcast statistics update to subscribers"""
        await self.broadcast(
            WebSocketMessageType.STATS_UPDATE,
            stats_data,
            channel="stats"
        )

    async def broadcast_ml_result(self, ml_data: Dict[str, Any]):
        """Broadcast ML analysis result to subscribers"""
        await self.broadcast(
            WebSocketMessageType.ML_RESULT,
            ml_data,
            channel="ml"
        )

    async def start_heartbeat(self, interval: int = 30):
        """Start sending periodic heartbeats to all clients"""
        async def heartbeat_loop():
            while True:
                await asyncio.sleep(interval)
                await self.broadcast(
                    WebSocketMessageType.HEARTBEAT,
                    {"status": "alive", "connections": len(self.active_connections)},
                    channel="all"
                )

        if self._heartbeat_task is None or self._heartbeat_task.done():
            self._heartbeat_task = asyncio.create_task(heartbeat_loop())

    def stop_heartbeat(self):
        """Stop the heartbeat task"""
        if self._heartbeat_task and not self._heartbeat_task.done():
            self._heartbeat_task.cancel()

    def get_connection_count(self) -> int:
        """Get the number of active connections"""
        return len(self.active_connections)

    def get_connection_info(self) -> List[Dict[str, Any]]:
        """Get information about all active connections"""
        return [
            {
                "user_id": info.get("user_id"),
                "connected_at": info.get("connected_at"),
                "channels": info.get("channels", [])
            }
            for info in self.active_connections.values()
        ]


# Global connection manager instance
ws_manager = ConnectionManager()


async def verify_websocket_token(token: str) -> Optional[str]:
    """Verify JWT token for WebSocket authentication"""
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM]
        )
        user_id = payload.get("sub")
        return user_id
    except JWTError:
        return None
