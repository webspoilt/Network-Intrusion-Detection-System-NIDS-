"""
WebSocket endpoints for real-time updates
"""
from typing import List, Optional

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.websocket import ws_manager, verify_websocket_token, WebSocketMessageType
from app.core.logging import get_logger
from app.core.security import get_current_user
from app.db.session import get_db
from app.models.user import User

logger = get_logger("websocket_endpoint")
router = APIRouter()


@router.websocket("/ws")
async def websocket_endpoint(
    websocket: WebSocket,
    token: Optional[str] = Query(None),
    channels: Optional[str] = Query(None)
):
    """
    WebSocket endpoint for real-time updates.

    Query Parameters:
    - token: JWT authentication token
    - channels: Comma-separated list of channels to subscribe to
                (traffic, alerts, logs, stats, ml, all)

    Message Types Received:
    - traffic_update: Real-time traffic data
    - alert: New security alerts
    - system_log: System log entries
    - stats_update: Statistics updates
    - ml_result: ML analysis results
    - heartbeat: Connection keep-alive
    """
    # Verify token if provided
    user_id = None
    if token:
        user_id = await verify_websocket_token(token)
        if not user_id:
            await websocket.close(code=4001, reason="Invalid token")
            return

    # Parse channels
    channel_list = channels.split(",") if channels else ["all"]
    valid_channels = ["traffic", "alerts", "logs", "stats", "ml", "all"]
    channel_list = [c.strip() for c in channel_list if c.strip() in valid_channels]

    if not channel_list:
        channel_list = ["all"]

    # Connect
    connected = await ws_manager.connect(websocket, user_id, channel_list)
    if not connected:
        return

    try:
        while True:
            # Wait for messages from client
            data = await websocket.receive_json()

            # Handle client messages
            message_type = data.get("type")

            if message_type == "ping":
                # Respond to ping with pong
                await ws_manager.send_personal_message(
                    websocket,
                    WebSocketMessageType.HEARTBEAT,
                    {"pong": True}
                )

            elif message_type == "subscribe":
                # Subscribe to additional channels
                new_channels = data.get("channels", [])
                for channel in new_channels:
                    if channel in ws_manager.channels:
                        ws_manager.channels[channel].add(websocket)

                await ws_manager.send_personal_message(
                    websocket,
                    WebSocketMessageType.CONNECTION,
                    {"subscribed": new_channels}
                )

            elif message_type == "unsubscribe":
                # Unsubscribe from channels
                remove_channels = data.get("channels", [])
                for channel in remove_channels:
                    if channel in ws_manager.channels:
                        ws_manager.channels[channel].discard(websocket)

                await ws_manager.send_personal_message(
                    websocket,
                    WebSocketMessageType.CONNECTION,
                    {"unsubscribed": remove_channels}
                )

            else:
                # Unknown message type
                await ws_manager.send_personal_message(
                    websocket,
                    WebSocketMessageType.ERROR,
                    {"error": "Unknown message type"}
                )

    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
        logger.info("Client disconnected", user_id=user_id)
    except Exception as e:
        logger.error("WebSocket error", error=str(e))
        ws_manager.disconnect(websocket)


@router.get("/ws/info")
async def get_websocket_info(
    current_user: User = Depends(get_current_user)
):
    """Get WebSocket connection information (admin only)"""
    if not current_user.is_superuser:
        raise HTTPException(status_code=403, detail="Not enough permissions")

    return {
        "active_connections": ws_manager.get_connection_count(),
        "connections": ws_manager.get_connection_info(),
        "available_channels": ["traffic", "alerts", "logs", "stats", "ml", "all"]
    }
