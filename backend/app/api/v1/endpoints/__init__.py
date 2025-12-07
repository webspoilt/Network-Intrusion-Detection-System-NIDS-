"""
API v1 Endpoints
"""
from . import auth, health, traffic, alerts, system_logs, network_interfaces, ml_analysis, websocket

__all__ = [
    "auth",
    "health",
    "traffic",
    "alerts",
    "system_logs",
    "network_interfaces",
    "ml_analysis",
    "websocket"
]
