"""
Logging configuration for the NIDS application
"""
import logging
import sys
import structlog
from typing import Any, Dict

from app.core.config import settings


def setup_logging() -> None:
    """Configure application logging"""
    
    # Remove default handlers
    root = logging.getLogger()
    if root.handlers:
        for handler in root.handlers[:]:
            root.removeHandler(handler)
    
    # Configure structlog
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.UnicodeDecoder(),
            structlog.processors.JSONRenderer() if settings.LOG_FORMAT == "json" 
                   else structlog.dev.ConsoleRenderer()
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
    
    # Configure standard logging
    log_level = getattr(logging, settings.LOG_LEVEL.upper())
    logging.basicConfig(
        level=log_level,
        format="%(message)s" if settings.LOG_FORMAT == "json" else "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        stream=sys.stdout,
        force=True
    )
    
    # Set specific loggers
    logging.getLogger("uvicorn").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("scapy").setLevel(logging.WARNING)


def get_logger(name: str) -> structlog.BoundLogger:
    """Get a configured logger instance"""
    return structlog.get_logger(name)


def log_security_event(event_type: str, details: Dict[str, Any], user_id: str = None) -> None:
    """Log security-related events"""
    logger = get_logger("security")
    logger.info(
        "Security event",
        event_type=event_type,
        user_id=user_id,
        **details
    )


def log_network_event(event_type: str, source_ip: str, details: Dict[str, Any]) -> None:
    """Log network-related events"""
    logger = get_logger("network")
    logger.info(
        "Network event",
        event_type=event_type,
        source_ip=source_ip,
        **details
    )


def log_ml_event(event_type: str, model_name: str, details: Dict[str, Any]) -> None:
    """Log ML-related events"""
    logger = get_logger("ml")
    logger.info(
        "ML event",
        event_type=event_type,
        model_name=model_name,
        **details
    )