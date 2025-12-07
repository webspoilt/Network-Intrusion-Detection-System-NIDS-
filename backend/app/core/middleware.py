"""
Middleware components for the NIDS application
"""
import time
import asyncio
from datetime import datetime, timedelta
from typing import Dict, Optional, Callable, Set
from collections import defaultdict

from fastapi import Request, Response, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger("middleware")


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Rate limiting middleware to prevent API abuse.
    Uses a sliding window algorithm for accurate rate limiting.
    """

    def __init__(
        self,
        app,
        requests_per_window: int = 100,
        window_seconds: int = 60,
        exclude_paths: Optional[Set[str]] = None
    ):
        super().__init__(app)
        self.requests_per_window = requests_per_window
        self.window_seconds = window_seconds
        self.exclude_paths = exclude_paths or {"/health", "/metrics", "/docs", "/redoc", "/openapi.json"}
        self.request_counts: Dict[str, list] = defaultdict(list)
        self._cleanup_task = None

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Skip rate limiting for excluded paths
        if request.url.path in self.exclude_paths:
            return await call_next(request)

        # Get client identifier (IP address or user ID if authenticated)
        client_id = self._get_client_id(request)
        current_time = time.time()

        # Clean old entries and check rate limit
        self._cleanup_old_requests(client_id, current_time)

        if len(self.request_counts[client_id]) >= self.requests_per_window:
            logger.warning("Rate limit exceeded", client_id=client_id, path=request.url.path)
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "detail": "Rate limit exceeded. Please try again later.",
                    "retry_after": self.window_seconds
                },
                headers={
                    "Retry-After": str(self.window_seconds),
                    "X-RateLimit-Limit": str(self.requests_per_window),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(current_time + self.window_seconds))
                }
            )

        # Record this request
        self.request_counts[client_id].append(current_time)

        # Add rate limit headers to response
        response = await call_next(request)
        remaining = self.requests_per_window - len(self.request_counts[client_id])
        response.headers["X-RateLimit-Limit"] = str(self.requests_per_window)
        response.headers["X-RateLimit-Remaining"] = str(max(0, remaining))
        response.headers["X-RateLimit-Reset"] = str(int(current_time + self.window_seconds))

        return response

    def _get_client_id(self, request: Request) -> str:
        """Get client identifier from request"""
        # Try to get user ID from authorization header
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            # Use a hash of the token as client ID
            return f"token:{hash(auth_header)}"

        # Fall back to IP address
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def _cleanup_old_requests(self, client_id: str, current_time: float):
        """Remove requests older than the window"""
        cutoff = current_time - self.window_seconds
        self.request_counts[client_id] = [
            t for t in self.request_counts[client_id] if t > cutoff
        ]


class IPBlockingMiddleware(BaseHTTPMiddleware):
    """
    IP blocking middleware for security.
    Supports both blocklist and allowlist modes.
    """

    def __init__(
        self,
        app,
        blocked_ips: Optional[Set[str]] = None,
        allowed_ips: Optional[Set[str]] = None,
        use_allowlist: bool = False
    ):
        super().__init__(app)
        self.blocked_ips = blocked_ips or set()
        self.allowed_ips = allowed_ips or set()
        self.use_allowlist = use_allowlist
        self.temporary_blocks: Dict[str, datetime] = {}
        self.block_duration = timedelta(hours=1)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        client_ip = self._get_client_ip(request)

        # Check temporary blocks
        if client_ip in self.temporary_blocks:
            if datetime.utcnow() < self.temporary_blocks[client_ip]:
                logger.warning("Temporarily blocked IP attempted access", ip=client_ip)
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Access denied. Your IP has been temporarily blocked."}
                )
            else:
                # Block expired, remove it
                del self.temporary_blocks[client_ip]

        # Check permanent blocks
        if client_ip in self.blocked_ips:
            logger.warning("Blocked IP attempted access", ip=client_ip)
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Access denied. Your IP has been blocked."}
            )

        # Check allowlist mode
        if self.use_allowlist and client_ip not in self.allowed_ips:
            logger.warning("Non-allowed IP attempted access", ip=client_ip)
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Access denied. Your IP is not in the allowlist."}
            )

        return await call_next(request)

    def _get_client_ip(self, request: Request) -> str:
        """Get client IP from request"""
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def block_ip(self, ip: str, temporary: bool = True):
        """Block an IP address"""
        if temporary:
            self.temporary_blocks[ip] = datetime.utcnow() + self.block_duration
            logger.info("IP temporarily blocked", ip=ip, duration=str(self.block_duration))
        else:
            self.blocked_ips.add(ip)
            logger.info("IP permanently blocked", ip=ip)

    def unblock_ip(self, ip: str):
        """Unblock an IP address"""
        self.blocked_ips.discard(ip)
        self.temporary_blocks.pop(ip, None)
        logger.info("IP unblocked", ip=ip)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Request logging middleware for monitoring and debugging.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start_time = time.time()

        # Log request
        logger.info(
            "Request started",
            method=request.method,
            path=request.url.path,
            client_ip=request.client.host if request.client else "unknown"
        )

        response = await call_next(request)

        # Calculate processing time
        process_time = time.time() - start_time

        # Log response
        logger.info(
            "Request completed",
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            process_time_ms=round(process_time * 1000, 2)
        )

        # Add timing header
        response.headers["X-Process-Time"] = str(round(process_time * 1000, 2))

        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Add security headers to all responses.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)

        # Add security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        return response
