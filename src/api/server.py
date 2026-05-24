"""FastAPI server for RugPullDetector."""

import time
import logging
import asyncio
from typing import Dict, List, Optional, Any
from contextlib import asynccontextmanager

logger = logging.getLogger(__name__)


class AppFactory:
    """Factory for creating the FastAPI application."""

    def __init__(self, config: Any = None):
        self.config = config
        self._scanner = None
        self._detectors = {}
        self._agents = {}

    def set_scanner(self, scanner: Any):
        self._scanner = scanner
        return self

    def register_detector(self, name: str, detector: Any):
        self._detectors[name] = detector
        return self

    def register_agent(self, name: str, agent: Any):
        self._agents[name] = agent
        return self

    def create_app(self):
        try:
            from fastapi import FastAPI
            from fastapi.middleware.cors import CORSMiddleware
        except ImportError:
            logger.warning("FastAPI not available, returning stub")
            return None

        @asynccontextmanager
        async def lifespan(app: Any):
            logger.info("Starting RugPullDetector API")
            if self._scanner:
                await self._scanner.start()
            yield
            if self._scanner:
                await self._scanner.stop()
            logger.info("RugPullDetector API stopped")

        app = FastAPI(
            title="RugPullDetector API",
            description="Real-time crypto rug pull detection system",
            version="1.0.0",
            lifespan=lifespan,
        )

        if self.config:
            cors_origins = getattr(self.config.api, "cors_origins", ["*"])
        else:
            cors_origins = ["*"]
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        app.state.scanner = self._scanner
        app.state.detectors = self._detectors
        app.state.agents = self._agents
        app.state.config = self.config
        app.state.start_time = time.time()

        self._register_routes(app)
        return app

    def _register_routes(self, app: Any):
        from .routes import register_routes
        register_routes(app, self._scanner, self._detectors, self._agents, self.config)


class ServerManager:
    """Manages the API server lifecycle."""

    def __init__(self, host: str = "0.0.0.0", port: int = 8080):
        self.host = host
        self.port = port
        self._server = None
        self._running = False
        self._request_count = 0
        self._error_count = 0

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def request_count(self) -> int:
        return self._request_count

    def increment_requests(self):
        self._request_count += 1

    def increment_errors(self):
        self._error_count += 1

    async def start(self, app: Any):
        try:
            import uvicorn
            config = uvicorn.Config(app, host=self.host, port=self.port, log_level="info")
            self._server = uvicorn.Server(config)
            self._running = True
            await self._server.serve()
        except ImportError:
            logger.warning("uvicorn not available")
        except Exception as e:
            logger.error(f"Server error: {e}")
            self._running = False

    async def stop(self):
        if self._server:
            self._server.should_exit = True
            self._running = False

    def get_stats(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "host": self.host,
            "port": self.port,
            "request_count": self._request_count,
            "error_count": self._error_count,
        }


class RequestValidator:
    """Validates API requests."""

    VALID_CHAIN_IDS = {1, 5, 56, 137, 42161, 10, 43114, 250}
    VALID_SORT_FIELDS = {"risk_score", "timestamp", "alert_count", "token_address"}
    VALID_ORDER = {"asc", "desc"}

    @staticmethod
    def validate_address(address: str) -> bool:
        if not address:
            return False
        address = address.strip()
        if not address.startswith("0x"):
            return False
        if len(address) != 42:
            return False
        try:
            int(address, 16)
            return True
        except ValueError:
            return False

    @staticmethod
    def validate_chain_id(chain_id: int) -> bool:
        return chain_id in RequestValidator.VALID_CHAIN_IDS

    @staticmethod
    def validate_pagination(page: int, page_size: int) -> Dict[str, int]:
        page = max(1, page)
        page_size = max(1, min(100, page_size))
        return {"page": page, "page_size": page_size, "offset": (page - 1) * page_size}

    @staticmethod
    def validate_sort(sort_by: str, order: str) -> Dict[str, str]:
        sort_by = sort_by if sort_by in RequestValidator.VALID_SORT_FIELDS else "risk_score"
        order = order if order in RequestValidator.VALID_ORDER else "desc"
        return {"sort_by": sort_by, "order": order}


class ResponseBuilder:
    """Builds standardized API responses."""

    @staticmethod
    def success(data: Any, message: str = "Success") -> Dict[str, Any]:
        return {
            "status": "success",
            "message": message,
            "data": data,
            "timestamp": time.time(),
        }

    @staticmethod
    def error(message: str, code: str = "ERROR", details: Any = None) -> Dict[str, Any]:
        return {
            "status": "error",
            "message": message,
            "code": code,
            "details": details,
            "timestamp": time.time(),
        }

    @staticmethod
    def paginated(data: List[Any], total: int, page: int, page_size: int) -> Dict[str, Any]:
        return {
            "status": "success",
            "data": data,
            "pagination": {
                "total": total,
                "page": page,
                "page_size": page_size,
                "total_pages": (total + page_size - 1) // page_size,
            },
            "timestamp": time.time(),
        }


class RateLimitMiddleware:
    """Rate limiting middleware."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self._max_requests = max_requests
        self._window = window_seconds
        self._requests: Dict[str, List[float]] = {}

    def check_rate_limit(self, client_id: str) -> bool:
        now = time.time()
        if client_id not in self._requests:
            self._requests[client_id] = []
        self._requests[client_id] = [t for t in self._requests[client_id] if now - t < self._window]
        if len(self._requests[client_id]) >= self._max_requests:
            return False
        self._requests[client_id].append(now)
        return True

    def get_remaining(self, client_id: str) -> int:
        now = time.time()
        requests = self._requests.get(client_id, [])
        recent = [t for t in requests if now - t < self._window]
        return max(0, self._max_requests - len(recent))
