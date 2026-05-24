"""API routes for RugPullDetector."""

import time
import logging
from typing import Dict, List, Optional, Any

logger = logging.getLogger(__name__)


def register_routes(app: Any, scanner: Any, detectors: Dict, agents: Dict, config: Any):
    """Register all API routes on the FastAPI app."""

    from .server import ResponseBuilder, RequestValidator

    @app.get("/")
    async def root():
        return ResponseBuilder.success({
            "name": "RugPullDetector API",
            "version": "1.0.0",
            "status": "running",
        })

    @app.get("/health")
    async def health():
        uptime = time.time() - getattr(app.state, "start_time", time.time())
        return ResponseBuilder.success({
            "status": "healthy",
            "uptime_seconds": uptime,
            "scanner_active": scanner is not None,
        })

    @app.get("/api/v1/stats")
    async def get_stats():
        stats = {"api": {"uptime": time.time() - getattr(app.state, "start_time", time.time())}}
        if scanner:
            stats["scanner"] = scanner.get_stats()
        return ResponseBuilder.success(stats)

    @app.post("/api/v1/scan/{token_address}")
    async def scan_token(token_address: str, chain_id: int = 1, force: bool = False):
        if not RequestValidator.validate_address(token_address):
            return ResponseBuilder.error("Invalid token address", "INVALID_ADDRESS")
        if not RequestValidator.validate_chain_id(chain_id):
            return ResponseBuilder.error("Invalid chain ID", "INVALID_CHAIN")
        if not scanner:
            return ResponseBuilder.error("Scanner not available", "SERVICE_UNAVAILABLE")
        try:
            result = await scanner.scan_token(token_address, chain_id, force=force)
            return ResponseBuilder.success(result.to_dict())
        except Exception as e:
            logger.error(f"Scan error: {e}")
            return ResponseBuilder.error(f"Scan failed: {str(e)}", "SCAN_ERROR")

    @app.get("/api/v1/scan/{token_address}/result")
    async def get_scan_result(token_address: str, chain_id: int = 1):
        if not RequestValidator.validate_address(token_address):
            return ResponseBuilder.error("Invalid token address", "INVALID_ADDRESS")
        if not scanner:
            return ResponseBuilder.error("Scanner not available", "SERVICE_UNAVAILABLE")
        cached = scanner.cache.get(token_address, chain_id)
        if cached:
            return ResponseBuilder.success(cached)
        return ResponseBuilder.error("No scan result found", "NOT_FOUND")

    @app.post("/api/v1/scan/batch")
    async def scan_batch(tokens: List[Dict[str, Any]]):
        if not scanner:
            return ResponseBuilder.error("Scanner not available", "SERVICE_UNAVAILABLE")
        if len(tokens) > 50:
            return ResponseBuilder.error("Maximum 50 tokens per batch", "BATCH_TOO_LARGE")
        try:
            results = await scanner.scan_batch(tokens)
            return ResponseBuilder.success([r.to_dict() for r in results if hasattr(r, "to_dict")])
        except Exception as e:
            return ResponseBuilder.error(f"Batch scan failed: {str(e)}", "BATCH_ERROR")

    @app.get("/api/v1/token/{token_address}/risk")
    async def get_token_risk(token_address: str, chain_id: int = 1):
        if not RequestValidator.validate_address(token_address):
            return ResponseBuilder.error("Invalid token address", "INVALID_ADDRESS")
        risk_scorer = agents.get("risk_scorer")
        if not risk_scorer:
            return ResponseBuilder.error("Risk scorer not available", "SERVICE_UNAVAILABLE")
        return ResponseBuilder.success({"token_address": token_address, "chain_id": chain_id})

    @app.get("/api/v1/token/{token_address}/alerts")
    async def get_token_alerts(token_address: str, chain_id: int = 1, limit: int = 50):
        if not RequestValidator.validate_address(token_address):
            return ResponseBuilder.error("Invalid token address", "INVALID_ADDRESS")
        alert_agent = agents.get("alert_agent")
        if not alert_agent:
            return ResponseBuilder.error("Alert agent not available", "SERVICE_UNAVAILABLE")
        sent = alert_agent.get_sent_notifications(limit=limit)
        return ResponseBuilder.success([n.to_dict() for n in sent])

    @app.get("/api/v1/detectors")
    async def list_detectors():
        if not scanner:
            return ResponseBuilder.error("Scanner not available", "SERVICE_UNAVAILABLE")
        registry = scanner.registry
        all_detectors = registry.list_names()
        enabled = list(registry.get_enabled().keys())
        return ResponseBuilder.success({
            "detectors": all_detectors,
            "enabled": enabled,
            "count": len(all_detectors),
        })

    @app.post("/api/v1/detectors/{name}/enable")
    async def enable_detector(name: str):
        if not scanner:
            return ResponseBuilder.error("Scanner not available", "SERVICE_UNAVAILABLE")
        scanner.registry.enable(name)
        return ResponseBuilder.success({"name": name, "enabled": True})

    @app.post("/api/v1/detectors/{name}/disable")
    async def disable_detector(name: str):
        if not scanner:
            return ResponseBuilder.error("Scanner not available", "SERVICE_UNAVAILABLE")
        scanner.registry.disable(name)
        return ResponseBuilder.success({"name": name, "enabled": False})

    @app.get("/api/v1/alerts/recent")
    async def get_recent_alerts(limit: int = 50, level: str = ""):
        alert_agent = agents.get("alert_agent")
        if not alert_agent:
            return ResponseBuilder.error("Alert agent not available", "SERVICE_UNAVAILABLE")
        notifications = alert_agent.get_sent_notifications(limit=limit)
        if level:
            notifications = [n for n in notifications if n.level == level]
        return ResponseBuilder.success([n.to_dict() for n in notifications])

    @app.get("/api/v1/alerts/rules")
    async def get_alert_rules():
        alert_agent = agents.get("alert_agent")
        if not alert_agent:
            return ResponseBuilder.error("Alert agent not available", "SERVICE_UNAVAILABLE")
        rules = alert_agent.get_rules()
        return ResponseBuilder.success([r.to_dict() for r in rules])

    @app.get("/api/v1/chains")
    async def list_chains():
        chain_monitor = agents.get("chain_monitor")
        if chain_monitor:
            statuses = chain_monitor.get_all_chain_statuses()
            return ResponseBuilder.success({str(k): v.to_dict() for k, v in statuses.items()})
        if config:
            return ResponseBuilder.success({
                str(k): {"name": v.name, "chain_id": v.chain_id}
                for k, v in config.chains.items()
            })
        return ResponseBuilder.success({})

    @app.get("/api/v1/chains/{chain_id}/health")
    async def get_chain_health(chain_id: int):
        chain_monitor = agents.get("chain_monitor")
        if not chain_monitor:
            return ResponseBuilder.error("Chain monitor not available", "SERVICE_UNAVAILABLE")
        status = chain_monitor.get_chain_status(chain_id)
        if not status:
            return ResponseBuilder.error(f"Chain {chain_id} not registered", "NOT_FOUND")
        return ResponseBuilder.success(status.to_dict())

    @app.get("/api/v1/queue")
    async def get_queue_status():
        if not scanner:
            return ResponseBuilder.error("Scanner not available", "SERVICE_UNAVAILABLE")
        return ResponseBuilder.success({
            "queue_size": scanner.queue.size(),
            "cache_size": scanner.cache.size(),
        })

    @app.post("/api/v1/whitelist/{address}")
    async def add_to_whitelist(address: str):
        if not RequestValidator.validate_address(address):
            return ResponseBuilder.error("Invalid address", "INVALID_ADDRESS")
        if config:
            config.add_to_whitelist(address)
        return ResponseBuilder.success({"address": address, "whitelisted": True})

    @app.post("/api/v1/blacklist/{address}")
    async def add_to_blacklist(address: str):
        if not RequestValidator.validate_address(address):
            return ResponseBuilder.error("Invalid address", "INVALID_ADDRESS")
        if config:
            config.add_to_blacklist(address)
        return ResponseBuilder.success({"address": address, "blacklisted": True})

    @app.post("/api/v1/monitor/{token_address}")
    async def add_monitored_token(token_address: str, chain_id: int = 1):
        if not RequestValidator.validate_address(token_address):
            return ResponseBuilder.error("Invalid address", "INVALID_ADDRESS")
        if config:
            config.add_monitored_token(token_address)
        return ResponseBuilder.success({"token_address": token_address, "monitored": True})

    @app.delete("/api/v1/monitor/{token_address}")
    async def remove_monitored_token(token_address: str):
        if config:
            config.remove_monitored_token(token_address)
        return ResponseBuilder.success({"token_address": token_address, "monitored": False})

    @app.get("/api/v1/history")
    async def get_scan_history(limit: int = 100):
        if not scanner:
            return ResponseBuilder.error("Scanner not available", "SERVICE_UNAVAILABLE")
        history = scanner.get_scan_history(limit=limit)
        return ResponseBuilder.success(history)
