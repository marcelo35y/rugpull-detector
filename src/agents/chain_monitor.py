"""Multi-chain monitoring agent."""

import time
import logging
import asyncio
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class ChainStatus:
    """Status of a monitored blockchain."""
    chain_id: int
    name: str
    is_connected: bool = False
    last_block: int = 0
    last_block_time: float = 0.0
    block_lag: int = 0
    rpc_latency_ms: float = 0.0
    error_count: int = 0
    last_error: str = ""
    total_requests: int = 0
    successful_requests: int = 0

    @property
    def success_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.successful_requests / self.total_requests * 100

    @property
    def is_healthy(self) -> bool:
        return self.is_connected and self.block_lag < 10 and self.error_count < 5

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "name": self.name,
            "is_connected": self.is_connected,
            "last_block": self.last_block,
            "block_lag": self.block_lag,
            "rpc_latency_ms": self.rpc_latency_ms,
            "is_healthy": self.is_healthy,
            "success_rate": self.success_rate,
        }


@dataclass
class ChainEvent:
    """Event from a monitored chain."""
    chain_id: int
    event_type: str
    block_number: int
    tx_hash: str
    data: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "event_type": self.event_type,
            "block_number": self.block_number,
            "tx_hash": self.tx_hash,
            "timestamp": self.timestamp,
        }


class ChainHealthMonitor:
    """Monitors health of blockchain connections."""

    def __init__(self, max_lag: int = 10, max_errors: int = 5):
        self._max_lag = max_lag
        self._max_errors = max_errors
        self._chain_statuses: Dict[int, ChainStatus] = {}
        self._health_history: Dict[int, List[Dict[str, Any]]] = {}

    def register_chain(self, chain_id: int, name: str):
        self._chain_statuses[chain_id] = ChainStatus(chain_id=chain_id, name=name)
        self._health_history[chain_id] = []

    def update_status(self, chain_id: int, **kwargs):
        status = self._chain_statuses.get(chain_id)
        if not status:
            return
        for key, value in kwargs.items():
            if hasattr(status, key):
                setattr(status, key, value)
        self._health_history.setdefault(chain_id, []).append({
            "timestamp": time.time(), "healthy": status.is_healthy,
            "latency": status.rpc_latency_ms, "lag": status.block_lag,
        })
        if len(self._health_history[chain_id]) > 1000:
            self._health_history[chain_id] = self._health_history[chain_id][-500:]

    def get_status(self, chain_id: int) -> Optional[ChainStatus]:
        return self._chain_statuses.get(chain_id)

    def get_all_statuses(self) -> Dict[int, ChainStatus]:
        return dict(self._chain_statuses)

    def get_healthy_chains(self) -> List[int]:
        return [cid for cid, s in self._chain_statuses.items() if s.is_healthy]

    def get_unhealthy_chains(self) -> List[int]:
        return [cid for cid, s in self._chain_statuses.items() if not s.is_healthy]

    def get_uptime(self, chain_id: int, window_seconds: int = 3600) -> float:
        history = self._health_history.get(chain_id, [])
        now = time.time()
        recent = [h for h in history if now - h["timestamp"] < window_seconds]
        if not recent:
            return 0.0
        healthy_count = sum(1 for h in recent if h["healthy"])
        return healthy_count / len(recent) * 100

    def get_average_latency(self, chain_id: int, window_seconds: int = 300) -> float:
        history = self._health_history.get(chain_id, [])
        now = time.time()
        recent = [h["latency"] for h in history if now - h["timestamp"] < window_seconds and h["latency"] > 0]
        return sum(recent) / len(recent) if recent else 0.0


class EventAggregator:
    """Aggregates events from multiple chains."""

    def __init__(self, max_events: int = 10000):
        self._events: List[ChainEvent] = []
        self._max_events = max_events
        self._event_counts: Dict[str, int] = {}
        self._chain_counts: Dict[int, int] = {}

    def add_event(self, event: ChainEvent):
        self._events.append(event)
        self._event_counts[event.event_type] = self._event_counts.get(event.event_type, 0) + 1
        self._chain_counts[event.chain_id] = self._chain_counts.get(event.chain_id, 0) + 1
        if len(self._events) > self._max_events:
            self._events = self._events[-self._max_events // 2:]

    def get_events(self, chain_id: int = 0, event_type: str = "", limit: int = 100) -> List[ChainEvent]:
        filtered = self._events
        if chain_id:
            filtered = [e for e in filtered if e.chain_id == chain_id]
        if event_type:
            filtered = [e for e in filtered if e.event_type == event_type]
        return filtered[-limit:]

    def get_event_rate(self, event_type: str, window_seconds: int = 3600) -> float:
        now = time.time()
        recent = sum(1 for e in self._events if e.event_type == event_type and now - e.timestamp < window_seconds)
        return recent / (window_seconds / 3600)

    def get_statistics(self) -> Dict[str, Any]:
        return {
            "total_events": len(self._events),
            "event_type_counts": dict(self._event_counts),
            "chain_event_counts": dict(self._chain_counts),
        }


class CrossChainAnalyzer:
    """Analyzes activity across multiple chains."""

    def __init__(self):
        self._cross_chain_tokens: Dict[str, Dict[str, Any]] = {}
        self._bridge_activities: List[Dict[str, Any]] = []

    def register_cross_chain_token(self, token_id: str, deployments: Dict[int, str]):
        self._cross_chain_tokens[token_id] = {
            "deployments": deployments,
            "registered_at": time.time(),
        }

    def add_bridge_activity(self, from_chain: int, to_chain: int, token: str, amount: float, timestamp: float):
        self._bridge_activities.append({
            "from_chain": from_chain, "to_chain": to_chain,
            "token": token, "amount": amount, "timestamp": timestamp,
        })

    def detect_cross_chain_manipulation(self, token_id: str, window_seconds: int = 3600) -> Dict[str, Any]:
        deployments = self._cross_chain_tokens.get(token_id, {}).get("deployments", {})
        if len(deployments) < 2:
            return {"is_suspicious": False, "reason": "Not deployed on multiple chains"}
        now = time.time()
        recent_bridges = [
            b for b in self._bridge_activities
            if b["token"] == token_id and now - b["timestamp"] < window_seconds
        ]
        if not recent_bridges:
            return {"is_suspicious": False}
        from_chain_flow: Dict[int, float] = {}
        to_chain_flow: Dict[int, float] = {}
        for b in recent_bridges:
            from_chain_flow[b["from_chain"]] = from_chain_flow.get(b["from_chain"], 0) + b["amount"]
            to_chain_flow[b["to_chain"]] = to_chain_flow.get(b["to_chain"], 0) + b["amount"]
        is_suspicious = any(amount > 100000 for amount in from_chain_flow.values())
        return {
            "is_suspicious": is_suspicious,
            "bridge_count": len(recent_bridges),
            "total_volume": sum(b["amount"] for b in recent_bridges),
            "from_chain_flow": from_chain_flow,
            "to_chain_flow": to_chain_flow,
        }

    def get_cross_chain_summary(self) -> Dict[str, Any]:
        return {
            "registered_tokens": len(self._cross_chain_tokens),
            "total_bridge_activities": len(self._bridge_activities),
        }


class ChainMonitor:
    """Main multi-chain monitoring agent."""

    def __init__(self, config: Any = None):
        self.config = config
        self._health_monitor = ChainHealthMonitor()
        self._event_aggregator = EventAggregator()
        self._cross_chain_analyzer = CrossChainAnalyzer()
        self._monitored_tokens: Dict[int, Set[str]] = {}
        self._running = False
        self._poll_interval = 12
        self._stats = {"events_processed": 0, "chains_monitored": 0}

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    @property
    def health_monitor(self) -> ChainHealthMonitor:
        return self._health_monitor

    @property
    def event_aggregator(self) -> EventAggregator:
        return self._event_aggregator

    @property
    def cross_chain_analyzer(self) -> CrossChainAnalyzer:
        return self._cross_chain_analyzer

    def register_chain(self, chain_id: int, name: str):
        self._health_monitor.register_chain(chain_id, name)
        self._monitored_tokens.setdefault(chain_id, set())
        self._stats["chains_monitored"] += 1

    def add_monitored_token(self, chain_id: int, token_address: str):
        self._monitored_tokens.setdefault(chain_id, set()).add(token_address.lower())

    def remove_monitored_token(self, chain_id: int, token_address: str):
        tokens = self._monitored_tokens.get(chain_id, set())
        tokens.discard(token_address.lower())

    def get_monitored_tokens(self, chain_id: int) -> Set[str]:
        return self._monitored_tokens.get(chain_id, set())

    def process_event(self, event: ChainEvent):
        self._event_aggregator.add_event(event)
        self._stats["events_processed"] += 1

    def get_chain_status(self, chain_id: int) -> Optional[ChainStatus]:
        return self._health_monitor.get_status(chain_id)

    def get_all_chain_statuses(self) -> Dict[int, ChainStatus]:
        return self._health_monitor.get_all_statuses()

    def get_healthy_chains(self) -> List[int]:
        return self._health_monitor.get_healthy_chains()

    async def start(self):
        self._running = True
        logger.info("ChainMonitor started")

    async def stop(self):
        self._running = False
        logger.info("ChainMonitor stopped")

    def is_running(self) -> bool:
        return self._running

    async def check_chain_health(self, chain_id: int) -> Dict[str, Any]:
        status = self._health_monitor.get_status(chain_id)
        if not status:
            return {"error": f"Chain {chain_id} not registered"}
        return status.to_dict()

    async def analyze(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        health = await self.check_chain_health(chain_id)
        events = self._event_aggregator.get_events(chain_id=chain_id, limit=50)
        return {
            "risk_score": 0.0 if health.get("is_healthy", False) else 20.0,
            "confidence": 70.0,
            "alerts": [] if health.get("is_healthy", False) else [{"type": "chain_unhealthy", "details": health}],
            "chain_health": health,
            "recent_events": len(events),
            "detector": "chain_monitor",
        }
