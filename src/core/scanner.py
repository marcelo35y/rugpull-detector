"""Token scanner orchestration."""

import time
import asyncio
import logging
import hashlib
from typing import Dict, List, Optional, Any
from concurrent.futures import ThreadPoolExecutor

from .config import Config
from .models import (
    ScanResult, TokenInfo, RiskLevel, Alert, AlertType, Holder,
    Transaction, TokenMetrics, ContractAnalysis, LiquidityPool,
    SocialSignal, WhaleActivity, PatternMatch
)

logger = logging.getLogger(__name__)


class ScanCache:
    """Cache for scan results to avoid redundant work."""

    def __init__(self, ttl_seconds: int = 300, max_size: int = 1000):
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._ttl = ttl_seconds
        self._max_size = max_size
        self._access_times: Dict[str, float] = {}

    def _make_key(self, token_address: str, chain_id: int) -> str:
        raw = f"{token_address.lower()}:{chain_id}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def get(self, token_address: str, chain_id: int) -> Optional[Dict[str, Any]]:
        key = self._make_key(token_address, chain_id)
        if key in self._cache:
            entry = self._cache[key]
            if time.time() - entry["timestamp"] < self._ttl:
                self._access_times[key] = time.time()
                return entry["data"]
            else:
                del self._cache[key]
                del self._access_times[key]
        return None

    def put(self, token_address: str, chain_id: int, data: Dict[str, Any]):
        if len(self._cache) >= self._max_size:
            self._evict()
        key = self._make_key(token_address, chain_id)
        self._cache[key] = {"data": data, "timestamp": time.time()}
        self._access_times[key] = time.time()

    def invalidate(self, token_address: str, chain_id: int):
        key = self._make_key(token_address, chain_id)
        self._cache.pop(key, None)
        self._access_times.pop(key, None)

    def clear(self):
        self._cache.clear()
        self._access_times.clear()

    def size(self) -> int:
        return len(self._cache)

    def _evict(self):
        if not self._access_times:
            return
        oldest_key = min(self._access_times, key=self._access_times.get)
        del self._cache[oldest_key]
        del self._access_times[oldest_key]


class ScanQueue:
    """Priority queue for managing scan requests."""

    def __init__(self, max_size: int = 100):
        self._queue: List[Dict[str, Any]] = []
        self._max_size = max_size
        self._processing: Dict[str, bool] = {}

    def enqueue(self, token_address: str, chain_id: int, priority: int = 5) -> bool:
        if len(self._queue) >= self._max_size:
            return False
        key = f"{token_address.lower()}:{chain_id}"
        if key in self._processing:
            return False
        entry = {
            "token_address": token_address.lower(),
            "chain_id": chain_id,
            "priority": priority,
            "queued_at": time.time(),
        }
        self._queue.append(entry)
        self._queue.sort(key=lambda x: x["priority"], reverse=True)
        return True

    def dequeue(self) -> Optional[Dict[str, Any]]:
        if not self._queue:
            return None
        entry = self._queue.pop(0)
        key = f"{entry['token_address']}:{entry['chain_id']}"
        self._processing[key] = True
        return entry

    def mark_complete(self, token_address: str, chain_id: int):
        key = f"{token_address.lower()}:{chain_id}"
        self._processing.pop(key, None)

    def size(self) -> int:
        return len(self._queue)

    def is_processing(self, token_address: str, chain_id: int) -> bool:
        key = f"{token_address.lower()}:{chain_id}"
        return key in self._processing

    def clear(self):
        self._queue.clear()
        self._processing.clear()


class DetectorRegistry:
    """Registry for managing detector modules."""

    def __init__(self):
        self._detectors: Dict[str, Any] = {}
        self._enabled: Dict[str, bool] = {}

    def register(self, name: str, detector: Any, enabled: bool = True):
        self._detectors[name] = detector
        self._enabled[name] = enabled
        logger.info(f"Registered detector: {name}")

    def unregister(self, name: str):
        self._detectors.pop(name, None)
        self._enabled.pop(name, None)

    def get(self, name: str) -> Optional[Any]:
        return self._detectors.get(name)

    def is_enabled(self, name: str) -> bool:
        return self._enabled.get(name, False)

    def enable(self, name: str):
        if name in self._detectors:
            self._enabled[name] = True

    def disable(self, name: str):
        if name in self._detectors:
            self._enabled[name] = False

    def get_enabled(self) -> Dict[str, Any]:
        return {
            name: det
            for name, det in self._detectors.items()
            if self._enabled.get(name, False)
        }

    def get_all(self) -> Dict[str, Any]:
        return dict(self._detectors)

    def list_names(self) -> List[str]:
        return list(self._detectors.keys())


class ResultAggregator:
    """Aggregates results from multiple detectors."""

    def __init__(self):
        self._weights: Dict[str, float] = {}
        self._default_weight = 1.0

    def set_weight(self, detector_name: str, weight: float):
        self._weights[detector_name] = max(0.0, min(10.0, weight))

    def get_weight(self, detector_name: str) -> float:
        return self._weights.get(detector_name, self._default_weight)

    def aggregate_risk_score(self, detector_scores: Dict[str, float]) -> float:
        if not detector_scores:
            return 0.0
        total_weight = 0.0
        weighted_sum = 0.0
        for name, score in detector_scores.items():
            weight = self.get_weight(name)
            weighted_sum += score * weight
            total_weight += weight
        if total_weight == 0:
            return 0.0
        return min(100.0, weighted_sum / total_weight)

    def determine_risk_level(self, score: float) -> RiskLevel:
        if score >= 80:
            return RiskLevel.CRITICAL
        elif score >= 60:
            return RiskLevel.HIGH
        elif score >= 40:
            return RiskLevel.MEDIUM
        elif score >= 20:
            return RiskLevel.LOW
        return RiskLevel.SAFE

    def merge_alerts(self, alert_lists: List[List[Alert]]) -> List[Alert]:
        seen = set()
        merged = []
        for alerts in alert_lists:
            for alert in alerts:
                dedup_key = f"{alert.alert_type.value}:{alert.token_address}"
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    merged.append(alert)
        merged.sort(key=lambda a: (
            {"critical": 4, "high": 3, "medium": 2, "low": 1, "safe": 0}.get(a.risk_level.value, 0)
        ), reverse=True)
        return merged

    def calculate_confidence(self, detector_results: Dict[str, Any]) -> float:
        if not detector_results:
            return 0.0
        scores = []
        for result in detector_results.values():
            if isinstance(result, dict) and "confidence" in result:
                scores.append(result["confidence"])
        if not scores:
            return 50.0
        return sum(scores) / len(scores)


class TokenScanner:
    """Main token scanner orchestrator."""

    def __init__(self, config: Config):
        self.config = config
        self._cache = ScanCache(
            ttl_seconds=config.database.cache_ttl_seconds if config.database.cache_enabled else 0
        )
        self._queue = ScanQueue(max_size=config.api.max_scan_queue_size)
        self._registry = DetectorRegistry()
        self._aggregator = ResultAggregator()
        self._scan_history: List[Dict[str, Any]] = []
        self._running = False
        self._executor = ThreadPoolExecutor(max_workers=config.api.worker_count)
        self._setup_aggregator_weights()

    def _setup_aggregator_weights(self):
        self._aggregator.set_weight("liquidity_monitor", 1.5)
        self._aggregator.set_weight("ownership_analyzer", 1.2)
        self._aggregator.set_weight("honeypot_checker", 2.0)
        self._aggregator.set_weight("whale_tracker", 1.3)
        self._aggregator.set_weight("contract_scanner", 1.8)
        self._aggregator.set_weight("social_sentiment", 0.8)

    @property
    def registry(self) -> DetectorRegistry:
        return self._registry

    @property
    def queue(self) -> ScanQueue:
        return self._queue

    @property
    def cache(self) -> ScanCache:
        return self._cache

    @property
    def aggregator(self) -> ResultAggregator:
        return self._aggregator

    def register_detector(self, name: str, detector: Any, enabled: bool = True):
        self._registry.register(name, detector, enabled)

    async def scan_token(self, token_address: str, chain_id: int = 1, force: bool = False) -> ScanResult:
        if not force:
            cached = self._cache.get(token_address, chain_id)
            if cached:
                logger.info(f"Cache hit for {token_address} on chain {chain_id}")
                result = ScanResult(token_address=token_address, chain_id=chain_id)
                result.risk_score = cached.get("risk_score", 0)
                result.risk_level = RiskLevel(cached.get("risk_level", "safe"))
                return result

        start_time = time.time()
        result = ScanResult(token_address=token_address, chain_id=chain_id)

        try:
            enabled_detectors = self._registry.get_enabled()
            detector_scores: Dict[str, float] = {}
            all_alerts: List[List[Alert]] = []

            for name, detector in enabled_detectors.items():
                try:
                    det_result = await self._run_detector(name, detector, token_address, chain_id)
                    if det_result:
                        result.detector_results[name] = det_result
                        if "risk_score" in det_result:
                            detector_scores[name] = det_result["risk_score"]
                        if "alerts" in det_result:
                            all_alerts.append(det_result["alerts"])
                except Exception as e:
                    logger.error(f"Detector {name} failed: {e}")
                    result.errors.append(f"{name}: {str(e)}")

            result.risk_score = self._aggregator.aggregate_risk_score(detector_scores)
            result.risk_level = self._aggregator.determine_risk_level(result.risk_score)
            result.alerts = self._aggregator.merge_alerts(all_alerts)
            result.scan_duration_ms = (time.time() - start_time) * 1000

            self._cache.put(token_address, chain_id, {
                "risk_score": result.risk_score,
                "risk_level": result.risk_level.value,
                "alert_count": len(result.alerts),
                "timestamp": time.time(),
            })

            self._scan_history.append({
                "token_address": token_address,
                "chain_id": chain_id,
                "risk_score": result.risk_score,
                "risk_level": result.risk_level.value,
                "timestamp": time.time(),
                "duration_ms": result.scan_duration_ms,
            })

            if len(self._scan_history) > 1000:
                self._scan_history = self._scan_history[-500:]

        except Exception as e:
            logger.error(f"Scan failed for {token_address}: {e}")
            result.errors.append(f"Scan failed: {str(e)}")
            result.scan_duration_ms = (time.time() - start_time) * 1000

        return result

    async def _run_detector(self, name: str, detector: Any, token_address: str, chain_id: int) -> Optional[Dict[str, Any]]:
        if hasattr(detector, "analyze"):
            return await detector.analyze(token_address, chain_id)
        elif hasattr(detector, "check"):
            return await detector.check(token_address, chain_id)
        elif hasattr(detector, "scan"):
            return await detector.scan(token_address, chain_id)
        return None

    async def scan_batch(self, tokens: List[Dict[str, Any]]) -> List[ScanResult]:
        tasks = []
        for token in tokens:
            addr = token.get("address", "")
            chain = token.get("chain_id", 1)
            tasks.append(self.scan_token(addr, chain))
        return await asyncio.gather(*tasks, return_exceptions=False)

    def get_scan_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self._scan_history[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        return {
            "total_scans": len(self._scan_history),
            "cache_size": self._cache.size(),
            "queue_size": self._queue.size(),
            "registered_detectors": self._registry.list_names(),
            "enabled_detectors": list(self._registry.get_enabled().keys()),
        }

    async def start(self):
        self._running = True
        logger.info("TokenScanner started")

    async def stop(self):
        self._running = False
        self._executor.shutdown(wait=False)
        logger.info("TokenScanner stopped")
