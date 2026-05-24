"""Liquidity monitoring detector for rug pull detection."""

import time
import logging
import math
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class LiquidityEvent:
    """Record of a liquidity change event."""
    pair_address: str
    token_address: str
    event_type: str  # add, remove, swap
    amount_token: float
    amount_native: float
    amount_usd: float
    timestamp: float
    tx_hash: str
    provider: str = ""
    chain_id: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pair_address": self.pair_address,
            "token_address": self.token_address,
            "event_type": self.event_type,
            "amount_token": self.amount_token,
            "amount_native": self.amount_native,
            "amount_usd": self.amount_usd,
            "timestamp": self.timestamp,
            "tx_hash": self.tx_hash,
            "provider": self.provider,
        }


@dataclass
class LiquiditySnapshot:
    """Point-in-time snapshot of liquidity state."""
    pair_address: str
    token_address: str
    reserve_token: float
    reserve_native: float
    total_liquidity_usd: float
    price_usd: float
    price_native: float
    timestamp: float
    holders_count: int = 0
    volume_24h: float = 0.0

    @property
    def token_per_native(self) -> float:
        if self.reserve_native == 0:
            return 0.0
        return self.reserve_token / self.reserve_native

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pair_address": self.pair_address,
            "reserve_token": self.reserve_token,
            "reserve_native": self.reserve_native,
            "total_liquidity_usd": self.total_liquidity_usd,
            "price_usd": self.price_usd,
            "timestamp": self.timestamp,
        }


class LiquidityChangeDetector:
    """Detects significant changes in liquidity."""

    def __init__(self, threshold_percent: float = 20.0, window_seconds: int = 3600):
        self._threshold = threshold_percent
        self._window = window_seconds
        self._snapshots: Dict[str, List[LiquiditySnapshot]] = {}

    def add_snapshot(self, snapshot: LiquiditySnapshot):
        key = snapshot.pair_address.lower()
        if key not in self._snapshots:
            self._snapshots[key] = []
        self._snapshots[key].append(snapshot)
        cutoff = time.time() - self._window * 10
        self._snapshots[key] = [s for s in self._snapshots[key] if s.timestamp > cutoff]

    def detect_significant_changes(self, pair_address: str) -> List[Dict[str, Any]]:
        key = pair_address.lower()
        snapshots = self._snapshots.get(key, [])
        if len(snapshots) < 2:
            return []
        changes = []
        for i in range(1, len(snapshots)):
            prev = snapshots[i - 1]
            curr = snapshots[i]
            if prev.total_liquidity_usd == 0:
                continue
            pct_change = ((curr.total_liquidity_usd - prev.total_liquidity_usd)
                          / prev.total_liquidity_usd * 100)
            if abs(pct_change) >= self._threshold:
                changes.append({
                    "pair_address": pair_address,
                    "from_liquidity": prev.total_liquidity_usd,
                    "to_liquidity": curr.total_liquidity_usd,
                    "percent_change": pct_change,
                    "is_removal": pct_change < 0,
                    "timestamp": curr.timestamp,
                    "severity": self._classify_severity(pct_change),
                })
        return changes

    def _classify_severity(self, pct_change: float) -> str:
        abs_change = abs(pct_change)
        if abs_change >= 90:
            return "critical"
        elif abs_change >= 70:
            return "high"
        elif abs_change >= 50:
            return "medium"
        return "low"

    def get_latest_snapshot(self, pair_address: str) -> Optional[LiquiditySnapshot]:
        key = pair_address.lower()
        snapshots = self._snapshots.get(key, [])
        return snapshots[-1] if snapshots else None

    def get_liquidity_trend(self, pair_address: str, periods: int = 10) -> str:
        key = pair_address.lower()
        snapshots = self._snapshots.get(key, [])
        if len(snapshots) < 2:
            return "unknown"
        recent = snapshots[-min(periods, len(snapshots)):]
        if len(recent) < 2:
            return "stable"
        first_liq = recent[0].total_liquidity_usd
        last_liq = recent[-1].total_liquidity_usd
        if first_liq == 0:
            return "unknown"
        change_pct = (last_liq - first_liq) / first_liq * 100
        if change_pct < -30:
            return "rapidly_declining"
        elif change_pct < -10:
            return "declining"
        elif change_pct > 10:
            return "growing"
        return "stable"


class LockAnalyzer:
    """Analyzes liquidity lock status."""

    KNOWN_LOCK_PLATFORMS = {
        "unicrypt": {"reliability": 0.9, "url": "https://app.unicrypt.network"},
        "team.finance": {"reliability": 0.85, "url": "https://team.finance"},
        "pinksale": {"reliability": 0.7, "url": "https://pinksale.finance"},
        "mudra": {"reliability": 0.6, "url": "https://mudra.website"},
        "floki": {"reliability": 0.5, "url": ""},
        "dxsale": {"reliability": 0.6, "url": ""},
    }

    def __init__(self):
        self._lock_records: Dict[str, List[Dict[str, Any]]] = {}

    def add_lock_record(self, pair_address: str, lock_info: Dict[str, Any]):
        key = pair_address.lower()
        if key not in self._lock_records:
            self._lock_records[key] = []
        self._lock_records[key].append(lock_info)

    def analyze_lock_status(self, pair_address: str) -> Dict[str, Any]:
        key = pair_address.lower()
        records = self._lock_records.get(key, [])
        if not records:
            return {
                "is_locked": False,
                "lock_ratio": 0.0,
                "lock_duration_hours": 0.0,
                "platform": "",
                "reliability_score": 0.0,
                "warning": "No liquidity lock found - high rug pull risk",
            }
        total_locked = sum(r.get("amount_usd", 0) for r in records)
        total_liquidity = records[0].get("total_liquidity_usd", 1)
        lock_ratio = min(1.0, total_locked / max(total_liquidity, 1))
        max_duration = max(r.get("duration_hours", 0) for r in records)
        platforms = set(r.get("platform", "") for r in records)
        reliability = max(
            (self.KNOWN_LOCK_PLATFORMS.get(p, {}).get("reliability", 0.3) for p in platforms),
            default=0.0,
        )
        is_adequate = lock_ratio >= 0.8 and max_duration >= 720
        return {
            "is_locked": lock_ratio > 0,
            "lock_ratio": lock_ratio,
            "lock_duration_hours": max_duration,
            "platform": ", ".join(platforms),
            "reliability_score": reliability,
            "is_adequate": is_adequate,
            "warning": None if is_adequate else "Insufficient liquidity lock",
        }

    def calculate_lock_score(self, pair_address: str) -> float:
        status = self.analyze_lock_status(pair_address)
        if not status["is_locked"]:
            return 0.0
        ratio_score = status["lock_ratio"] * 40
        duration_hours = status.get("lock_duration_hours", 0)
        duration_score = min(30, (duration_hours / 8760) * 30)
        reliability_score = status["reliability_score"] * 30
        return min(100.0, ratio_score + duration_score + reliability_score)


class PriceImpactCalculator:
    """Calculates price impact for trades."""

    def __init__(self, slippage_tolerance: float = 12.0):
        self._slippage_tolerance = slippage_tolerance

    def calculate_price_impact(
        self,
        reserve_in: float,
        reserve_out: float,
        amount_in: float,
        fee_percent: float = 0.3,
    ) -> Dict[str, Any]:
        if reserve_in <= 0 or reserve_out <= 0 or amount_in <= 0:
            return {"price_impact": 0.0, "amount_out": 0.0, "effective_price": 0.0, "is_high_impact": False}
        amount_in_after_fee = amount_in * (1 - fee_percent / 100)
        amount_out = (reserve_out * amount_in_after_fee) / (reserve_in + amount_in_after_fee)
        spot_price = reserve_out / reserve_in
        effective_price = amount_out / amount_in if amount_in > 0 else 0
        price_impact = abs((spot_price - effective_price) / spot_price * 100)
        return {
            "price_impact": price_impact,
            "amount_out": amount_out,
            "effective_price": effective_price,
            "spot_price": spot_price,
            "is_high_impact": price_impact > self._slippage_tolerance,
            "slippage_exceeded": price_impact > self._slippage_tolerance,
        }

    def find_max_trade_size(
        self,
        reserve_in: float,
        reserve_out: float,
        max_impact_percent: float = 10.0,
        fee_percent: float = 0.3,
    ) -> float:
        if reserve_in <= 0 or reserve_out <= 0:
            return 0.0
        lo, hi = 0.0, reserve_in * 0.99
        for _ in range(50):
            mid = (lo + hi) / 2
            result = self.calculate_price_impact(reserve_in, reserve_out, mid, fee_percent)
            if result["price_impact"] > max_impact_percent:
                hi = mid
            else:
                lo = mid
            if hi - lo < 0.001:
                break
        return lo

    def simulate_multi_hop(
        self,
        reserves: List[Tuple[float, float]],
        amount_in: float,
        fee_percent: float = 0.3,
    ) -> Dict[str, Any]:
        current_amount = amount_in
        total_impact = 0.0
        hops = []
        for i, (r_in, r_out) in enumerate(reserves):
            result = self.calculate_price_impact(r_in, r_out, current_amount, fee_percent)
            hops.append({"hop": i, "amount_in": current_amount, "amount_out": result["amount_out"], "impact": result["price_impact"]})
            total_impact += result["price_impact"]
            current_amount = result["amount_out"]
        return {
            "final_amount": current_amount,
            "total_price_impact": total_impact,
            "hops": hops,
            "is_high_impact": total_impact > self._slippage_tolerance * len(reserves),
        }


class LiquidityMonitor:
    """Monitors liquidity for signs of rug pulls."""

    def __init__(self, config: Any = None):
        self.config = config
        self._change_detector = LiquidityChangeDetector(
            threshold_percent=getattr(config, "liquidity_change_threshold", 20.0) if config else 20.0,
            window_seconds=3600,
        )
        self._lock_analyzer = LockAnalyzer()
        self._impact_calculator = PriceImpactCalculator()
        self._events: List[LiquidityEvent] = []
        self._alert_callbacks: List[Any] = []
        self._monitored_pairs: Dict[str, Dict[str, Any]] = {}
        self._stats = {
            "total_checks": 0,
            "alerts_generated": 0,
            "significant_changes_detected": 0,
        }

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    def register_alert_callback(self, callback: Any):
        self._alert_callbacks.append(callback)

    def add_monitored_pair(self, pair_address: str, token_address: str, chain_id: int = 1):
        self._monitored_pairs[pair_address.lower()] = {
            "token_address": token_address.lower(),
            "chain_id": chain_id,
            "added_at": time.time(),
        }

    def remove_monitored_pair(self, pair_address: str):
        self._monitored_pairs.pop(pair_address.lower(), None)

    async def analyze(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        self._stats["total_checks"] += 1
        alerts = []
        risk_score = 0.0

        related_pairs = [
            pa for pa, info in self._monitored_pairs.items()
            if info["token_address"] == token_address.lower()
        ]

        for pair in related_pairs:
            changes = self._change_detector.detect_significant_changes(pair)
            for change in changes:
                if change["is_removal"]:
                    risk_score += min(40, abs(change["percent_change"]) * 0.5)
                    alerts.append({
                        "type": "liquidity_removed",
                        "severity": change["severity"],
                        "details": change,
                    })
                    self._stats["significant_changes_detected"] += 1

            lock_status = self._lock_analyzer.analyze_lock_status(pair)
            if not lock_status["is_locked"]:
                risk_score += 20
                alerts.append({"type": "no_lock", "details": lock_status})
            elif not lock_status.get("is_adequate", False):
                risk_score += 10
                alerts.append({"type": "insufficient_lock", "details": lock_status})

            latest = self._change_detector.get_latest_snapshot(pair)
            if latest and latest.total_liquidity_usd < 1000:
                risk_score += 25
                alerts.append({"type": "low_liquidity", "liquidity_usd": latest.total_liquidity_usd})

        risk_score = min(100.0, risk_score)
        if alerts:
            self._stats["alerts_generated"] += len(alerts)

        return {
            "risk_score": risk_score,
            "confidence": 70.0,
            "alerts": alerts,
            "monitored_pairs": len(related_pairs),
            "detector": "liquidity_monitor",
        }

    def process_liquidity_event(self, event: LiquidityEvent):
        self._events.append(event)
        snapshot = LiquiditySnapshot(
            pair_address=event.pair_address,
            token_address=event.token_address,
            reserve_token=event.amount_token,
            reserve_native=event.amount_native,
            total_liquidity_usd=event.amount_usd,
            price_usd=event.amount_usd / max(event.amount_token, 1),
            price_native=event.amount_native / max(event.amount_token, 1),
            timestamp=event.timestamp,
        )
        self._change_detector.add_snapshot(snapshot)

        if event.event_type == "remove" and event.amount_usd > 10000:
            for cb in self._alert_callbacks:
                if callable(cb):
                    cb(event)

    def get_events(self, token_address: str = "", limit: int = 100) -> List[Dict[str, Any]]:
        events = self._events
        if token_address:
            events = [e for e in events if e.token_address == token_address.lower()]
        return [e.to_dict() for e in events[-limit:]]

    def get_liquidity_trend(self, pair_address: str) -> str:
        return self._change_detector.get_liquidity_trend(pair_address)

    def calculate_trade_impact(self, pair_address: str, amount_in: float, is_buy: bool = True) -> Dict[str, Any]:
        latest = self._change_detector.get_latest_snapshot(pair_address)
        if not latest:
            return {"error": "No liquidity data available"}
        if is_buy:
            return self._impact_calculator.calculate_price_impact(
                latest.reserve_native, latest.reserve_token, amount_in
            )
        return self._impact_calculator.calculate_price_impact(
            latest.reserve_token, latest.reserve_native, amount_in
        )
