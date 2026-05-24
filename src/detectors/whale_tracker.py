"""Whale tracking module for detecting large holder movements."""

import time
import logging
import math
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class WhaleWallet:
    """Whale wallet information."""
    address: str
    token_address: str
    balance: float
    balance_usd: float
    percentage_of_supply: float
    first_activity: float
    last_activity: float
    transaction_count: int = 0
    is_contract: bool = False
    is_exchange: bool = False
    is_team: bool = False
    cluster_id: str = ""
    average_trade_size: float = 0.0
    total_bought: float = 0.0
    total_sold: float = 0.0
    realized_pnl: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "balance": self.balance,
            "balance_usd": self.balance_usd,
            "percentage": self.percentage_of_supply,
            "is_contract": self.is_contract,
            "is_exchange": self.is_exchange,
            "is_team": self.is_team,
            "transaction_count": self.transaction_count,
            "cluster_id": self.cluster_id,
        }


@dataclass
class WhaleTransfer:
    """Record of a whale transfer."""
    tx_hash: str
    from_address: str
    to_address: str
    amount: float
    amount_usd: float
    percentage_of_supply: float
    timestamp: float
    token_address: str = ""
    chain_id: int = 1
    is_sell: bool = False
    is_bridge: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tx_hash": self.tx_hash,
            "from": self.from_address,
            "to": self.to_address,
            "amount": self.amount,
            "amount_usd": self.amount_usd,
            "percentage": self.percentage_of_supply,
            "timestamp": self.timestamp,
            "is_sell": self.is_sell,
        }


class ClusterDetector:
    """Detects clusters of related whale wallets."""

    def __init__(self, time_window: int = 300, min_cluster_size: int = 2):
        self._time_window = time_window
        self._min_cluster_size = min_cluster_size
        self._clusters: Dict[str, Set[str]] = {}
        self._wallet_relations: Dict[str, Set[str]] = defaultdict(set)
        self._transfer_graph: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    def add_transfer(self, from_addr: str, to_addr: str, amount: float, timestamp: float):
        self._wallet_relations[from_addr.lower()].add(to_addr.lower())
        self._wallet_relations[to_addr.lower()].add(from_addr.lower())
        self._transfer_graph[from_addr.lower()].append({
            "to": to_addr.lower(), "amount": amount, "timestamp": timestamp,
        })

    def detect_clusters(self) -> List[Dict[str, Any]]:
        visited: Set[str] = set()
        clusters = []
        for wallet in self._wallet_relations:
            if wallet in visited:
                continue
            cluster = set()
            self._dfs(wallet, visited, cluster)
            if len(cluster) >= self._min_cluster_size:
                cluster_id = f"cluster_{hashlib.md5(str(sorted(cluster)).encode()).hexdigest()[:8]}"
                self._clusters[cluster_id] = cluster
                clusters.append({
                    "cluster_id": cluster_id,
                    "wallets": list(cluster),
                    "size": len(cluster),
                })
        return clusters

    def _dfs(self, wallet: str, visited: Set[str], cluster: Set[str]):
        if wallet in visited:
            return
        visited.add(wallet)
        cluster.add(wallet)
        for related in self._wallet_relations.get(wallet, set()):
            self._dfs(related, visited, cluster)

    def find_cluster(self, wallet: str) -> Optional[str]:
        wallet_lower = wallet.lower()
        for cid, wallets in self._clusters.items():
            if wallet_lower in wallets:
                return cid
        return None

    def get_cluster_wallets(self, cluster_id: str) -> List[str]:
        return list(self._clusters.get(cluster_id, set()))

    def analyze_cluster_behavior(self, cluster_id: str, transfers: List[WhaleTransfer]) -> Dict[str, Any]:
        wallets = self.get_cluster_wallets(cluster_id)
        if not wallets:
            return {"is_coordinated": False}
        wallet_set = set(w.lower() for w in wallets)
        cluster_transfers = [
            t for t in transfers
            if t.from_address.lower() in wallet_set or t.to_address.lower() in wallet_set
        ]
        if not cluster_transfers:
            return {"is_coordinated": False, "cluster_id": cluster_id, "wallet_count": len(wallets)}
        timestamps = [t.timestamp for t in cluster_transfers]
        time_span = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 0
        sells = [t for t in cluster_transfers if t.is_sell]
        is_coordinated = len(sells) >= 3 and time_span < self._time_window * len(sells)
        return {
            "is_coordinated": is_coordinated,
            "cluster_id": cluster_id,
            "wallet_count": len(wallets),
            "total_transfers": len(cluster_transfers),
            "total_sells": len(sells),
            "time_span_seconds": time_span,
            "total_volume_usd": sum(t.amount_usd for t in cluster_transfers),
        }


class DumpDetector:
    """Detects coordinated dump patterns."""

    def __init__(self, threshold_percent: float = 5.0, window_seconds: int = 3600):
        self._threshold = threshold_percent
        self._window = window_seconds
        self._sell_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    def add_sell_event(self, token_address: str, wallet: str, amount: float, amount_usd: float, timestamp: float):
        self._sell_events[token_address.lower()].append({
            "wallet": wallet.lower(), "amount": amount, "amount_usd": amount_usd, "timestamp": timestamp,
        })

    def detect_dump(self, token_address: str) -> Dict[str, Any]:
        events = self._sell_events.get(token_address.lower(), [])
        if not events:
            return {"is_dump": False, "sell_events": 0}
        now = time.time()
        recent = [e for e in events if now - e["timestamp"] < self._window]
        if not recent:
            return {"is_dump": False, "sell_events": 0}
        unique_wallets = set(e["wallet"] for e in recent)
        total_amount = sum(e["amount"] for e in recent)
        total_usd = sum(e["amount_usd"] for e in recent)
        is_dump = (
            len(unique_wallets) >= 3
            and total_usd > 50000
            and len(recent) >= 5
        )
        time_span = max(e["timestamp"] for e in recent) - min(e["timestamp"] for e in recent) if len(recent) > 1 else 0
        velocity = total_usd / max(time_span, 1)
        return {
            "is_dump": is_dump,
            "sell_events": len(recent),
            "unique_wallets": len(unique_wallets),
            "total_amount": total_amount,
            "total_usd": total_usd,
            "time_span_seconds": time_span,
            "velocity_usd_per_second": velocity,
            "severity": self._classify_dump_severity(total_usd, len(unique_wallets), velocity),
        }

    def _classify_dump_severity(self, total_usd: float, wallet_count: int, velocity: float) -> str:
        score = 0
        if total_usd > 500000:
            score += 3
        elif total_usd > 100000:
            score += 2
        elif total_usd > 50000:
            score += 1
        if wallet_count >= 10:
            score += 3
        elif wallet_count >= 5:
            score += 2
        elif wallet_count >= 3:
            score += 1
        if velocity > 1000:
            score += 2
        elif velocity > 100:
            score += 1
        if score >= 6:
            return "critical"
        elif score >= 4:
            return "high"
        elif score >= 2:
            return "medium"
        return "low"


class WhaleTracker:
    """Main whale tracking module."""

    def __init__(self, config: Any = None):
        self.config = config
        self._whale_threshold = getattr(config, "whale_threshold_percent", 5.0) if config else 5.0
        self._cluster_detector = ClusterDetector()
        self._dump_detector = DumpDetector()
        self._whales: Dict[str, List[WhaleWallet]] = defaultdict(list)
        self._transfers: List[WhaleTransfer] = []
        self._stats = {"total_checks": 0, "whales_detected": 0, "dumps_detected": 0}

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    @property
    def cluster_detector(self) -> ClusterDetector:
        return self._cluster_detector

    @property
    def dump_detector(self) -> DumpDetector:
        return self._dump_detector

    def register_whale(self, whale: WhaleWallet):
        self._whales[whale.token_address.lower()].append(whale)
        self._stats["whales_detected"] += 1

    def record_transfer(self, transfer: WhaleTransfer):
        self._transfers.append(transfer)
        self._cluster_detector.add_transfer(transfer.from_address, transfer.to_address, transfer.amount, transfer.timestamp)
        if transfer.is_sell:
            self._dump_detector.add_sell_event(
                transfer.token_address, transfer.from_address,
                transfer.amount, transfer.amount_usd, transfer.timestamp,
            )

    def get_whales(self, token_address: str) -> List[WhaleWallet]:
        return self._whales.get(token_address.lower(), [])

    def get_top_whales(self, token_address: str, limit: int = 10) -> List[WhaleWallet]:
        whales = self.get_whales(token_address)
        whales.sort(key=lambda w: w.percentage_of_supply, reverse=True)
        return whales[:limit]

    def calculate_whale_concentration(self, token_address: str) -> Dict[str, Any]:
        whales = self.get_whales(token_address)
        if not whales:
            return {"concentration": 0.0, "top10_percent": 0.0, "gini_coefficient": 0.0}
        percentages = sorted([w.percentage_of_supply for w in whales], reverse=True)
        top10 = sum(percentages[:10])
        gini = self._calculate_gini(percentages)
        return {
            "concentration": top10,
            "top10_percent": top10,
            "gini_coefficient": gini,
            "whale_count": len(whales),
            "top_whale_percent": percentages[0] if percentages else 0,
        }

    def _calculate_gini(self, values: List[float]) -> float:
        if not values or len(values) < 2:
            return 0.0
        n = len(values)
        sorted_vals = sorted(values)
        total = sum(sorted_vals)
        if total == 0:
            return 0.0
        cumulative = 0.0
        gini_sum = 0.0
        for i, val in enumerate(sorted_vals):
            cumulative += val
            gini_sum += (2 * (i + 1) - n - 1) * val
        return gini_sum / (n * total)

    def detect_coordinated_movement(self, token_address: str) -> Dict[str, Any]:
        token_transfers = [t for t in self._transfers if t.token_address.lower() == token_address.lower()]
        if not token_transfers:
            return {"is_coordinated": False}
        clusters = self._cluster_detector.detect_clusters()
        coordinated = []
        for cluster in clusters:
            analysis = self._cluster_detector.analyze_cluster_behavior(cluster["cluster_id"], token_transfers)
            if analysis.get("is_coordinated"):
                coordinated.append(analysis)
        dump_result = self._dump_detector.detect_dump(token_address)
        return {
            "is_coordinated": len(coordinated) > 0 or dump_result.get("is_dump", False),
            "coordinated_clusters": coordinated,
            "dump_analysis": dump_result,
            "total_transfers_analyzed": len(token_transfers),
        }

    async def analyze(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        self._stats["total_checks"] += 1
        risk_score = 0.0
        alerts = []

        concentration = self.calculate_whale_concentration(token_address)
        if concentration["top10_percent"] > 80:
            risk_score += 30
            alerts.append({"type": "high_concentration", "details": concentration})
        elif concentration["top10_percent"] > 60:
            risk_score += 15

        top_whales = self.get_top_whales(token_address, 5)
        for whale in top_whales:
            if whale.percentage_of_supply > 20 and not whale.is_exchange:
                risk_score += 20
                alerts.append({"type": "single_whale_dominance", "whale": whale.to_dict()})
            if whale.is_team and whale.percentage_of_supply > 10:
                risk_score += 15

        coord = self.detect_coordinated_movement(token_address)
        if coord["is_coordinated"]:
            risk_score += 25
            alerts.append({"type": "coordinated_movement", "details": coord})

        dump = self._dump_detector.detect_dump(token_address)
        if dump["is_dump"]:
            risk_score += 30
            self._stats["dumps_detected"] += 1
            alerts.append({"type": "dump_detected", "details": dump})

        return {
            "risk_score": min(100.0, risk_score),
            "confidence": 65.0,
            "alerts": alerts,
            "whale_count": len(self.get_whales(token_address)),
            "concentration": concentration,
            "coordinated": coord,
            "detector": "whale_tracker",
        }
