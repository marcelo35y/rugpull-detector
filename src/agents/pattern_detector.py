"""Pattern detection agent for identifying known rug pull patterns."""

import time
import logging
import math
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from collections import Counter

logger = logging.getLogger(__name__)


@dataclass
class RugPullPattern:
    """Definition of a rug pull pattern."""
    pattern_id: str
    name: str
    description: str
    severity: str
    indicators: List[str]
    risk_weight: float = 1.0
    false_positive_rate: float = 0.1
    historical_occurrences: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern_id": self.pattern_id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "indicators": self.indicators,
            "risk_weight": self.risk_weight,
        }


@dataclass
class PatternDetectionResult:
    """Result of pattern detection."""
    pattern: RugPullPattern
    confidence: float
    matched_indicators: List[str]
    evidence: List[Dict[str, Any]]
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern": self.pattern.to_dict(),
            "confidence": self.confidence,
            "matched_indicators": self.matched_indicators,
            "evidence_count": len(self.evidence),
        }


class PatternLibrary:
    """Library of known rug pull patterns."""

    def __init__(self):
        self._patterns: Dict[str, RugPullPattern] = {}
        self._load_default_patterns()

    def _load_default_patterns(self):
        patterns = [
            RugPullPattern(
                "LIQUIDITY_DRAIN", "Liquidity Drain",
                "Gradual or sudden removal of liquidity by developers",
                "critical",
                ["liquidity_removed", "no_lock", "developer_withdrawal"],
                risk_weight=2.0, false_positive_rate=0.05,
            ),
            RugPullPattern(
                "HONEYPOT", "Honeypot",
                "Token prevents selling after purchase",
                "critical",
                ["cannot_sell", "high_sell_tax", "blacklist_sell", "sell_error"],
                risk_weight=2.5, false_positive_rate=0.02,
            ),
            RugPullPattern(
                "MINT_ABUSE", "Mint Abuse",
                "Unlimited minting capability used to dump tokens",
                "critical",
                ["mint_function", "supply_increase", "developer_mint"],
                risk_weight=1.8, false_positive_rate=0.1,
            ),
            RugPullPattern(
                "COORDINATED_DUMP", "Coordinated Dump",
                "Multiple related wallets selling simultaneously",
                "high",
                ["coordinated_sells", "whale_cluster_sell", "timing_correlation"],
                risk_weight=1.5, false_positive_rate=0.15,
            ),
            RugPullPattern(
                "SOCIAL_MANIPULATION", "Social Manipulation",
                "Fake social media promotion followed by dump",
                "high",
                ["bot_accounts", "pump_pattern", "fake_promotion"],
                risk_weight=1.3, false_positive_rate=0.2,
            ),
            RugPullPattern(
                "OWNERSHIP_ABUSE", "Ownership Abuse",
                "Owner retains dangerous privileges",
                "high",
                ["not_renounced", "hidden_admin", "proxy_upgrade"],
                risk_weight=1.4, false_positive_rate=0.1,
            ),
            RugPullPattern(
                "TAX_MANIPULATION", "Tax Manipulation",
                "Progressive increase in transaction taxes",
                "medium",
                ["dynamic_tax", "tax_increase", "hidden_tax"],
                risk_weight=1.2, false_positive_rate=0.1,
            ),
            RugPullPattern(
                "LOW_LIQUIDITY", "Low Liquidity Trap",
                "Token with artificially low liquidity",
                "medium",
                ["low_liquidity", "thin_orderbook", "high_slippage"],
                risk_weight=1.0, false_positive_rate=0.2,
            ),
            RugPullPattern(
                "COPYCAT_TOKEN", "Copycat Token",
                "Token copying name/symbol of legitimate project",
                "high",
                ["name_match", "symbol_match", "fake_website"],
                risk_weight=1.6, false_positive_rate=0.15,
            ),
            RugPullPattern(
                "FLASH_LOAN_ATTACK", "Flash Loan Attack",
                "Using flash loans to manipulate token price",
                "critical",
                ["flash_loan_detected", "price_manipulation", "liquidity_manipulation"],
                risk_weight=2.0, false_positive_rate=0.05,
            ),
        ]
        for p in patterns:
            self._patterns[p.pattern_id] = p

    def get_pattern(self, pattern_id: str) -> Optional[RugPullPattern]:
        return self._patterns.get(pattern_id)

    def get_all_patterns(self) -> List[RugPullPattern]:
        return list(self._patterns.values())

    def add_pattern(self, pattern: RugPullPattern):
        self._patterns[pattern.pattern_id] = pattern

    def get_by_severity(self, severity: str) -> List[RugPullPattern]:
        return [p for p in self._patterns.values() if p.severity == severity]

    @property
    def count(self) -> int:
        return len(self._patterns)


class IndicatorMatcher:
    """Matches indicators against pattern definitions."""

    def __init__(self):
        self._indicator_data: Dict[str, List[Dict[str, Any]]] = {}

    def add_indicator_data(self, token_address: str, indicator: str, data: Dict[str, Any] = None):
        key = token_address.lower()
        if key not in self._indicator_data:
            self._indicator_data[key] = []
        self._indicator_data[key].append({"indicator": indicator, "data": data or {}, "timestamp": time.time()})

    def match_pattern(self, token_address: str, pattern: RugPullPattern) -> Tuple[float, List[str], List[Dict[str, Any]]]:
        indicators = self._indicator_data.get(token_address.lower(), [])
        if not indicators:
            return 0.0, [], []
        present_indicators = set(item["indicator"] for item in indicators)
        matched = [ind for ind in pattern.indicators if ind in present_indicators]
        if not matched:
            return 0.0, [], []
        match_ratio = len(matched) / len(pattern.indicators)
        confidence = match_ratio * 100 * (1 - pattern.false_positive_rate)
        evidence = [item for item in indicators if item["indicator"] in matched]
        return confidence, matched, evidence

    def get_indicator_count(self, token_address: str) -> int:
        return len(self._indicator_data.get(token_address.lower(), []))

    def get_unique_indicators(self, token_address: str) -> Set[str]:
        return set(item["indicator"] for item in self._indicator_data.get(token_address.lower(), []))


class HistoricalPatternAnalyzer:
    """Analyzes patterns against historical rug pulls."""

    def __init__(self):
        self._known_rugs: List[Dict[str, Any]] = []
        self._pattern_frequency: Counter = Counter()

    def add_known_rug(self, token_address: str, chain_id: int, pattern_ids: List[str], details: Dict[str, Any] = None):
        self._known_rugs.append({
            "token": token_address.lower(), "chain_id": chain_id,
            "patterns": pattern_ids, "details": details or {},
        })
        for pid in pattern_ids:
            self._pattern_frequency[pid] += 1

    def find_similar_rugs(self, matched_patterns: List[str], min_similarity: float = 0.5) -> List[Dict[str, Any]]:
        if not matched_patterns:
            return []
        matched_set = set(matched_patterns)
        similar = []
        for rug in self._known_rugs:
            rug_set = set(rug["patterns"])
            if not rug_set:
                continue
            intersection = matched_set & rug_set
            union = matched_set | rug_set
            similarity = len(intersection) / len(union) if union else 0
            if similarity >= min_similarity:
                similar.append({**rug, "similarity": similarity})
        similar.sort(key=lambda x: x["similarity"], reverse=True)
        return similar[:10]

    def get_pattern_statistics(self) -> Dict[str, Any]:
        total = len(self._known_rugs)
        return {
            "total_known_rugs": total,
            "pattern_frequency": dict(self._pattern_frequency.most_common()),
            "most_common_patterns": self._pattern_frequency.most_common(5),
        }


class PatternDetector:
    """Main pattern detection agent."""

    def __init__(self, config: Any = None):
        self.config = config
        self._library = PatternLibrary()
        self._matcher = IndicatorMatcher()
        self._historical = HistoricalPatternAnalyzer()
        self._detection_history: List[Dict[str, Any]] = []
        self._stats = {"total_detections": 0, "patterns_matched": 0}

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    @property
    def library(self) -> PatternLibrary:
        return self._library

    @property
    def matcher(self) -> IndicatorMatcher:
        return self._matcher

    @property
    def historical(self) -> HistoricalPatternAnalyzer:
        return self._historical

    def add_indicator(self, token_address: str, indicator: str, data: Dict[str, Any] = None):
        self._matcher.add_indicator_data(token_address, indicator, data)

    def detect_patterns(self, token_address: str) -> List[PatternDetectionResult]:
        results = []
        for pattern in self._library.get_all_patterns():
            confidence, matched, evidence = self._matcher.match_pattern(token_address, pattern)
            if confidence > 30:
                results.append(PatternDetectionResult(
                    pattern=pattern, confidence=confidence,
                    matched_indicators=matched, evidence=evidence,
                ))
        results.sort(key=lambda r: r.confidence, reverse=True)
        return results

    def calculate_pattern_risk(self, token_address: str) -> Dict[str, Any]:
        detections = self.detect_patterns(token_address)
        if not detections:
            return {"risk_score": 0.0, "patterns_found": 0, "detections": []}
        weighted_sum = sum(d.confidence * d.pattern.risk_weight for d in detections)
        total_weight = sum(d.pattern.risk_weight for d in detections)
        risk_score = min(100.0, weighted_sum / max(total_weight, 0.1))
        matched_ids = [d.pattern.pattern_id for d in detections]
        similar = self._historical.find_similar_rugs(matched_ids)
        return {
            "risk_score": risk_score,
            "patterns_found": len(detections),
            "detections": [d.to_dict() for d in detections],
            "similar_rugs": similar,
            "most_similar": similar[0] if similar else None,
        }

    async def analyze(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        self._stats["total_detections"] += 1
        result = self.calculate_pattern_risk(token_address)
        if result["patterns_found"] > 0:
            self._stats["patterns_matched"] += result["patterns_found"]
        alerts = []
        for det in result.get("detections", []):
            if det["confidence"] > 60:
                alerts.append({
                    "type": "pattern_match",
                    "pattern": det["pattern"]["name"],
                    "confidence": det["confidence"],
                    "severity": det["pattern"]["severity"],
                })
        return {
            "risk_score": result["risk_score"],
            "confidence": 60.0,
            "alerts": alerts,
            "pattern_analysis": result,
            "detector": "pattern_detector",
        }

    def record_detection(self, token_address: str, patterns: List[str], was_confirmed_rug: bool = False):
        self._detection_history.append({
            "token": token_address, "patterns": patterns,
            "was_rug": was_confirmed_rug, "timestamp": time.time(),
        })
        if was_confirmed_rug:
            self._historical.add_known_rug(token_address, 1, patterns)
