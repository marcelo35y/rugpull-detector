"""Risk scoring agent for combining detector results."""

import time
import logging
import math
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class RiskFactor:
    """Individual risk factor contributing to overall score."""
    name: str
    score: float
    weight: float
    confidence: float
    category: str
    description: str = ""
    evidence: List[str] = field(default_factory=list)

    @property
    def weighted_score(self) -> float:
        return self.score * self.weight

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "score": self.score,
            "weight": self.weight,
            "weighted_score": self.weighted_score,
            "confidence": self.confidence,
            "category": self.category,
            "description": self.description,
        }


@dataclass
class RiskProfile:
    """Complete risk profile for a token."""
    token_address: str
    chain_id: int
    overall_score: float
    risk_level: str
    factors: List[RiskFactor] = field(default_factory=list)
    confidence: float = 0.0
    timestamp: float = field(default_factory=time.time)
    recommendation: str = ""

    def get_factors_by_category(self, category: str) -> List[RiskFactor]:
        return [f for f in self.factors if f.category == category]

    def get_top_risks(self, limit: int = 5) -> List[RiskFactor]:
        return sorted(self.factors, key=lambda f: f.weighted_score, reverse=True)[:limit]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token_address": self.token_address,
            "chain_id": self.chain_id,
            "overall_score": self.overall_score,
            "risk_level": self.risk_level,
            "confidence": self.confidence,
            "recommendation": self.recommendation,
            "factors": [f.to_dict() for f in self.factors],
            "factor_count": len(self.factors),
        }


class RiskWeightOptimizer:
    """Optimizes risk weights based on historical data."""

    def __init__(self):
        self._historical_data: List[Dict[str, Any]] = []
        self._optimized_weights: Dict[str, float] = {}

    def add_historical_result(self, token_address: str, was_rug: bool, factors: Dict[str, float]):
        self._historical_data.append({
            "token": token_address,
            "was_rug": was_rug,
            "factors": factors,
            "timestamp": time.time(),
        })

    def optimize_weights(self, learning_rate: float = 0.01, epochs: int = 100) -> Dict[str, float]:
        if len(self._historical_data) < 10:
            return {}
        all_factors: set = set()
        for entry in self._historical_data:
            all_factors.update(entry["factors"].keys())
        weights = {f: 1.0 for f in all_factors}
        for _ in range(epochs):
            for entry in self._historical_data:
                prediction = sum(entry["factors"].get(f, 0) * w for f, w in weights.items())
                prediction = 1 / (1 + math.exp(-prediction / 100))
                actual = 1.0 if entry["was_rug"] else 0.0
                error = actual - prediction
                for f in weights:
                    factor_val = entry["factors"].get(f, 0)
                    weights[f] += learning_rate * error * factor_val / 100
        total = sum(abs(w) for w in weights.values())
        if total > 0:
            weights = {f: w / total * len(weights) for f, w in weights.items()}
        self._optimized_weights = weights
        return weights

    def get_optimized_weight(self, factor_name: str) -> float:
        return self._optimized_weights.get(factor_name, 1.0)


class RiskScorer:
    """Main risk scoring agent."""

    CATEGORY_WEIGHTS = {
        "liquidity": 1.5,
        "ownership": 1.2,
        "honeypot": 2.0,
        "whale": 1.3,
        "contract": 1.8,
        "social": 0.8,
    }

    DEFAULT_FACTOR_WEIGHTS = {
        "liquidity_removed": 2.0,
        "no_lock": 1.5,
        "low_liquidity": 1.3,
        "honeypot": 3.0,
        "high_tax": 1.8,
        "mint_function": 1.5,
        "pause_function": 1.2,
        "blacklist_function": 1.5,
        "unverified_contract": 1.4,
        "whale_dump": 2.0,
        "high_concentration": 1.6,
        "coordinated_movement": 2.2,
        "pump_pattern": 1.8,
        "bot_accounts": 1.0,
        "selfdestruct": 2.5,
        "proxy_contract": 1.0,
    }

    def __init__(self, config: Any = None):
        self.config = config
        self._weight_optimizer = RiskWeightOptimizer()
        self._factor_weights = dict(self.DEFAULT_FACTOR_WEIGHTS)
        self._risk_thresholds = {"safe": 20, "low": 40, "medium": 60, "high": 80, "critical": 100}
        self._score_history: List[Dict[str, Any]] = []

    @property
    def factor_weights(self) -> Dict[str, float]:
        return dict(self._factor_weights)

    def set_factor_weight(self, factor: str, weight: float):
        self._factor_weights[factor] = max(0.0, min(5.0, weight))

    def set_category_weight(self, category: str, weight: float):
        self.CATEGORY_WEIGHTS[category] = max(0.0, min(5.0, weight))

    def calculate_score(self, detector_results: Dict[str, Dict[str, Any]]) -> RiskProfile:
        factors: List[RiskFactor] = []
        for detector_name, result in detector_results.items():
            category = self._get_category(detector_name)
            base_score = result.get("risk_score", 0)
            confidence = result.get("confidence", 50)
            factor = RiskFactor(
                name=detector_name,
                score=base_score,
                weight=self.CATEGORY_WEIGHTS.get(category, 1.0),
                confidence=confidence,
                category=category,
                description=f"Score from {detector_name}",
            )
            factors.append(factor)
            for alert in result.get("alerts", []):
                alert_type = alert.get("type", "unknown")
                alert_weight = self._factor_weights.get(alert_type, 1.0)
                alert_factor = RiskFactor(
                    name=alert_type,
                    score=min(100, result.get("risk_score", 50)),
                    weight=alert_weight,
                    confidence=confidence,
                    category=category,
                    description=alert.get("reason", alert_type),
                    evidence=[str(alert.get("details", ""))],
                )
                factors.append(alert_factor)

        if not factors:
            return RiskProfile(
                token_address="", chain_id=0, overall_score=0.0,
                risk_level="safe", confidence=0.0,
            )

        total_weighted = sum(f.weighted_score for f in factors)
        total_weight = sum(f.weight for f in factors)
        overall = min(100.0, total_weighted / max(total_weight, 0.1))
        avg_confidence = sum(f.confidence for f in factors) / len(factors)
        risk_level = self._determine_level(overall)
        recommendation = self._generate_recommendation(overall, factors)

        return RiskProfile(
            token_address="", chain_id=0, overall_score=round(overall, 2),
            risk_level=risk_level, factors=factors, confidence=avg_confidence,
            recommendation=recommendation,
        )

    def _get_category(self, detector_name: str) -> str:
        mapping = {
            "liquidity_monitor": "liquidity",
            "ownership_analyzer": "ownership",
            "honeypot_checker": "honeypot",
            "whale_tracker": "whale",
            "contract_scanner": "contract",
            "social_sentiment": "social",
        }
        return mapping.get(detector_name, "other")

    def _determine_level(self, score: float) -> str:
        if score >= self._risk_thresholds["high"]:
            return "critical"
        elif score >= self._risk_thresholds["medium"]:
            return "high"
        elif score >= self._risk_thresholds["low"]:
            return "medium"
        elif score >= self._risk_thresholds["safe"]:
            return "low"
        return "safe"

    def _generate_recommendation(self, score: float, factors: List[RiskFactor]) -> str:
        top = sorted(factors, key=lambda f: f.weighted_score, reverse=True)[:3]
        if score >= 80:
            return f"CRITICAL: Do not invest. Top risks: {', '.join(f.name for f in top)}"
        elif score >= 60:
            return f"HIGH RISK: Avoid. Concerns: {', '.join(f.name for f in top)}"
        elif score >= 40:
            return f"MEDIUM RISK: Exercise caution. Issues: {', '.join(f.name for f in top)}"
        elif score >= 20:
            return "LOW RISK: Minor concerns detected. Do your own research."
        return "SAFE: No significant risk factors detected."

    def record_score(self, profile: RiskProfile, was_rug: bool = False):
        self._score_history.append({
            "token": profile.token_address,
            "score": profile.overall_score,
            "level": profile.risk_level,
            "was_rug": was_rug,
            "timestamp": time.time(),
        })
        if was_rug is not None:
            self._weight_optimizer.add_historical_result(
                profile.token_address, was_rug,
                {f.name: f.score for f in profile.factors},
            )

    def optimize_weights(self) -> Dict[str, float]:
        return self._weight_optimizer.optimize_weights()

    def get_accuracy_stats(self) -> Dict[str, Any]:
        if not self._score_history:
            return {"total": 0}
        labeled = [s for s in self._score_history if s.get("was_rug") is not None]
        if not labeled:
            return {"total": len(self._score_history), "labeled": 0}
        correct = sum(1 for s in labeled if (s["score"] >= 60) == s["was_rug"])
        return {
            "total": len(self._score_history),
            "labeled": len(labeled),
            "accuracy": correct / len(labeled) if labeled else 0,
            "true_positives": sum(1 for s in labeled if s["score"] >= 60 and s["was_rug"]),
            "false_positives": sum(1 for s in labeled if s["score"] >= 60 and not s["was_rug"]),
            "true_negatives": sum(1 for s in labeled if s["score"] < 60 and not s["was_rug"]),
            "false_negatives": sum(1 for s in labeled if s["score"] < 60 and s["was_rug"]),
        }
