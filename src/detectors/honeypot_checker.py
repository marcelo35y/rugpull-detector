"""Honeypot detection for identifying tokens that prevent selling."""

import time
import logging
import math
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class HoneypotTestResult:
    """Result of a honeypot test simulation."""
    token_address: str
    chain_id: int
    is_honeypot: bool
    can_buy: bool
    can_sell: bool
    buy_tax: float
    sell_tax: float
    buy_gas_used: int
    sell_gas_used: int
    buy_error: str = ""
    sell_error: str = ""
    simulation_timestamp: float = field(default_factory=time.time)
    test_amount: float = 0.0
    estimated_loss: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token_address": self.token_address,
            "chain_id": self.chain_id,
            "is_honeypot": self.is_honeypot,
            "can_buy": self.can_buy,
            "can_sell": self.can_sell,
            "buy_tax": self.buy_tax,
            "sell_tax": self.sell_tax,
            "buy_gas_used": self.buy_gas_used,
            "sell_gas_used": self.sell_gas_used,
            "buy_error": self.buy_error,
            "sell_error": self.sell_error,
        }


@dataclass
class TaxInfo:
    """Tax information for a token."""
    buy_tax: float
    sell_tax: float
    transfer_tax: float = 0.0
    is_dynamic: bool = False
    max_buy_tax: float = 0.0
    max_sell_tax: float = 0.0
    tax_changes: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def total_tax(self) -> float:
        return self.buy_tax + self.sell_tax

    @property
    def is_excessive(self) -> bool:
        return self.buy_tax > 10 or self.sell_tax > 10 or self.total_tax > 15

    def to_dict(self) -> Dict[str, Any]:
        return {
            "buy_tax": self.buy_tax,
            "sell_tax": self.sell_tax,
            "transfer_tax": self.transfer_tax,
            "is_dynamic": self.is_dynamic,
            "is_excessive": self.is_excessive,
            "total_tax": self.total_tax,
        }


class TaxDetector:
    """Detects and analyzes token tax rates."""

    DANGEROUS_TAX_THRESHOLD = 25.0
    SUSPICIOUS_TAX_THRESHOLD = 10.0
    MAX_SAFE_TAX = 15.0

    def __init__(self):
        self._tax_records: Dict[str, List[TaxInfo]] = {}
        self._simulated_taxes: Dict[str, TaxInfo] = {}

    def record_tax(self, token_address: str, tax_info: TaxInfo):
        key = token_address.lower()
        if key not in self._tax_records:
            self._tax_records[key] = []
        self._tax_records[key].append(tax_info)

    def set_simulated_tax(self, token_address: str, tax_info: TaxInfo):
        self._simulated_taxes[token_address.lower()] = tax_info

    def get_tax_history(self, token_address: str) -> List[TaxInfo]:
        return self._tax_records.get(token_address.lower(), [])

    def get_current_tax(self, token_address: str) -> Optional[TaxInfo]:
        key = token_address.lower()
        simulated = self._simulated_taxes.get(key)
        if simulated:
            return simulated
        history = self._tax_records.get(key, [])
        return history[-1] if history else None

    def detect_dynamic_tax(self, token_address: str) -> bool:
        history = self.get_tax_history(token_address)
        if len(history) < 2:
            return False
        buy_taxes = [t.buy_tax for t in history]
        sell_taxes = [t.sell_tax for t in history]
        buy_variance = self._calculate_variance(buy_taxes)
        sell_variance = self._calculate_variance(sell_taxes)
        return buy_variance > 5.0 or sell_variance > 5.0

    def detect_tax_increase(self, token_address: str) -> List[Dict[str, Any]]:
        history = self.get_tax_history(token_address)
        if len(history) < 2:
            return []
        increases = []
        for i in range(1, len(history)):
            prev, curr = history[i - 1], history[i]
            buy_increase = curr.buy_tax - prev.buy_tax
            sell_increase = curr.sell_tax - prev.sell_tax
            if buy_increase > 5 or sell_increase > 5:
                increases.append({
                    "buy_tax_change": buy_increase,
                    "sell_tax_change": sell_increase,
                    "from": prev.to_dict(),
                    "to": curr.to_dict(),
                })
        return increases

    def analyze_tax_risk(self, token_address: str) -> Dict[str, Any]:
        tax = self.get_current_tax(token_address)
        if not tax:
            return {"risk_score": 0.0, "has_tax_data": False}
        risk_score = 0.0
        reasons = []
        if tax.buy_tax > self.DANGEROUS_TAX_THRESHOLD:
            risk_score += 40
            reasons.append(f"Extremely high buy tax: {tax.buy_tax}%")
        elif tax.buy_tax > self.SUSPICIOUS_TAX_THRESHOLD:
            risk_score += 20
            reasons.append(f"High buy tax: {tax.buy_tax}%")
        if tax.sell_tax > self.DANGEROUS_TAX_THRESHOLD:
            risk_score += 40
            reasons.append(f"Extremely high sell tax: {tax.sell_tax}%")
        elif tax.sell_tax > self.SUSPICIOUS_TAX_THRESHOLD:
            risk_score += 20
            reasons.append(f"High sell tax: {tax.sell_tax}%")
        if self.detect_dynamic_tax(token_address):
            risk_score += 15
            reasons.append("Dynamic/variable tax detected")
        increases = self.detect_tax_increase(token_address)
        if increases:
            risk_score += min(20, len(increases) * 5)
            reasons.append(f"Tax has been increased {len(increases)} time(s)")
        if tax.sell_tax > tax.buy_tax * 2:
            risk_score += 10
            reasons.append("Sell tax much higher than buy tax - discourages selling")
        return {
            "risk_score": min(100.0, risk_score),
            "has_tax_data": True,
            "tax_info": tax.to_dict(),
            "is_honeypot_tax": tax.sell_tax > self.DANGEROUS_TAX_THRESHOLD,
            "reasons": reasons,
        }

    @staticmethod
    def _calculate_variance(values: List[float]) -> float:
        if len(values) < 2:
            return 0.0
        mean = sum(values) / len(values)
        return sum((v - mean) ** 2 for v in values) / len(values)


class SellBlockDetector:
    """Detects mechanisms that block selling."""

    KNOWN_BLOCK_PATTERNS = {
        "blacklist_sell": "Address blacklisted from selling",
        "max_sell_amount": "Maximum sell amount too low",
        "sell_cooldown": "Cooldown period between sells",
        "sell_authorization": "Requires authorization to sell",
        "balance_manipulation": "Balance manipulation detected",
        "transfer_restriction": "Transfer restrictions on sell",
        "approval_manipulation": "Approval manipulation blocking sells",
        "max_wallet_limit": "Max wallet limit prevents re-entry after sell",
    }

    def __init__(self):
        self._blocked_addresses: Dict[str, Set[str]] = {}
        self._sell_limits: Dict[str, float] = {}
        self._cooldowns: Dict[str, int] = {}
        self._authorization_required: Set[str] = set()

    def add_blocked_address(self, token_address: str, holder_address: str):
        key = token_address.lower()
        if key not in self._blocked_addresses:
            self._blocked_addresses[key] = set()
        self._blocked_addresses[key].add(holder_address.lower())

    def set_sell_limit(self, token_address: str, max_sell_percent: float):
        self._sell_limits[token_address.lower()] = max_sell_percent

    def set_cooldown(self, token_address: str, cooldown_seconds: int):
        self._cooldowns[token_address.lower()] = cooldown_seconds

    def set_authorization_required(self, token_address: str):
        self._authorization_required.add(token_address.lower())

    def check_sell_blocked(self, token_address: str, holder_address: str = "") -> Dict[str, Any]:
        key = token_address.lower()
        blocks = []
        if holder_address and key in self._blocked_addresses:
            if holder_address.lower() in self._blocked_addresses[key]:
                blocks.append({"type": "blacklist_sell", "reason": self.KNOWN_BLOCK_PATTERNS["blacklist_sell"]})
        if key in self._sell_limits:
            limit = self._sell_limits[key]
            if limit < 0.1:
                blocks.append({"type": "max_sell_amount", "limit_percent": limit, "reason": self.KNOWN_BLOCK_PATTERNS["max_sell_amount"]})
        if key in self._cooldowns:
            cd = self._cooldowns[key]
            if cd > 3600:
                blocks.append({"type": "sell_cooldown", "cooldown_seconds": cd, "reason": self.KNOWN_BLOCK_PATTERNS["sell_cooldown"]})
        if key in self._authorization_required:
            blocks.append({"type": "sell_authorization", "reason": self.KNOWN_BLOCK_PATTERNS["sell_authorization"]})
        return {
            "is_blocked": len(blocks) > 0,
            "blocks": blocks,
            "block_count": len(blocks),
        }

    def analyze_sell_risk(self, token_address: str) -> float:
        result = self.check_sell_blocked(token_address)
        if not result["is_blocked"]:
            return 0.0
        score = 0.0
        for block in result["blocks"]:
            if block["type"] == "blacklist_sell":
                score += 40
            elif block["type"] == "max_sell_amount":
                score += 30
            elif block["type"] == "sell_cooldown":
                score += 20
            elif block["type"] == "sell_authorization":
                score += 35
        return min(100.0, score)


class GasAnalyzer:
    """Analyzes gas patterns for honeypot detection."""

    NORMAL_BUY_GAS = 150_000
    NORMAL_SELL_GAS = 200_000
    SUSPICIOUS_GAS_MULTIPLIER = 3.0
    MAX_SAFE_GAS = 1_000_000

    def __init__(self):
        self._gas_records: Dict[str, List[Dict[str, Any]]] = {}

    def record_gas(self, token_address: str, tx_type: str, gas_used: int):
        key = token_address.lower()
        if key not in self._gas_records:
            self._gas_records[key] = []
        self._gas_records[key].append({"type": tx_type, "gas": gas_used, "timestamp": time.time()})

    def get_average_gas(self, token_address: str, tx_type: str) -> float:
        records = self._gas_records.get(token_address.lower(), [])
        matching = [r["gas"] for r in records if r["type"] == tx_type]
        return sum(matching) / len(matching) if matching else 0.0

    def analyze_gas_risk(self, token_address: str) -> Dict[str, Any]:
        avg_buy = self.get_average_gas(token_address, "buy")
        avg_sell = self.get_average_gas(token_address, "sell")
        risk_score = 0.0
        reasons = []
        if avg_buy > 0:
            if avg_buy > self.NORMAL_BUY_GAS * self.SUSPICIOUS_GAS_MULTIPLIER:
                risk_score += 25
                reasons.append(f"Abnormally high buy gas: {avg_buy:.0f}")
        if avg_sell > 0:
            if avg_sell > self.NORMAL_SELL_GAS * self.SUSPICIOUS_GAS_MULTIPLIER:
                risk_score += 30
                reasons.append(f"Abnormally high sell gas: {avg_sell:.0f}")
            if avg_sell > self.MAX_SAFE_GAS:
                risk_score += 20
                reasons.append("Sell gas exceeds safe limit - possible infinite loop")
        if avg_buy > 0 and avg_sell > 0:
            ratio = avg_sell / avg_buy
            if ratio > 3.0:
                risk_score += 15
                reasons.append(f"Sell gas {ratio:.1f}x higher than buy gas")
        return {
            "risk_score": min(100.0, risk_score),
            "avg_buy_gas": avg_buy,
            "avg_sell_gas": avg_sell,
            "reasons": reasons,
        }


class HoneypotChecker:
    """Main honeypot detection module."""

    def __init__(self, config: Any = None):
        self.config = config
        self._tax_detector = TaxDetector()
        self._sell_block_detector = SellBlockDetector()
        self._gas_analyzer = GasAnalyzer()
        self._test_results: Dict[str, HoneypotTestResult] = {}
        self._stats = {"total_checks": 0, "honeypots_found": 0}

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    @property
    def tax_detector(self) -> TaxDetector:
        return self._tax_detector

    @property
    def sell_block_detector(self) -> SellBlockDetector:
        return self._sell_block_detector

    @property
    def gas_analyzer(self) -> GasAnalyzer:
        return self._gas_analyzer

    def record_test_result(self, result: HoneypotTestResult):
        self._test_results[result.token_address.lower()] = result
        if result.is_honeypot:
            self._stats["honeypots_found"] += 1

    async def analyze(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        self._stats["total_checks"] += 1
        risk_score = 0.0
        alerts = []
        is_honeypot = False

        test_result = self._test_results.get(token_address.lower())
        if test_result:
            if test_result.is_honeypot:
                risk_score = 90.0
                is_honeypot = True
                alerts.append({"type": "honeypot_confirmed", "details": test_result.to_dict()})
            if test_result.sell_tax > 50:
                risk_score = max(risk_score, 80.0)
                is_honeypot = True
            elif test_result.sell_tax > 25:
                risk_score = max(risk_score, 60.0)
            if not test_result.can_sell:
                risk_score = max(risk_score, 95.0)
                is_honeypot = True
                alerts.append({"type": "cannot_sell", "error": test_result.sell_error})

        tax_result = self._tax_detector.analyze_tax_risk(token_address)
        risk_score = max(risk_score, tax_result["risk_score"])
        if tax_result.get("is_honeypot_tax"):
            is_honeypot = True
        alerts.extend([{"type": "tax_issue", "reason": r} for r in tax_result.get("reasons", [])])

        sell_result = self._sell_block_detector.check_sell_blocked(token_address)
        if sell_result["is_blocked"]:
            risk_score = max(risk_score, self._sell_block_detector.analyze_sell_risk(token_address))
            alerts.extend(sell_result["blocks"])

        gas_result = self._gas_analyzer.analyze_gas_risk(token_address)
        risk_score = max(risk_score, gas_result["risk_score"])
        alerts.extend([{"type": "gas_issue", "reason": r} for r in gas_result.get("reasons", [])])

        risk_score = min(100.0, risk_score)
        return {
            "risk_score": risk_score,
            "is_honeypot": is_honeypot,
            "confidence": 75.0 if test_result else 50.0,
            "alerts": alerts,
            "tax_info": tax_result.get("tax_info"),
            "sell_blocked": sell_result["is_blocked"],
            "gas_analysis": gas_result,
            "detector": "honeypot_checker",
        }

    def quick_check(self, token_address: str) -> Dict[str, Any]:
        test = self._test_results.get(token_address.lower())
        tax = self._tax_detector.get_current_tax(token_address)
        return {
            "is_honeypot": test.is_honeypot if test else None,
            "can_sell": test.can_sell if test else None,
            "buy_tax": tax.buy_tax if tax else None,
            "sell_tax": tax.sell_tax if tax else None,
            "has_data": test is not None or tax is not None,
        }
