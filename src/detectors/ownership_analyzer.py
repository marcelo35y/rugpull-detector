"""Ownership analysis for detecting suspicious contract ownership patterns."""

import time
import logging
import hashlib
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class OwnershipRecord:
    """Record of ownership information."""
    contract_address: str
    owner: str
    timestamp: float
    chain_id: int = 1
    previous_owner: str = ""
    tx_hash: str = ""
    block_number: int = 0
    ownership_type: str = "standard"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "contract_address": self.contract_address,
            "owner": self.owner,
            "timestamp": self.timestamp,
            "previous_owner": self.previous_owner,
            "tx_hash": self.tx_hash,
            "ownership_type": self.ownership_type,
        }


@dataclass
class AdminRole:
    """Admin/role information for a contract."""
    address: str
    role: str
    granted_at: float
    granted_by: str = ""
    is_active: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "role": self.role,
            "granted_at": self.granted_at,
            "granted_by": self.granted_by,
            "is_active": self.is_active,
        }


class OwnershipPatternAnalyzer:
    """Analyzes ownership patterns for suspicious behavior."""

    SUSPICIOUS_PATTERNS = {
        "rapid_transfers": "Ownership transferred multiple times in short period",
        "renounced_then_regained": "Ownership was renounced then regained",
        "multisig_to_eoa": "Multisig ownership changed to single EOA",
        "deployer_retains_control": "Deployer retains control through proxy",
        "hidden_admin_roles": "Hidden admin roles found in contract",
        "timelock_bypassed": "Timelock mechanism bypassed",
        "ownership_not_renounced": "Ownership not renounced for mature token",
    }

    def __init__(self, rapid_transfer_window: int = 3600):
        self._rapid_window = rapid_transfer_window
        self._ownership_history: Dict[str, List[OwnershipRecord]] = {}
        self._admin_roles: Dict[str, List[AdminRole]] = {}
        self._renounced_contracts: Set[str] = set()

    def add_ownership_record(self, record: OwnershipRecord):
        key = record.contract_address.lower()
        if key not in self._ownership_history:
            self._ownership_history[key] = []
        self._ownership_history[key].append(record)

    def add_admin_role(self, contract_address: str, role: AdminRole):
        key = contract_address.lower()
        if key not in self._admin_roles:
            self._admin_roles[key] = []
        self._admin_roles[key].append(role)

    def mark_renounced(self, contract_address: str):
        self._renounced_contracts.add(contract_address.lower())

    def get_ownership_history(self, contract_address: str) -> List[OwnershipRecord]:
        return self._ownership_history.get(contract_address.lower(), [])

    def get_current_owner(self, contract_address: str) -> Optional[str]:
        history = self.get_ownership_history(contract_address)
        if not history:
            return None
        return history[-1].owner

    def is_renounced(self, contract_address: str) -> bool:
        return contract_address.lower() in self._renounced_contracts

    def detect_rapid_transfers(self, contract_address: str) -> List[Dict[str, Any]]:
        history = self.get_ownership_history(contract_address)
        if len(history) < 2:
            return []
        rapid = []
        for i in range(1, len(history)):
            time_diff = history[i].timestamp - history[i - 1].timestamp
            if time_diff < self._rapid_window:
                rapid.append({
                    "from_owner": history[i - 1].owner,
                    "to_owner": history[i].owner,
                    "time_diff_seconds": time_diff,
                    "timestamp": history[i].timestamp,
                })
        return rapid

    def detect_renounce_regain(self, contract_address: str) -> bool:
        history = self.get_ownership_history(contract_address)
        if len(history) < 3:
            return False
        zero_addr = "0x0000000000000000000000000000000000000000"
        was_renounced = False
        for record in history:
            if record.owner.lower() == zero_addr:
                was_renounced = True
            elif was_renounced:
                return True
        return False

    def analyze_admin_roles(self, contract_address: str) -> Dict[str, Any]:
        roles = self._admin_roles.get(contract_address.lower(), [])
        active_roles = [r for r in roles if r.is_active]
        sensitive_roles = [r for r in active_roles if r.role in ("owner", "admin", "minter", "pauser", "blacklister")]
        unique_admins = set(r.address for r in sensitive_roles)
        return {
            "total_roles": len(roles),
            "active_roles": len(active_roles),
            "sensitive_roles": len(sensitive_roles),
            "unique_admins": len(unique_admins),
            "has_hidden_admins": len(sensitive_roles) > len([r for r in roles if r.role in ("owner",)]),
            "admin_addresses": list(unique_admins),
            "role_details": [r.to_dict() for r in sensitive_roles],
        }

    def analyze(self, contract_address: str) -> Dict[str, Any]:
        patterns_found = []
        risk_score = 0.0

        rapid = self.detect_rapid_transfers(contract_address)
        if rapid:
            patterns_found.append({"pattern": "rapid_transfers", "occurrences": len(rapid), "details": rapid})
            risk_score += min(30, len(rapid) * 10)

        if self.detect_renounce_regain(contract_address):
            patterns_found.append({"pattern": "renounced_then_regained"})
            risk_score += 35

        admin_info = self.analyze_admin_roles(contract_address)
        if admin_info["has_hidden_admins"]:
            patterns_found.append({"pattern": "hidden_admin_roles", "details": admin_info})
            risk_score += 25
        if admin_info["unique_admins"] > 5:
            risk_score += 10

        if not self.is_renounced(contract_address):
            history = self.get_ownership_history(contract_address)
            if history:
                age_hours = (time.time() - history[0].timestamp) / 3600
                if age_hours > 720:
                    risk_score += 15
                    patterns_found.append({"pattern": "ownership_not_renounced", "age_hours": age_hours})

        zero_addr = "0x0000000000000000000000000000000000000000"
        owner = self.get_current_owner(contract_address)
        if owner and owner.lower() != zero_addr:
            risk_score += 5

        return {
            "risk_score": min(100.0, risk_score),
            "confidence": 65.0,
            "current_owner": owner,
            "is_renounced": self.is_renounced(contract_address),
            "patterns": patterns_found,
            "admin_info": admin_info,
            "ownership_transfers": len(self.get_ownership_history(contract_address)),
            "alerts": [
                {"type": p["pattern"], "details": p.get("details")}
                for p in patterns_found
            ],
        }


class ProxyDetector:
    """Detects proxy contract patterns."""

    KNOWN_PROXY_IMPLEMENTATIONS = {
        "eip1967": {"slots": ["0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"],
                    "description": "EIP-1967 Transparent Proxy"},
        "eip1822": {"slots": ["0xc5f16f2fccd9b3b5fd7b605e7298997c24da2dc13e2e879998d4260896b20e7e"],
                    "description": "EIP-1822 UUPS Proxy"},
        "beacon": {"slots": ["0xa50a51c09a5a10b9a7f27e07b9b2fd0673fd94f7a333a3a23a2a2a2a2a2a2a2a"],
                   "description": "Beacon Proxy"},
    }

    def __init__(self):
        self._detected_proxies: Dict[str, Dict[str, Any]] = {}

    def check_proxy_pattern(self, contract_address: str, bytecode: str = "") -> Dict[str, Any]:
        result = {
            "is_proxy": False,
            "proxy_type": None,
            "implementation": None,
            "admin_address": None,
        }
        if not bytecode:
            return result
        for proxy_type, info in self.KNOWN_PROXY_IMPLEMENTATIONS.items():
            for slot in info["slots"]:
                if slot[2:10] in bytecode or slot.lower()[2:10] in bytecode.lower():
                    result["is_proxy"] = True
                    result["proxy_type"] = proxy_type
                    result["description"] = info["description"]
                    break
        delegatecall_op = "f4"
        if delegatecall_op in bytecode:
            if not result["is_proxy"]:
                result["is_proxy"] = True
                result["proxy_type"] = "custom"
                result["description"] = "Custom proxy with DELEGATECALL"
        if result["is_proxy"]:
            self._detected_proxies[contract_address.lower()] = result
        return result

    def is_proxy(self, contract_address: str) -> bool:
        return contract_address.lower() in self._detected_proxies

    def get_proxy_info(self, contract_address: str) -> Optional[Dict[str, Any]]:
        return self._detected_proxies.get(contract_address.lower())

    def analyze_proxy_risk(self, contract_address: str) -> float:
        info = self.get_proxy_info(contract_address)
        if not info:
            return 0.0
        risk = 20.0
        if info.get("proxy_type") == "custom":
            risk += 30.0
        elif info.get("proxy_type") == "eip1967":
            risk += 10.0
        return min(100.0, risk)


class MultiSigAnalyzer:
    """Analyzes multisig wallet patterns."""

    def __init__(self, min_signers: int = 3):
        self._min_signers = min_signers
        self._multisig_info: Dict[str, Dict[str, Any]] = {}

    def register_multisig(self, address: str, signers: List[str], threshold: int):
        self._multisig_info[address.lower()] = {
            "signers": signers,
            "threshold": threshold,
            "total_signers": len(signers),
            "registered_at": time.time(),
        }

    def analyze_multisig_security(self, address: str) -> Dict[str, Any]:
        info = self._multisig_info.get(address.lower())
        if not info:
            return {"is_multisig": False, "risk_reason": "Not a multisig"}
        threshold = info["threshold"]
        total = info["total_signers"]
        ratio = threshold / total if total > 0 else 0
        is_secure = threshold >= self._min_signers and ratio >= 0.5
        return {
            "is_multisig": True,
            "threshold": threshold,
            "total_signers": total,
            "ratio": ratio,
            "is_secure": is_secure,
            "risk_reason": None if is_secure else "Weak multisig configuration",
        }

    def check_signer_overlap(self, addresses: List[str]) -> Dict[str, Any]:
        all_signers: Dict[str, Set[str]] = {}
        for addr in addresses:
            info = self._multisig_info.get(addr.lower())
            if info:
                all_signers[addr] = set(info["signers"])
        overlaps = {}
        addrs = list(all_signers.keys())
        for i in range(len(addrs)):
            for j in range(i + 1, len(addrs)):
                common = all_signers[addrs[i]] & all_signers[addrs[j]]
                if common:
                    overlaps[f"{addrs[i]}-{addrs[j]}"] = list(common)
        return {
            "has_overlap": len(overlaps) > 0,
            "overlaps": overlaps,
            "risk": "high" if overlaps else "low",
        }


class OwnershipAnalyzer:
    """Main ownership analysis module."""

    def __init__(self, config: Any = None):
        self.config = config
        self._pattern_analyzer = OwnershipPatternAnalyzer()
        self._proxy_detector = ProxyDetector()
        self._multisig_analyzer = MultiSigAnalyzer()
        self._stats = {"total_checks": 0, "issues_found": 0}

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    @property
    def pattern_analyzer(self) -> OwnershipPatternAnalyzer:
        return self._pattern_analyzer

    @property
    def proxy_detector(self) -> ProxyDetector:
        return self._proxy_detector

    async def analyze(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        self._stats["total_checks"] += 1
        ownership_result = self._pattern_analyzer.analyze(token_address)
        proxy_risk = self._proxy_detector.analyze_proxy_risk(token_address)
        combined_risk = (ownership_result["risk_score"] * 0.7 + proxy_risk * 0.3)
        alerts = ownership_result.get("alerts", [])
        if proxy_risk > 30:
            alerts.append({"type": "proxy_detected", "risk_score": proxy_risk})
        if alerts:
            self._stats["issues_found"] += len(alerts)
        return {
            "risk_score": min(100.0, combined_risk),
            "confidence": ownership_result.get("confidence", 60.0),
            "alerts": alerts,
            "ownership": ownership_result,
            "proxy_risk": proxy_risk,
            "detector": "ownership_analyzer",
        }

    def check(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        ownership_result = self._pattern_analyzer.analyze(token_address)
        proxy_risk = self._proxy_detector.analyze_proxy_risk(token_address)
        return {
            "risk_score": min(100.0, ownership_result["risk_score"] * 0.7 + proxy_risk * 0.3),
            "ownership": ownership_result,
            "proxy_risk": proxy_risk,
        }
