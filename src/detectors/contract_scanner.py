"""Smart contract scanning and analysis."""

import time
import logging
import re
import hashlib
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class BytecodeAnalysis:
    """Analysis of contract bytecode."""
    address: str
    bytecode_size: int
    has_selfdestruct: bool = False
    has_delegatecall: bool = False
    has_external_calls: bool = False
    has_assembly: bool = False
    opcode_distribution: Dict[str, int] = field(default_factory=dict)
    function_selectors: List[str] = field(default_factory=list)
    risk_indicators: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "bytecode_size": self.bytecode_size,
            "has_selfdestruct": self.has_selfdestruct,
            "has_delegatecall": self.has_delegatecall,
            "has_external_calls": self.has_external_calls,
            "risk_indicators": self.risk_indicators,
        }


@dataclass
class SourceCodeAnalysis:
    """Analysis of verified source code."""
    address: str
    is_verified: bool = False
    compiler_version: str = ""
    source_code: str = ""
    has_mint: bool = False
    has_pause: bool = False
    has_blacklist: bool = False
    has_fee_change: bool = False
    has_max_tx: bool = False
    has_proxy: bool = False
    dangerous_patterns: List[str] = field(default_factory=list)
    external_calls: List[str] = field(default_factory=list)
    hardcoded_addresses: List[str] = field(default_factory=list)
    suspicious_imports: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "is_verified": self.is_verified,
            "has_mint": self.has_mint,
            "has_pause": self.has_pause,
            "has_blacklist": self.has_blacklist,
            "has_fee_change": self.has_fee_change,
            "dangerous_patterns": self.dangerous_patterns,
        }


class BytecodeScanner:
    """Scans contract bytecode for suspicious patterns."""

    DANGEROUS_OPCODES = {"SELFDESTRUCT", "DELEGATECALL", "CALLCODE", "STATICCALL", "CREATE2"}
    SUSPICIOUS_OPCODES = {"SSTORE", "SLOAD", "CALL", "EXTCODECOPY", "EXTCODESIZE"}

    DANGEROUS_SELECTORS = {
        "0x8da5cb5b": "owner()",
        "0xf2fde38b": "transferOwnership(address)",
        "0x715018a6": "renounceOwnership()",
        "0x40c10f19": "mint(address,uint256)",
        "0xa9059cbb": "transfer(address,uint256)",
        "0x095ea7b3": "approve(address,uint256)",
        "0x23b872dd": "transferFrom(address,address,uint256)",
        "0x39509351": "increaseAllowance(address,uint256)",
        "0xa457c2d7": "decreaseAllowance(address,uint256)",
        "0x4f558e79": "approve(address,uint256)",
    }

    SUSPICIOUS_SELECTORS = {
        "0x1249c58b": "mint()",
        "0xa0712d68": "mint(uint256)",
        "0x3b69e192": "setFee(uint256,uint256)",
        "0x8b7afe2e": "setTaxFeePercent(uint256)",
        "0xc02a8812": "setSwapAndLiquifyEnabled(bool)",
        "0x313ce567": "decimals()",
    }

    def __init__(self):
        self._scanned: Dict[str, BytecodeAnalysis] = {}

    def analyze_bytecode(self, address: str, bytecode: str) -> BytecodeAnalysis:
        analysis = BytecodeAnalysis(address=address, bytecode_size=len(bytecode) // 2)
        analysis.has_selfdestruct = "ff" in bytecode.lower() and self._has_selfdestruct_pattern(bytecode)
        analysis.has_delegatecall = "f4" in bytecode.lower()
        analysis.has_external_calls = "f1" in bytecode.lower() or "f2" in bytecode.lower()
        analysis.has_assembly = analysis.has_delegatecall or analysis.has_selfdestruct
        analysis.function_selectors = self._extract_selectors(bytecode)
        analysis.opcode_distribution = self._count_opcodes(bytecode)
        if analysis.has_selfdestruct:
            analysis.risk_indicators.append("Contract contains SELFDESTRUCT")
        if analysis.has_delegatecall:
            analysis.risk_indicators.append("Contract uses DELEGATECALL")
        self._check_suspicious_selectors(analysis)
        self._scanned[address.lower()] = analysis
        return analysis

    def _has_selfdestruct_pattern(self, bytecode: str) -> bool:
        lower = bytecode.lower()
        return "ffff" in lower or "ff00" in lower or "ff" in lower

    def _extract_selectors(self, bytecode: str) -> List[str]:
        selectors = []
        lower = bytecode.lower()
        for i in range(0, min(len(lower), 2000), 2):
            if i + 8 <= len(lower):
                potential = lower[i:i + 8]
                if all(c in '0123456789abcdef' for c in potential):
                    if potential not in selectors and potential != "00000000":
                        selectors.append(potential)
        return selectors[:50]

    def _count_opcodes(self, bytecode: str) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        lower = bytecode.lower()
        for opcode_byte, name in [("f4", "DELEGATECALL"), ("ff", "SELFDESTRUCT"),
                                   ("f1", "CALL"), ("f2", "CALLCODE"), ("f5", "CREATE2")]:
            counts[name] = lower.count(opcode_byte)
        return counts

    def _check_suspicious_selectors(self, analysis: BytecodeAnalysis):
        for sel in analysis.function_selectors:
            sel_hex = f"0x{sel}"
            if sel_hex in self.SUSPICIOUS_SELECTORS:
                name = self.SUSPICIOUS_SELECTORS[sel_hex]
                analysis.risk_indicators.append(f"Suspicious function found: {name}")

    def get_analysis(self, address: str) -> Optional[BytecodeAnalysis]:
        return self._scanned.get(address.lower())


class SourceCodeAnalyzer:
    """Analyzes verified smart contract source code."""

    DANGEROUS_PATTERNS = [
        (r'\.call\.value\(', "Direct ether transfer via call.value"),
        (r'selfdestruct\s*\(', "Self-destruct function found"),
        (r'delegatecall\s*\(', "Delegatecall usage"),
        (r'assembly\s*\{', "Inline assembly block"),
        (r'_mint\s*\(.*msg\.sender', "Minting to msg.sender"),
        (r'require\s*\(.*msg\.sender\s*==\s*owner', "Owner-only restriction"),
        (r'blacklist\[.*\]\s*=\s*true', "Blacklist assignment"),
        (r'paused\s*=\s*true', "Pause functionality"),
        (r'_balances\[.*\]\s*=', "Direct balance manipulation"),
        (r'_totalSupply\s*\+=', "Total supply modification"),
    ]

    MINT_PATTERNS = [
        r'function\s+mint\s*\(',
        r'_mint\s*\(',
        r'_totalSupply\s*\+?=',
        r'TotalSupply\s*\+?=',
    ]

    PAUSE_PATTERNS = [
        r'function\s+pause\s*\(',
        r'_pause\s*\(',
        r'whenNotPaused',
        r'require\s*\(\s*!\s*_paused',
    ]

    BLACKLIST_PATTERNS = [
        r'function\s+(addTo|set|update)Blacklist',
        r'blacklist\[',
        r'isBlacklisted\[',
        r'_isExcluded\[.*\]\s*=\s*false',
    ]

    FEE_PATTERNS = [
        r'function\s+set(Fee|Tax|Swap)',
        r'(buy|sell)(Fee|Tax|Percent)\s*=',
        r'_taxFee\s*=',
        r'_liquidityFee\s*=',
    ]

    def __init__(self):
        self._analyses: Dict[str, SourceCodeAnalysis] = {}

    def analyze_source(self, address: str, source_code: str, compiler: str = "") -> SourceCodeAnalysis:
        analysis = SourceCodeAnalysis(
            address=address, is_verified=bool(source_code), compiler_version=compiler, source_code=source_code,
        )
        if not source_code:
            self._analyses[address.lower()] = analysis
            return analysis
        analysis.has_mint = self._check_patterns(source_code, self.MINT_PATTERNS)
        analysis.has_pause = self._check_patterns(source_code, self.PAUSE_PATTERNS)
        analysis.has_blacklist = self._check_patterns(source_code, self.BLACKLIST_PATTERNS)
        analysis.has_fee_change = self._check_patterns(source_code, self.FEE_PATTERNS)
        analysis.has_max_tx = bool(re.search(r'_maxTxAmount|_maxTx|maxTransaction', source_code))
        analysis.has_proxy = bool(re.search(r'upgradeable|proxy|implementation', source_code, re.IGNORECASE))
        for pattern, description in self.DANGEROUS_PATTERNS:
            if re.search(pattern, source_code):
                analysis.dangerous_patterns.append(description)
        analysis.external_calls = self._find_external_calls(source_code)
        analysis.hardcoded_addresses = self._find_hardcoded_addresses(source_code)
        self._analyses[address.lower()] = analysis
        return analysis

    def _check_patterns(self, source: str, patterns: List[str]) -> bool:
        return any(re.search(p, source) for p in patterns)

    def _find_external_calls(self, source: str) -> List[str]:
        calls = re.findall(r'(\w+)\.call\{?[^}]*\}?\([^)]*\)', source)
        calls += re.findall(r'(\w+)\.transfer\([^)]*\)', source)
        calls += re.findall(r'(\w+)\.send\([^)]*\)', source)
        return list(set(calls))

    def _find_hardcoded_addresses(self, source: str) -> List[str]:
        return list(set(re.findall(r'0x[0-9a-fA-F]{40}', source)))

    def get_analysis(self, address: str) -> Optional[SourceCodeAnalysis]:
        return self._analyses.get(address.lower())

    def calculate_risk_score(self, address: str) -> float:
        analysis = self._analyses.get(address.lower())
        if not analysis:
            return 50.0
        if not analysis.is_verified:
            return 70.0
        score = 0.0
        if analysis.has_mint:
            score += 20
        if analysis.has_pause:
            score += 15
        if analysis.has_blacklist:
            score += 20
        if analysis.has_fee_change:
            score += 10
        score += min(30, len(analysis.dangerous_patterns) * 10)
        if len(analysis.hardcoded_addresses) > 10:
            score += 5
        return min(100.0, score)


class VulnerabilityScanner:
    """Scans for known smart contract vulnerabilities."""

    KNOWN_VULNERABILITIES = [
        {
            "id": "REENTRANCY",
            "name": "Reentrancy",
            "severity": "critical",
            "pattern": r'\.call\{value.*\}.*\n.*(?:balance|Transfer|withdraw)',
            "description": "Potential reentrancy vulnerability",
        },
        {
            "id": "INTEGER_OVERFLOW",
            "name": "Integer Overflow",
            "severity": "high",
            "pattern": r'(?:SafeMath|unchecked)',
            "description": "Possible integer overflow/underflow",
        },
        {
            "id": "FRONTRUNNING",
            "name": "Frontrunning",
            "severity": "medium",
            "pattern": r'(?:tx\.origin|block\.timestamp)',
            "description": "Potential frontrunning vulnerability",
        },
        {
            "id": "ACCESS_CONTROL",
            "name": "Access Control",
            "severity": "critical",
            "pattern": r'onlyOwner|require\s*\(\s*msg\.sender',
            "description": "Access control pattern - verify proper implementation",
        },
        {
            "id": "UNINITIALIZED_PROXY",
            "name": "Uninitialized Proxy",
            "severity": "critical",
            "pattern": r'initialize\s*\(',
            "description": "Proxy pattern detected - check initialization",
        },
    ]

    def __init__(self):
        self._vulnerability_reports: Dict[str, List[Dict[str, Any]]] = {}

    def scan_vulnerabilities(self, address: str, source_code: str) -> List[Dict[str, Any]]:
        if not source_code:
            return []
        found = []
        for vuln in self.KNOWN_VULNERABILITIES:
            if re.search(vuln["pattern"], source_code, re.MULTILINE):
                found.append({
                    "id": vuln["id"],
                    "name": vuln["name"],
                    "severity": vuln["severity"],
                    "description": vuln["description"],
                })
        self._vulnerability_reports[address.lower()] = found
        return found

    def get_critical_count(self, address: str) -> int:
        vulns = self._vulnerability_reports.get(address.lower(), [])
        return sum(1 for v in vulns if v.get("severity") == "critical")

    def get_risk_score(self, address: str) -> float:
        vulns = self._vulnerability_reports.get(address.lower(), [])
        score = 0.0
        for v in vulns:
            if v["severity"] == "critical":
                score += 25
            elif v["severity"] == "high":
                score += 15
            elif v["severity"] == "medium":
                score += 10
            else:
                score += 5
        return min(100.0, score)


class ContractScanner:
    """Main contract scanning module."""

    def __init__(self, config: Any = None):
        self.config = config
        self._bytecode_scanner = BytecodeScanner()
        self._source_analyzer = SourceCodeAnalyzer()
        self._vuln_scanner = VulnerabilityScanner()
        self._stats = {"total_scans": 0, "contracts_analyzed": 0}

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    @property
    def bytecode_scanner(self) -> BytecodeScanner:
        return self._bytecode_scanner

    @property
    def source_analyzer(self) -> SourceCodeAnalyzer:
        return self._source_analyzer

    async def analyze(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        self._stats["total_scans"] += 1
        self._stats["contracts_analyzed"] += 1
        risk_score = 0.0
        alerts = []

        bytecode_analysis = self._bytecode_scanner.get_analysis(token_address)
        source_analysis = self._source_analyzer.get_analysis(token_address)

        if bytecode_analysis:
            risk_score += len(bytecode_analysis.risk_indicators) * 10
            if bytecode_analysis.has_selfdestruct:
                alerts.append({"type": "selfdestruct_found", "severity": "critical"})
            if bytecode_analysis.has_delegatecall:
                alerts.append({"type": "delegatecall_found", "severity": "high"})

        if source_analysis:
            src_risk = self._source_analyzer.calculate_risk_score(token_address)
            risk_score = (risk_score + src_risk) / 2
            if not source_analysis.is_verified:
                alerts.append({"type": "unverified_contract", "severity": "high"})
                risk_score = max(risk_score, 60)
            if source_analysis.has_mint:
                alerts.append({"type": "mint_function", "severity": "medium"})
            if source_analysis.has_blacklist:
                alerts.append({"type": "blacklist_function", "severity": "high"})
            if source_analysis.has_pause:
                alerts.append({"type": "pause_function", "severity": "high"})
            for dp in source_analysis.dangerous_patterns:
                alerts.append({"type": "dangerous_pattern", "pattern": dp, "severity": "high"})

        vuln_risk = self._vuln_scanner.get_risk_score(token_address)
        if vuln_risk > 0:
            risk_score = (risk_score + vuln_risk) / 2

        return {
            "risk_score": min(100.0, risk_score),
            "confidence": 70.0,
            "alerts": alerts,
            "bytecode_analysis": bytecode_analysis.to_dict() if bytecode_analysis else None,
            "source_analysis": source_analysis.to_dict() if source_analysis else None,
            "detector": "contract_scanner",
        }
