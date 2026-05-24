"""Data models for RugPullDetector."""

import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any
from enum import Enum


class RiskLevel(str, Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TokenStandard(str, Enum):
    ERC20 = "erc20"
    ERC721 = "erc721"
    ERC1155 = "erc1155"
    BEP20 = "bep20"
    UNKNOWN = "unknown"


class TransactionType(str, Enum):
    BUY = "buy"
    SELL = "sell"
    TRANSFER = "transfer"
    APPROVE = "approve"
    ADD_LIQUIDITY = "add_liquidity"
    REMOVE_LIQUIDITY = "remove_liquidity"
    MINT = "mint"
    BURN = "burn"
    OWNERSHIP_TRANSFER = "ownership_transfer"
    CONTRACT_DEPLOY = "contract_deploy"
    PAUSE = "pause"
    UNPAUSE = "unpause"
    BLACKLIST = "blacklist"
    WHITELIST = "whitelist"


class AlertType(str, Enum):
    LIQUIDITY_REMOVED = "liquidity_removed"
    OWNERSHIP_TRANSFERRED = "ownership_transferred"
    HONEYPOT_DETECTED = "honeypot_detected"
    WHALE_DUMP = "whale_dump"
    SUSPICIOUS_CONTRACT = "suspicious_contract"
    HIGH_TAX = "high_tax"
    SOCIAL_SCAM_SIGNAL = "social_scam_signal"
    PATTERN_MATCH = "pattern_match"
    RUG_PULL_IN_PROGRESS = "rug_pull_in_progress"
    LOW_LIQUIDITY = "low_liquidity"
    COORDINATED_SELL = "coordinated_sell"
    MINT_FUNCTION_CALLED = "mint_function_called"
    BLACKLIST_FUNCTION_CALLED = "blacklist_function_called"
    PAUSE_FUNCTION_CALLED = "pause_function_called"


@dataclass
class TokenInfo:
    """Basic token information."""
    address: str
    name: str
    symbol: str
    decimals: int
    total_supply: int
    chain_id: int
    standard: TokenStandard = TokenStandard.ERC20
    deployer: str = ""
    deploy_timestamp: int = 0
    is_verified: bool = False
    has_proxy: bool = False
    contract_age_hours: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "name": self.name,
            "symbol": self.symbol,
            "decimals": self.decimals,
            "total_supply": self.total_supply,
            "chain_id": self.chain_id,
            "standard": self.standard.value,
            "deployer": self.deployer,
            "deploy_timestamp": self.deploy_timestamp,
            "is_verified": self.is_verified,
            "has_proxy": self.has_proxy,
            "contract_age_hours": self.contract_age_hours,
        }


@dataclass
class LiquidityPool:
    """Liquidity pool information."""
    pair_address: str
    token0: str
    token1: str
    reserve0: float
    reserve1: float
    total_liquidity_usd: float
    fee_tier: float = 0.3
    is_locked: bool = False
    lock_duration_hours: float = 0.0
    lock_platform: str = ""
    last_updated: float = field(default_factory=time.time)

    @property
    def liquidity_ratio(self) -> float:
        if self.reserve0 == 0 or self.reserve1 == 0:
            return 0.0
        return min(self.reserve0, self.reserve1) / max(self.reserve0, self.reserve1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pair_address": self.pair_address,
            "token0": self.token0,
            "token1": self.token1,
            "reserve0": self.reserve0,
            "reserve1": self.reserve1,
            "total_liquidity_usd": self.total_liquidity_usd,
            "fee_tier": self.fee_tier,
            "is_locked": self.is_locked,
            "lock_duration_hours": self.lock_duration_hours,
            "lock_platform": self.lock_platform,
        }


@dataclass
class Holder:
    """Token holder information."""
    address: str
    balance: int
    balance_usd: float
    percentage: float
    is_contract: bool = False
    is_exchange: bool = False
    is_locked: bool = False
    last_activity: float = field(default_factory=time.time)
    transaction_count: int = 0
    first_seen: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "balance": self.balance,
            "balance_usd": self.balance_usd,
            "percentage": self.percentage,
            "is_contract": self.is_contract,
            "is_exchange": self.is_exchange,
            "is_locked": self.is_locked,
            "transaction_count": self.transaction_count,
        }


@dataclass
class Transaction:
    """Blockchain transaction record."""
    tx_hash: str
    from_address: str
    to_address: str
    value: float
    value_usd: float
    timestamp: int
    chain_id: int
    tx_type: TransactionType = TransactionType.TRANSFER
    token_address: str = ""
    gas_used: int = 0
    gas_price: int = 0
    method_id: str = ""
    status: bool = True
    block_number: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tx_hash": self.tx_hash,
            "from": self.from_address,
            "to": self.to_address,
            "value": self.value,
            "value_usd": self.value_usd,
            "timestamp": self.timestamp,
            "chain_id": self.chain_id,
            "tx_type": self.tx_type.value,
            "token_address": self.token_address,
            "gas_used": self.gas_used,
            "status": self.status,
        }


@dataclass
class ContractFunction:
    """Smart contract function info."""
    name: str
    signature: str
    is_suspicious: bool = False
    risk_reason: str = ""
    inputs: List[Dict[str, str]] = field(default_factory=list)
    outputs: List[Dict[str, str]] = field(default_factory=list)
    mutability: str = "nonpayable"
    is_proxy: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "signature": self.signature,
            "is_suspicious": self.is_suspicious,
            "risk_reason": self.risk_reason,
            "mutability": self.mutability,
        }


@dataclass
class ContractAnalysis:
    """Result of smart contract analysis."""
    address: str
    chain_id: int
    functions: List[ContractFunction] = field(default_factory=list)
    suspicious_patterns: List[str] = field(default_factory=list)
    has_mint_function: bool = False
    has_pause_function: bool = False
    has_blacklist_function: bool = False
    has_proxy: bool = False
    has_selfdestruct: bool = False
    owner_can_withdraw: bool = False
    hidden_fees: bool = False
    max_tx_limit: float = 0.0
    buy_tax: float = 0.0
    sell_tax: float = 0.0
    is_honeypot: bool = False
    source_verified: bool = False
    compiler_version: str = ""
    optimization_enabled: bool = False
    risk_score: float = 0.0
    analysis_timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "chain_id": self.chain_id,
            "suspicious_patterns": self.suspicious_patterns,
            "has_mint_function": self.has_mint_function,
            "has_pause_function": self.has_pause_function,
            "has_blacklist_function": self.has_blacklist_function,
            "has_proxy": self.has_proxy,
            "has_selfdestruct": self.has_selfdestruct,
            "owner_can_withdraw": self.owner_can_withdraw,
            "hidden_fees": self.hidden_fees,
            "buy_tax": self.buy_tax,
            "sell_tax": self.sell_tax,
            "is_honeypot": self.is_honeypot,
            "source_verified": self.source_verified,
            "risk_score": self.risk_score,
        }


@dataclass
class Alert:
    """Security alert."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    alert_type: AlertType = AlertType.SUSPICIOUS_CONTRACT
    risk_level: RiskLevel = RiskLevel.MEDIUM
    token_address: str = ""
    chain_id: int = 1
    title: str = ""
    description: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    acknowledged: bool = False
    source_detector: str = ""
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "alert_type": self.alert_type.value,
            "risk_level": self.risk_level.value,
            "token_address": self.token_address,
            "chain_id": self.chain_id,
            "title": self.title,
            "description": self.description,
            "details": self.details,
            "timestamp": self.timestamp,
            "acknowledged": self.acknowledged,
            "source_detector": self.source_detector,
            "confidence": self.confidence,
        }


@dataclass
class ScanResult:
    """Result of a complete token scan."""
    token_address: str
    chain_id: int
    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.time)
    risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.SAFE
    alerts: List[Alert] = field(default_factory=list)
    token_info: Optional[TokenInfo] = None
    liquidity_pools: List[LiquidityPool] = field(default_factory=list)
    holders: List[Holder] = field(default_factory=list)
    contract_analysis: Optional[ContractAnalysis] = None
    recent_transactions: List[Transaction] = field(default_factory=list)
    detector_results: Dict[str, Any] = field(default_factory=dict)
    scan_duration_ms: float = 0.0
    errors: List[str] = field(default_factory=list)

    def add_alert(self, alert: Alert):
        self.alerts.append(alert)
        if alert.risk_level == RiskLevel.CRITICAL and self.risk_level != RiskLevel.CRITICAL:
            self.risk_level = RiskLevel.CRITICAL
        elif alert.risk_level == RiskLevel.HIGH and self.risk_level not in (RiskLevel.CRITICAL,):
            self.risk_level = RiskLevel.HIGH

    def get_alerts_by_level(self, level: RiskLevel) -> List[Alert]:
        return [a for a in self.alerts if a.risk_level == level]

    def has_critical_alerts(self) -> bool:
        return any(a.risk_level == RiskLevel.CRITICAL for a in self.alerts)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token_address": self.token_address,
            "chain_id": self.chain_id,
            "scan_id": self.scan_id,
            "timestamp": self.timestamp,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "alerts": [a.to_dict() for a in self.alerts],
            "alert_count": len(self.alerts),
            "scan_duration_ms": self.scan_duration_ms,
            "errors": self.errors,
        }


@dataclass
class SocialSignal:
    """Social media signal."""
    platform: str
    source: str
    content: str
    timestamp: float = field(default_factory=time.time)
    sentiment_score: float = 0.0
    is_suspicious: bool = False
    keywords_matched: List[str] = field(default_factory=list)
    follower_count: int = 0
    engagement_count: int = 0
    account_age_days: int = 0
    is_verified_account: bool = False
    token_mentions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform": self.platform,
            "source": self.source,
            "content": self.content[:200],
            "timestamp": self.timestamp,
            "sentiment_score": self.sentiment_score,
            "is_suspicious": self.is_suspicious,
            "keywords_matched": self.keywords_matched,
            "follower_count": self.follower_count,
        }


@dataclass
class WhaleActivity:
    """Whale wallet activity."""
    address: str
    token_address: str
    action: str
    amount: float
    amount_usd: float
    percentage_of_supply: float
    timestamp: float = field(default_factory=time.time)
    tx_hash: str = ""
    chain_id: int = 1
    is_coordinated: bool = False
    related_wallets: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "token_address": self.token_address,
            "action": self.action,
            "amount": self.amount,
            "amount_usd": self.amount_usd,
            "percentage_of_supply": self.percentage_of_supply,
            "timestamp": self.timestamp,
            "is_coordinated": self.is_coordinated,
        }


@dataclass
class PatternMatch:
    """Detected pattern match."""
    pattern_name: str
    pattern_description: str
    confidence: float
    evidence: List[str] = field(default_factory=list)
    risk_contribution: float = 0.0
    historical_matches: int = 0
    known_rug_pulls: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern_name": self.pattern_name,
            "pattern_description": self.pattern_description,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "risk_contribution": self.risk_contribution,
        }


@dataclass
class TokenMetrics:
    """Aggregated token metrics."""
    token_address: str
    chain_id: int
    price_usd: float = 0.0
    price_change_1h: float = 0.0
    price_change_24h: float = 0.0
    volume_24h: float = 0.0
    market_cap: float = 0.0
    holders_count: int = 0
    liquidity_usd: float = 0.0
    transactions_24h: int = 0
    unique_buyers_24h: int = 0
    unique_sellers_24h: int = 0
    buy_sell_ratio: float = 1.0
    average_transaction_size: float = 0.0
    last_updated: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token_address": self.token_address,
            "chain_id": self.chain_id,
            "price_usd": self.price_usd,
            "price_change_1h": self.price_change_1h,
            "price_change_24h": self.price_change_24h,
            "volume_24h": self.volume_24h,
            "market_cap": self.market_cap,
            "holders_count": self.holders_count,
            "liquidity_usd": self.liquidity_usd,
            "transactions_24h": self.transactions_24h,
            "buy_sell_ratio": self.buy_sell_ratio,
        }
