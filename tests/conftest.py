"""Shared test fixtures for RugPullDetector tests."""

import time
import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.core.config import Config, ChainConfig, DetectorConfig, AlertConfig, APIConfig, ChainId, AlertLevel, ScanMode
from src.core.models import (
    TokenInfo, LiquidityPool, Holder, Transaction, ContractAnalysis, Alert, ScanResult,
    SocialSignal, WhaleActivity, PatternMatch, TokenMetrics, RiskLevel, TransactionType, AlertType,
    TokenStandard, ContractFunction,
)
from src.core.scanner import TokenScanner, ScanCache, ScanQueue, DetectorRegistry, ResultAggregator
from src.detectors.liquidity_monitor import (
    LiquidityMonitor, LiquidityEvent, LiquiditySnapshot, LiquidityChangeDetector,
    LockAnalyzer, PriceImpactCalculator,
)
from src.detectors.ownership_analyzer import (
    OwnershipAnalyzer, OwnershipRecord, OwnershipPatternAnalyzer, ProxyDetector,
    MultiSigAnalyzer, AdminRole,
)
from src.detectors.honeypot_checker import (
    HoneypotChecker, HoneypotTestResult, TaxInfo, TaxDetector, SellBlockDetector, GasAnalyzer,
)
from src.detectors.whale_tracker import (
    WhaleTracker, WhaleWallet, WhaleTransfer, ClusterDetector, DumpDetector,
)
from src.detectors.contract_scanner import (
    ContractScanner, BytecodeScanner, SourceCodeAnalyzer, VulnerabilityScanner,
    BytecodeAnalysis, SourceCodeAnalysis,
)
from src.detectors.social_sentiment import (
    SocialSentimentAnalyzer, SocialPost, KeywordDetector, AccountAnalyzer, TrendAnalyzer,
)
from src.agents.risk_scorer import RiskScorer, RiskFactor, RiskProfile, RiskWeightOptimizer
from src.agents.alert_agent import AlertAgent, AlertRule, AlertNotification, AlertDeduplicator, RateLimiter, AlertFormatter
from src.agents.pattern_detector import PatternDetector, PatternLibrary, IndicatorMatcher, HistoricalPatternAnalyzer, RugPullPattern
from src.agents.chain_monitor import ChainMonitor, ChainStatus, ChainEvent, ChainHealthMonitor, EventAggregator, CrossChainAnalyzer


@pytest.fixture
def config():
    return Config()


@pytest.fixture
def detector_config():
    return DetectorConfig()


@pytest.fixture
def alert_config():
    return AlertConfig()


@pytest.fixture
def api_config():
    return APIConfig()


@pytest.fixture
def scanner(config):
    return TokenScanner(config)


@pytest.fixture
def scan_cache():
    return ScanCache(ttl_seconds=60, max_size=100)


@pytest.fixture
def scan_queue():
    return ScanQueue(max_size=50)


@pytest.fixture
def registry():
    return DetectorRegistry()


@pytest.fixture
def aggregator():
    return ResultAggregator()


@pytest.fixture
def liquidity_monitor():
    return LiquidityMonitor()


@pytest.fixture
def ownership_analyzer():
    return OwnershipAnalyzer()


@pytest.fixture
def honeypot_checker():
    return HoneypotChecker()


@pytest.fixture
def whale_tracker():
    return WhaleTracker()


@pytest.fixture
def contract_scanner():
    return ContractScanner()


@pytest.fixture
def social_sentiment():
    return SocialSentimentAnalyzer()


@pytest.fixture
def risk_scorer():
    return RiskScorer()


@pytest.fixture
def alert_agent():
    return AlertAgent()


@pytest.fixture
def pattern_detector():
    return PatternDetector()


@pytest.fixture
def chain_monitor():
    return ChainMonitor()


@pytest.fixture
def tax_detector():
    return TaxDetector()


@pytest.fixture
def sell_block_detector():
    return SellBlockDetector()


@pytest.fixture
def gas_analyzer():
    return GasAnalyzer()


@pytest.fixture
def lock_analyzer():
    return LockAnalyzer()


@pytest.fixture
def price_impact_calculator():
    return PriceImpactCalculator()


@pytest.fixture
def ownership_pattern_analyzer():
    return OwnershipPatternAnalyzer()


@pytest.fixture
def proxy_detector():
    return ProxyDetector()


@pytest.fixture
def multisig_analyzer():
    return MultiSigAnalyzer()


@pytest.fixture
def bytecode_scanner():
    return BytecodeScanner()


@pytest.fixture
def source_analyzer():
    return SourceCodeAnalyzer()


@pytest.fixture
def vuln_scanner():
    return VulnerabilityScanner()


@pytest.fixture
def cluster_detector():
    return ClusterDetector()


@pytest.fixture
def dump_detector():
    return DumpDetector()


@pytest.fixture
def keyword_detector():
    return KeywordDetector()


@pytest.fixture
def account_analyzer():
    return AccountAnalyzer()


@pytest.fixture
def trend_analyzer():
    return TrendAnalyzer()


@pytest.fixture
def pattern_library():
    return PatternLibrary()


@pytest.fixture
def indicator_matcher():
    return IndicatorMatcher()


@pytest.fixture
def historical_analyzer():
    return HistoricalPatternAnalyzer()


@pytest.fixture
def health_monitor():
    return ChainHealthMonitor()


@pytest.fixture
def event_aggregator():
    return EventAggregator()


@pytest.fixture
def cross_chain_analyzer():
    return CrossChainAnalyzer()


@pytest.fixture
def liquidity_change_detector():
    return LiquidityChangeDetector()


@pytest.fixture
def sample_token_info():
    return TokenInfo(
        address="0x1234567890abcdef1234567890abcdef12345678",
        name="TestToken", symbol="TT", decimals=18,
        total_supply=1000000000000000000000000, chain_id=1,
    )


@pytest.fixture
def sample_alert():
    return Alert(
        alert_type=AlertType.LIQUIDITY_REMOVED, risk_level=RiskLevel.HIGH,
        token_address="0x1234567890abcdef1234567890abcdef12345678", chain_id=1,
        title="Test Alert", description="Test description",
    )


@pytest.fixture
def sample_holder():
    return Holder(
        address="0xabcdef1234567890abcdef1234567890abcdef12",
        balance=1000000000000000000000, balance_usd=50000.0,
        percentage=10.0,
    )
