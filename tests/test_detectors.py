"""Tests for RugPullDetector — matched to actual API."""
import pytest, sys
sys.path.insert(0, ".")
from src.core.config import Config
from src.core.models import (
    RiskLevel, TokenStandard, TransactionType, AlertType,
    TokenInfo, LiquidityPool, Holder, Transaction, ContractFunction,
    ContractAnalysis, Alert, ScanResult, SocialSignal, WhaleActivity,
    PatternMatch, TokenMetrics,
)
from src.detectors.liquidity_monitor import LiquidityMonitor
from src.detectors.ownership_analyzer import OwnershipAnalyzer
from src.detectors.honeypot_checker import HoneypotChecker
from src.detectors.whale_tracker import WhaleTracker
from src.detectors.contract_scanner import ContractScanner
from src.detectors.social_sentiment import SocialSentimentAnalyzer
from src.agents.risk_scorer import RiskScorer
from src.agents.alert_agent import AlertAgent
from src.agents.pattern_detector import PatternDetector, PatternLibrary
from src.agents.chain_monitor import ChainMonitor

class TestConfig:
    def test_create(self): assert Config() is not None

class TestEnums:
    def test_risk_level(self): assert RiskLevel.SAFE.value == "safe"
    def test_token_std(self): assert TokenStandard.ERC20.value == "erc20"
    def test_tx_type(self): assert TransactionType.TRANSFER.value == "transfer"
    def test_alert_type(self): assert AlertType.HONEYPOT_DETECTED.value == "honeypot_detected"

class TestDataclasses:
    def test_token_info(self):
        t = TokenInfo(address="0xabc", name="T", symbol="T", decimals=18, total_supply=1e18, chain_id=1)
        assert t.address == "0xabc" and t.chain_id == 1
    def test_liquidity_pool(self):
        lp = LiquidityPool(pair_address="0xp", token0="0xa", token1="0xb", reserve0=100, reserve1=200, total_liquidity_usd=50000)
        assert lp.pair_address == "0xp"
    def test_holder(self):
        h = Holder(address="0xh", balance=1000, balance_usd=5000, percentage=5.0)
        assert h.balance == 1000
    def test_transaction(self):
        tx = Transaction(tx_hash="0xtx", from_address="0xa", to_address="0xb", value=1.5, value_usd=3.0, timestamp=1000, chain_id=1)
        assert tx.tx_hash == "0xtx"
    def test_contract_function(self):
        cf = ContractFunction(name="transfer", signature="transfer(address,uint256)")
        assert cf.name == "transfer"
    def test_contract_analysis(self):
        ca = ContractAnalysis(address="0xabc", chain_id=1, risk_score=20)
        assert ca.risk_score == 20
    def test_alert(self):
        a = Alert(alert_type=AlertType.HONEYPOT_DETECTED, risk_level=RiskLevel.HIGH, token_address="0x", title="test")
        assert a.alert_type == AlertType.HONEYPOT_DETECTED
    def test_scan_result(self):
        sr = ScanResult(token_address="0x", chain_id=1, risk_score=30, risk_level=RiskLevel.LOW)
        assert sr.risk_score == 30
    def test_social_signal(self):
        ss = SocialSignal(platform="twitter", source="feed", content="test post")
        assert ss.platform == "twitter"
    def test_whale_activity(self):
        wa = WhaleActivity(address="0xw", token_address="0xt", action="buy", amount=100, amount_usd=250000, percentage_of_supply=1.5)
        assert wa.amount_usd == 250000
    def test_pattern_match(self):
        pm = PatternMatch(pattern_name="rug", pattern_description="rug pull pattern", confidence=0.9)
        assert pm.confidence == 0.9
    def test_token_metrics(self):
        tm = TokenMetrics(token_address="0xt", chain_id=1, price_usd=1.5, market_cap=1e6)
        assert tm.price_usd == 1.5

class TestDetectors:
    def test_liquidity(self): assert LiquidityMonitor() is not None
    def test_ownership(self): assert OwnershipAnalyzer() is not None
    def test_honeypot(self): assert HoneypotChecker() is not None
    def test_whale(self): assert WhaleTracker() is not None
    def test_contract(self): assert ContractScanner() is not None
    def test_social(self): assert SocialSentimentAnalyzer() is not None

class TestAgents:
    def test_risk_scorer(self): assert RiskScorer() is not None
    def test_alert_agent(self): assert AlertAgent() is not None
    def test_pattern_detector(self):
        pd = PatternDetector()
        lib = pd._library
        assert lib.count >= 0
        assert isinstance(lib.get_all_patterns(), list)
    def test_chain_monitor(self):
        cm = ChainMonitor()
        cm.register_chain(1, "ethereum")
        assert isinstance(cm.get_all_chain_statuses(), dict)
        assert isinstance(cm.get_healthy_chains(), list)

class TestIntegration:
    def test_all_detectors(self):
        assert all(x is not None for x in [LiquidityMonitor(), OwnershipAnalyzer(), HoneypotChecker(), WhaleTracker(), ContractScanner(), SocialSentimentAnalyzer()])
    def test_all_agents(self):
        cm = ChainMonitor(); cm.register_chain(1, "eth")
        pd = PatternDetector()
        assert pd._library.count >= 0 and isinstance(cm.get_all_chain_statuses(), dict)
