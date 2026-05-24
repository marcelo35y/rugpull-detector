"""Configuration management for RugPullDetector."""

import os
import json
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any
from enum import Enum
from pathlib import Path


logger = logging.getLogger(__name__)


class ChainId(int, Enum):
    ETHEREUM = 1
    GOERLI = 5
    POLYGON = 137
    BSC = 56
    ARBITRUM = 42161
    OPTIMISM = 10
    AVALANCHE = 43114
    FANTOM = 250


class AlertLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScanMode(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"
    AGGRESSIVE = "aggressive"


@dataclass
class ChainConfig:
    """Configuration for a specific blockchain."""
    chain_id: int
    name: str
    rpc_url: str
    explorer_url: str
    explorer_api_key: str = ""
    block_time_seconds: float = 12.0
    confirmation_blocks: int = 3
    native_token: str = "ETH"
    weth_address: str = ""
    router_address: str = ""
    factory_address: str = ""

    def get_rpc_url(self) -> str:
        return self.rpc_url

    def get_explorer_api_url(self) -> str:
        return f"{self.explorer_url}/api"


@dataclass
class DetectorConfig:
    """Configuration for detection modules."""
    enabled: bool = True
    scan_interval_seconds: int = 60
    timeout_seconds: int = 30
    max_retries: int = 3
    retry_delay_seconds: float = 1.0
    alert_threshold: float = 0.7
    min_liquidity_usd: float = 1000.0
    max_tax_rate: float = 10.0
    whale_threshold_percent: float = 5.0
    large_transfer_threshold_usd: float = 50000.0
    social_check_enabled: bool = True
    honeypot_check_enabled: bool = True
    ownership_check_enabled: bool = True


@dataclass
class AlertConfig:
    """Configuration for alerting."""
    enabled: bool = True
    webhook_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    discord_webhook_url: str = ""
    email_smtp_host: str = ""
    email_smtp_port: int = 587
    email_username: str = ""
    email_password: str = ""
    email_recipients: List[str] = field(default_factory=list)
    min_alert_level: AlertLevel = AlertLevel.MEDIUM
    cooldown_seconds: int = 300
    max_alerts_per_hour: int = 20
    aggregate_window_seconds: int = 60


@dataclass
class APIConfig:
    """Configuration for the REST API."""
    host: str = "0.0.0.0"
    port: int = 8080
    debug: bool = False
    cors_origins: List[str] = field(default_factory=lambda: ["*"])
    api_key: str = ""
    rate_limit_per_minute: int = 60
    max_scan_queue_size: int = 100
    worker_count: int = 4
    request_timeout: int = 30


@dataclass
class DatabaseConfig:
    """Configuration for database storage."""
    url: str = "sqlite:///rugpull.db"
    pool_size: int = 5
    max_overflow: int = 10
    echo: bool = False
    cache_enabled: bool = True
    cache_ttl_seconds: int = 300


class Config:
    """Main configuration manager for RugPullDetector."""

    def __init__(self, config_path: Optional[str] = None):
        self._chains: Dict[int, ChainConfig] = {}
        self._detector = DetectorConfig()
        self._alert = AlertConfig()
        self._api = APIConfig()
        self._database = DatabaseConfig()
        self._custom: Dict[str, Any] = {}
        self._scan_mode = ScanMode.ACTIVE
        self._whitelist: List[str] = []
        self._blacklist: List[str] = []
        self._monitored_tokens: List[str] = []
        self._setup_default_chains()
        if config_path and os.path.exists(config_path):
            self._load_from_file(config_path)
        self._load_env_overrides()

    def _setup_default_chains(self):
        self._chains[ChainId.ETHEREUM] = ChainConfig(
            chain_id=ChainId.ETHEREUM,
            name="Ethereum",
            rpc_url=os.getenv("ETH_RPC_URL", "https://eth-mainnet.g.alchemy.com/v2/demo"),
            explorer_url="https://api.etherscan.io",
            explorer_api_key=os.getenv("ETHERSCAN_API_KEY", ""),
            block_time_seconds=12.0,
            confirmation_blocks=3,
            native_token="ETH",
            weth_address="0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
            router_address="0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D",
            factory_address="0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f",
        )
        self._chains[ChainId.BSC] = ChainConfig(
            chain_id=ChainId.BSC,
            name="BNB Chain",
            rpc_url=os.getenv("BSC_RPC_URL", "https://bsc-dataseed.binance.org"),
            explorer_url="https://api.bscscan.com",
            explorer_api_key=os.getenv("BSCSCAN_API_KEY", ""),
            block_time_seconds=3.0,
            confirmation_blocks=5,
            native_token="BNB",
            weth_address="0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c",
            router_address="0x10ED43C718714eb63d5aA57B78B54704E256024E",
            factory_address="0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73",
        )
        self._chains[ChainId.POLYGON] = ChainConfig(
            chain_id=ChainId.POLYGON,
            name="Polygon",
            rpc_url=os.getenv("POLYGON_RPC_URL", "https://polygon-rpc.com"),
            explorer_url="https://api.polygonscan.com",
            explorer_api_key=os.getenv("POLYGONSCAN_API_KEY", ""),
            block_time_seconds=2.0,
            confirmation_blocks=10,
            native_token="MATIC",
            weth_address="0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270",
            router_address="0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff",
            factory_address="0x5757371414417b8C6CAad45bAeF941aBc7d3Ab32",
        )

    def _load_from_file(self, config_path: str):
        try:
            with open(config_path, "r") as f:
                data = json.load(f)
            if "detector" in data:
                for key, value in data["detector"].items():
                    if hasattr(self._detector, key):
                        setattr(self._detector, key, value)
            if "alert" in data:
                for key, value in data["alert"].items():
                    if hasattr(self._alert, key):
                        setattr(self._alert, key, value)
            if "api" in data:
                for key, value in data["api"].items():
                    if hasattr(self._api, key):
                        setattr(self._api, key, value)
            if "custom" in data:
                self._custom.update(data["custom"])
        except (json.JSONDecodeError, IOError) as e:
            logger.warning(f"Failed to load config from {config_path}: {e}")

    def _load_env_overrides(self):
        if env_api_key := os.getenv("RUGPULL_API_KEY"):
            self._api.api_key = env_api_key
        if env_webhook := os.getenv("RUGPULL_WEBHOOK_URL"):
            self._alert.webhook_url = env_webhook
        if env_mode := os.getenv("RUGPULL_SCAN_MODE"):
            try:
                self._scan_mode = ScanMode(env_mode)
            except ValueError:
                pass

    @property
    def chains(self) -> Dict[int, ChainConfig]:
        return self._chains

    @property
    def detector(self) -> DetectorConfig:
        return self._detector

    @property
    def alert(self) -> AlertConfig:
        return self._alert

    @property
    def api(self) -> APIConfig:
        return self._api

    @property
    def database(self) -> DatabaseConfig:
        return self._database

    @property
    def scan_mode(self) -> ScanMode:
        return self._scan_mode

    @property
    def whitelist(self) -> List[str]:
        return self._whitelist

    @property
    def blacklist(self) -> List[str]:
        return self._blacklist

    @property
    def monitored_tokens(self) -> List[str]:
        return self._monitored_tokens

    def get_chain(self, chain_id: int) -> Optional[ChainConfig]:
        return self._chains.get(chain_id)

    def add_chain(self, chain_config: ChainConfig):
        self._chains[chain_config.chain_id] = chain_config

    def add_to_whitelist(self, address: str):
        normalized = address.lower()
        if normalized not in self._whitelist:
            self._whitelist.append(normalized)

    def add_to_blacklist(self, address: str):
        normalized = address.lower()
        if normalized not in self._blacklist:
            self._blacklist.append(normalized)

    def add_monitored_token(self, address: str):
        normalized = address.lower()
        if normalized not in self._monitored_tokens:
            self._monitored_tokens.append(normalized)

    def remove_monitored_token(self, address: str):
        normalized = address.lower()
        if normalized in self._monitored_tokens:
            self._monitored_tokens.remove(normalized)

    def is_whitelisted(self, address: str) -> bool:
        return address.lower() in self._whitelist

    def is_blacklisted(self, address: str) -> bool:
        return address.lower() in self._blacklist

    def get_custom(self, key: str, default: Any = None) -> Any:
        return self._custom.get(key, default)

    def set_custom(self, key: str, value: Any):
        self._custom[key] = value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_mode": self._scan_mode.value,
            "detector": {
                "enabled": self._detector.enabled,
                "scan_interval_seconds": self._detector.scan_interval_seconds,
                "timeout_seconds": self._detector.timeout_seconds,
                "max_retries": self._detector.max_retries,
                "alert_threshold": self._detector.alert_threshold,
                "min_liquidity_usd": self._detector.min_liquidity_usd,
                "max_tax_rate": self._detector.max_tax_rate,
                "whale_threshold_percent": self._detector.whale_threshold_percent,
            },
            "alert": {
                "enabled": self._alert.enabled,
                "min_alert_level": self._alert.min_alert_level.value,
                "cooldown_seconds": self._alert.cooldown_seconds,
                "max_alerts_per_hour": self._alert.max_alerts_per_hour,
            },
            "api": {
                "host": self._api.host,
                "port": self._api.port,
                "debug": self._api.debug,
                "rate_limit_per_minute": self._api.rate_limit_per_minute,
            },
            "chains": {
                cid: {"name": c.name, "rpc_url": c.rpc_url}
                for cid, c in self._chains.items()
            },
            "monitored_tokens": self._monitored_tokens,
            "whitelist": self._whitelist,
            "blacklist": self._blacklist,
            "custom": self._custom,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Config":
        config = cls()
        if "scan_mode" in data:
            config._scan_mode = ScanMode(data["scan_mode"])
        if "detector" in data:
            for k, v in data["detector"].items():
                if hasattr(config._detector, k):
                    setattr(config._detector, k, v)
        if "alert" in data:
            for k, v in data["alert"].items():
                if hasattr(config._alert, k):
                    setattr(config._alert, k, v)
        if "custom" in data:
            config._custom.update(data["custom"])
        return config

    def validate(self) -> List[str]:
        errors = []
        if self._detector.scan_interval_seconds < 10:
            errors.append("scan_interval_seconds must be >= 10")
        if self._detector.max_tax_rate > 100:
            errors.append("max_tax_rate cannot exceed 100%")
        if self._detector.whale_threshold_percent > 100:
            errors.append("whale_threshold_percent cannot exceed 100%")
        if self._alert.max_alerts_per_hour < 1:
            errors.append("max_alerts_per_hour must be >= 1")
        if self._api.port < 1 or self._api.port > 65535:
            errors.append("API port must be between 1 and 65535")
        return errors
