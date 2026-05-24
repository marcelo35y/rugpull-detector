"""Alert agent for managing and dispatching alerts."""

import time
import logging
import json
import hashlib
from typing import Dict, List, Optional, Any, Callable, Awaitable
from dataclasses import dataclass, field
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class AlertRule:
    """Rule for triggering alerts."""
    name: str
    condition: str
    threshold: float
    alert_level: str
    enabled: bool = True
    cooldown_seconds: int = 300
    description: str = ""
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "condition": self.condition,
            "threshold": self.threshold,
            "alert_level": self.alert_level,
            "enabled": self.enabled,
            "cooldown_seconds": self.cooldown_seconds,
        }


@dataclass
class AlertNotification:
    """Notification to be sent."""
    id: str
    alert_type: str
    level: str
    title: str
    message: str
    token_address: str
    chain_id: int
    timestamp: float
    details: Dict[str, Any] = field(default_factory=dict)
    channels: List[str] = field(default_factory=list)
    sent: bool = False
    send_attempts: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "alert_type": self.alert_type,
            "level": self.level,
            "title": self.title,
            "message": self.message,
            "token_address": self.token_address,
            "sent": self.sent,
        }


class AlertDeduplicator:
    """Deduplicates similar alerts."""

    def __init__(self, window_seconds: int = 300):
        self._window = window_seconds
        self._recent_alerts: Dict[str, float] = {}

    def is_duplicate(self, alert_key: str) -> bool:
        now = time.time()
        self._cleanup(now)
        if alert_key in self._recent_alerts:
            return True
        self._recent_alerts[alert_key] = now
        return False

    def _cleanup(self, now: float):
        expired = [k for k, v in self._recent_alerts.items() if now - v > self._window]
        for k in expired:
            del self._recent_alerts[k]

    def get_key(self, alert_type: str, token_address: str, details_hash: str = "") -> str:
        raw = f"{alert_type}:{token_address}:{details_hash}"
        return hashlib.md5(raw.encode()).hexdigest()

    @property
    def recent_count(self) -> int:
        return len(self._recent_alerts)


class RateLimiter:
    """Rate limits alert notifications."""

    def __init__(self, max_per_hour: int = 20, max_per_minute: int = 5):
        self._max_per_hour = max_per_hour
        self._max_per_minute = max_per_minute
        self._hourly_counts: Dict[str, List[float]] = defaultdict(list)
        self._minutely_counts: Dict[str, List[float]] = defaultdict(list)

    def can_send(self, channel: str) -> bool:
        now = time.time()
        self._hourly_counts[channel] = [t for t in self._hourly_counts[channel] if now - t < 3600]
        self._minutely_counts[channel] = [t for t in self._minutely_counts[channel] if now - t < 60]
        return (
            len(self._hourly_counts[channel]) < self._max_per_hour
            and len(self._minutely_counts[channel]) < self._max_per_minute
        )

    def record_send(self, channel: str):
        now = time.time()
        self._hourly_counts[channel].append(now)
        self._minutely_counts[channel].append(now)

    def get_remaining(self, channel: str) -> Dict[str, int]:
        now = time.time()
        hourly_used = sum(1 for t in self._hourly_counts.get(channel, []) if now - t < 3600)
        minutely_used = sum(1 for t in self._minutely_counts.get(channel, []) if now - t < 60)
        return {
            "hourly_remaining": max(0, self._max_per_hour - hourly_used),
            "minutely_remaining": max(0, self._max_per_minute - minutely_used),
        }


class AlertFormatter:
    """Formats alerts for different channels."""

    LEVEL_EMOJI = {"critical": "🚨", "high": "⚠️", "medium": "🔶", "low": "ℹ️", "safe": "✅"}

    LEVEL_COLORS = {"critical": "#FF0000", "high": "#FF6600", "medium": "#FFCC00", "low": "#0099FF", "safe": "#00CC00"}

    def format_for_webhook(self, notification: AlertNotification) -> Dict[str, Any]:
        return {
            "text": f"{self.LEVEL_EMOJI.get(notification.level, '❓')} **{notification.title}**\n{notification.message}",
            "token": notification.token_address,
            "level": notification.level,
            "timestamp": notification.timestamp,
        }

    def format_for_telegram(self, notification: AlertNotification) -> str:
        emoji = self.LEVEL_EMOJI.get(notification.level, "❓")
        lines = [
            f"{emoji} *{notification.title}*",
            "",
            notification.message,
            "",
            f"Token: `{notification.token_address}`",
            f"Chain ID: {notification.chain_id}",
            f"Level: {notification.level.upper()}",
            f"Time: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(notification.timestamp))}",
        ]
        return "\n".join(lines)

    def format_for_discord(self, notification: AlertNotification) -> Dict[str, Any]:
        color = self.LEVEL_COLORS.get(notification.level, "#808080")
        return {
            "embeds": [{
                "title": notification.title,
                "description": notification.message,
                "color": int(color.lstrip("#"), 16),
                "fields": [
                    {"name": "Token", "value": notification.token_address, "inline": True},
                    {"name": "Level", "value": notification.level.upper(), "inline": True},
                    {"name": "Chain ID", "value": str(notification.chain_id), "inline": True},
                ],
            }],
        }

    def format_for_email(self, notification: AlertNotification) -> Dict[str, str]:
        emoji = self.LEVEL_EMOJI.get(notification.level, "❓")
        subject = f"{emoji} RugPull Alert: {notification.title}"
        body = f"""
RugPullDetector Alert
======================

Level: {notification.level.upper()}
Title: {notification.title}
Token: {notification.token_address}
Chain ID: {notification.chain_id}
Time: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(notification.timestamp))}

Details:
{notification.message}

---
Generated by RugPullDetector
"""
        return {"subject": subject, "body": body}


class AlertAgent:
    """Main alert management agent."""

    def __init__(self, config: Any = None):
        self.config = config
        self._rules: List[AlertRule] = []
        self._deduplicator = AlertDeduplicator()
        self._rate_limiter = RateLimiter()
        self._formatter = AlertFormatter()
        self._notification_queue: List[AlertNotification] = []
        self._sent_notifications: List[AlertNotification] = []
        self._callbacks: Dict[str, List[Callable]] = defaultdict(list)
        self._stats = {
            "alerts_generated": 0,
            "alerts_sent": 0,
            "alerts_deduplicated": 0,
            "alerts_rate_limited": 0,
        }
        self._setup_default_rules()

    def _setup_default_rules(self):
        defaults = [
            AlertRule("critical_risk", "risk_score >= 80", 80, "critical", description="Critical risk score detected"),
            AlertRule("high_risk", "risk_score >= 60", 60, "high", description="High risk score detected"),
            AlertRule("honeypot", "is_honeypot == True", 0, "critical", description="Honeypot detected"),
            AlertRule("liquidity_removed", "liquidity_change < -80", -80, "critical", description="Massive liquidity removal"),
            AlertRule("whale_dump", "whale_dump_detected", 0, "high", description="Whale dump detected"),
            AlertRule("unverified_contract", "is_verified == False", 0, "medium", description="Unverified contract"),
            AlertRule("high_tax", "sell_tax > 25", 25, "high", description="Excessive sell tax"),
        ]
        self._rules.extend(defaults)

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    def add_rule(self, rule: AlertRule):
        self._rules.append(rule)

    def remove_rule(self, name: str):
        self._rules = [r for r in self._rules if r.name != name]

    def get_rules(self) -> List[AlertRule]:
        return list(self._rules)

    def register_callback(self, channel: str, callback: Callable):
        self._callbacks[channel].append(callback)

    async def process_scan_result(self, scan_result: Dict[str, Any]) -> List[AlertNotification]:
        notifications = []
        for rule in self._rules:
            if not rule.enabled:
                continue
            triggered = self._evaluate_rule(rule, scan_result)
            if triggered:
                dedup_key = self._deduplicator.get_key(rule.name, scan_result.get("token_address", ""))
                if self._deduplicator.is_duplicate(dedup_key):
                    self._stats["alerts_deduplicated"] += 1
                    continue
                notification = self._create_notification(rule, scan_result)
                notifications.append(notification)
                self._notification_queue.append(notification)
                self._stats["alerts_generated"] += 1
        return notifications

    def _evaluate_rule(self, rule: AlertRule, result: Dict[str, Any]) -> bool:
        risk_score = result.get("risk_score", 0)
        if rule.name == "critical_risk":
            return risk_score >= 80
        elif rule.name == "high_risk":
            return risk_score >= 60
        elif rule.name == "honeypot":
            return result.get("is_honeypot", False)
        elif rule.name == "liquidity_removed":
            for alert in result.get("alerts", []):
                if alert.get("type") == "liquidity_removed":
                    return True
        elif rule.name == "whale_dump":
            for alert in result.get("alerts", []):
                if alert.get("type") in ("dump_detected", "whale_dump"):
                    return True
        elif rule.name == "unverified_contract":
            for alert in result.get("alerts", []):
                if alert.get("type") == "unverified_contract":
                    return True
        elif rule.name == "high_tax":
            tax_info = result.get("tax_info", {})
            if tax_info and tax_info.get("sell_tax", 0) > 25:
                return True
        return False

    def _create_notification(self, rule: AlertRule, result: Dict[str, Any]) -> AlertNotification:
        token = result.get("token_address", "unknown")
        chain_id = result.get("chain_id", 1)
        return AlertNotification(
            id=hashlib.md5(f"{rule.name}:{token}:{time.time()}".encode()).hexdigest()[:16],
            alert_type=rule.name,
            level=rule.alert_level,
            title=f"Alert: {rule.description}",
            message=f"Token {token} triggered rule '{rule.name}'. Risk score: {result.get('risk_score', 0)}",
            token_address=token,
            chain_id=chain_id,
            timestamp=time.time(),
            details=result,
        )

    async def send_notification(self, notification: AlertNotification, channels: List[str] = None) -> bool:
        channels = channels or ["default"]
        for channel in channels:
            if not self._rate_limiter.can_send(channel):
                self._stats["alerts_rate_limited"] += 1
                continue
            try:
                for cb in self._callbacks.get(channel, []):
                    if callable(cb):
                        formatted = self._formatter.format_for_webhook(notification)
                        if hasattr(cb, '__call__'):
                            result = cb(formatted)
                            if hasattr(result, '__await__'):
                                await result
                self._rate_limiter.record_send(channel)
                notification.sent = True
                self._stats["alerts_sent"] += 1
            except Exception as e:
                logger.error(f"Failed to send alert on {channel}: {e}")
                notification.send_attempts += 1
        if notification.sent:
            self._sent_notifications.append(notification)
        return notification.sent

    def get_pending_notifications(self) -> List[AlertNotification]:
        return [n for n in self._notification_queue if not n.sent]

    def get_sent_notifications(self, limit: int = 100) -> List[AlertNotification]:
        return self._sent_notifications[-limit:]

    def get_formatter(self) -> AlertFormatter:
        return self._formatter

    def get_deduplicator(self) -> AlertDeduplicator:
        return self._deduplicator

    def get_rate_limiter(self) -> RateLimiter:
        return self._rate_limiter
