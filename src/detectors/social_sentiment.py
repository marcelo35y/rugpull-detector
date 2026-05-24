"""Social sentiment analysis for detecting scam signals."""

import time
import logging
import re
import math
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from collections import Counter

logger = logging.getLogger(__name__)


@dataclass
class SocialPost:
    """Social media post data."""
    platform: str
    post_id: str
    author: str
    content: str
    timestamp: float
    likes: int = 0
    shares: int = 0
    comments: int = 0
    author_followers: int = 0
    author_verified: bool = False
    author_age_days: int = 0
    language: str = "en"
    url: str = ""
    token_mentions: List[str] = field(default_factory=list)

    @property
    def engagement_rate(self) -> float:
        if self.author_followers == 0:
            return 0.0
        total = self.likes + self.shares + self.comments
        return total / self.author_followers * 100

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform": self.platform,
            "post_id": self.post_id,
            "author": self.author,
            "content": self.content[:200],
            "timestamp": self.timestamp,
            "likes": self.likes,
            "shares": self.shares,
            "engagement_rate": self.engagement_rate,
        }


@dataclass
class SentimentResult:
    """Result of sentiment analysis."""
    overall_score: float
    positive_ratio: float
    negative_ratio: float
    neutral_ratio: float
    sample_size: int
    scam_probability: float = 0.0
    pump_signals: int = 0
    legitimate_signals: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "overall_score": self.overall_score,
            "positive_ratio": self.posential_ratio if hasattr(self, 'posential_ratio') else self.positive_ratio,
            "negative_ratio": self.negative_ratio,
            "scam_probability": self.scam_probability,
            "sample_size": self.sample_size,
        }


class KeywordDetector:
    """Detects scam-related keywords and phrases."""

    SCAM_KEYWORDS = {
        "high_risk": [
            "guaranteed returns", "100x", "1000x", "moon shot", "rug pull",
            "get rich quick", "easy money", "no risk", "double your money",
            "send me crypto", "free airdrop", "presale whitelist",
            "pump and dump", "insider info", "secret signal",
        ],
        "medium_risk": [
            "to the moon", "diamond hands", "ape in", "yolo",
            "early stage", "hidden gem", "next shib", "next doge",
            "whitelist spot", "private sale", "seed round",
            "massive gains", "life changing", "financial freedom",
        ],
        "low_risk": [
            "bullish", "buy the dip", "hodl", "long term",
            "fundamentals", "utility", "partnership",
        ],
    }

    POSITIVE_KEYWORDS = [
        "audit", "verified", "doxxed", "locked", "renounced",
        "transparent", "community", "roadmap", "whitepaper",
        "real utility", "working product", "partnership",
        "security", "trust", "established",
    ]

    def __init__(self):
        self._custom_keywords: Dict[str, List[str]] = {"high_risk": [], "medium_risk": [], "low_risk": []}

    def add_custom_keywords(self, risk_level: str, keywords: List[str]):
        if risk_level in self._custom_keywords:
            self._custom_keywords[risk_level].extend(keywords)

    def analyze_text(self, text: str) -> Dict[str, Any]:
        text_lower = text.lower()
        matches: Dict[str, List[str]] = {"high_risk": [], "medium_risk": [], "low_risk": []}
        for level, keywords in self.SCAM_KEYWORDS.items():
            all_kw = keywords + self._custom_keywords.get(level, [])
            for kw in all_kw:
                if kw in text_lower:
                    matches[level].append(kw)
        positive_matches = [p for p in self.POSITIVE_KEYWORDS if p in text_lower]
        risk_score = (
            len(matches["high_risk"]) * 30
            + len(matches["medium_risk"]) * 15
            + len(matches["low_risk"]) * 5
        )
        positive_score = len(positive_matches) * 10
        return {
            "risk_score": min(100.0, risk_score),
            "positive_score": min(100.0, positive_score),
            "matches": matches,
            "positive_matches": positive_matches,
            "is_suspicious": risk_score > positive_score and risk_score > 20,
        }

    def batch_analyze(self, texts: List[str]) -> Dict[str, Any]:
        results = [self.analyze_text(t) for t in texts]
        if not results:
            return {"average_risk": 0, "suspicious_count": 0, "total": 0}
        avg_risk = sum(r["risk_score"] for r in results) / len(results)
        suspicious = sum(1 for r in results if r["is_suspicious"])
        all_high_risk = []
        all_medium_risk = []
        for r in results:
            all_high_risk.extend(r["matches"]["high_risk"])
            all_medium_risk.extend(r["matches"]["medium_risk"])
        return {
            "average_risk": avg_risk,
            "suspicious_count": suspicious,
            "total": len(results),
            "suspicious_ratio": suspicious / len(results),
            "top_high_risk_keywords": Counter(all_high_risk).most_common(10),
            "top_medium_risk_keywords": Counter(all_medium_risk).most_common(10),
        }


class AccountAnalyzer:
    """Analyzes social media accounts for bot/scam indicators."""

    BOT_INDICATORS = [
        "low_account_age",
        "suspicious_username",
        "no_profile_picture",
        "excessive_posting",
        "copy_paste_content",
        "bot_follower_ratio",
        "suspicious_bio",
    ]

    def __init__(self):
        self._analyzed_accounts: Dict[str, Dict[str, Any]] = {}

    def analyze_account(
        self, platform: str, username: str, followers: int, following: int,
        post_count: int, account_age_days: int, is_verified: bool,
        has_profile_pic: bool = True, bio: str = "",
    ) -> Dict[str, Any]:
        bot_score = 0.0
        indicators = []
        if account_age_days < 30:
            bot_score += 25
            indicators.append("low_account_age")
        elif account_age_days < 90:
            bot_score += 10
        if followers > 0 and following > 0:
            ratio = following / followers
            if ratio > 10:
                bot_score += 15
                indicators.append("bot_follower_ratio")
        if not has_profile_pic:
            bot_score += 10
            indicators.append("no_profile_picture")
        if post_count > 100 and account_age_days < 30:
            bot_score += 20
            indicators.append("excessive_posting")
        scam_bio_keywords = ["guaranteed", "100x", "signals", "profits", "DM me", "link in bio"]
        bio_lower = bio.lower()
        for kw in scam_bio_keywords:
            if kw.lower() in bio_lower:
                bot_score += 10
                indicators.append("suspicious_bio")
                break
        if is_verified:
            bot_score = max(0, bot_score - 20)
        result = {
            "bot_score": min(100.0, bot_score),
            "is_likely_bot": bot_score > 50,
            "indicators": indicators,
            "account_age_days": account_age_days,
            "followers": followers,
            "is_verified": is_verified,
        }
        self._analyzed_accounts[f"{platform}:{username}"] = result
        return result

    def get_account_risk(self, platform: str, username: str) -> Optional[Dict[str, Any]]:
        return self._analyzed_accounts.get(f"{platform}:{username}")


class TrendAnalyzer:
    """Analyzes social media trends and patterns."""

    def __init__(self, window_hours: int = 24):
        self._window = window_hours * 3600
        self._mention_history: Dict[str, List[Dict[str, Any]]] = {}

    def add_mention(self, token: str, platform: str, timestamp: float, sentiment: float = 0.0):
        key = token.lower()
        if key not in self._mention_history:
            self._mention_history[key] = []
        self._mention_history[key].append({
            "platform": platform, "timestamp": timestamp, "sentiment": sentiment,
        })

    def get_mention_velocity(self, token: str) -> Dict[str, Any]:
        mentions = self._mention_history.get(token.lower(), [])
        now = time.time()
        recent = [m for m in mentions if now - m["timestamp"] < self._window]
        if not recent:
            return {"velocity": 0, "count": 0, "is_trending": False}
        timestamps = sorted([m["timestamp"] for m in recent])
        if len(timestamps) > 1:
            span = timestamps[-1] - timestamps[0]
            velocity = len(timestamps) / max(span / 3600, 0.01)
        else:
            velocity = 0
        platforms = Counter(m["platform"] for m in recent)
        avg_sentiment = sum(m["sentiment"] for m in recent) / len(recent) if recent else 0
        return {
            "velocity": velocity,
            "count": len(recent),
            "is_trending": velocity > 10,
            "platforms": dict(platforms),
            "avg_sentiment": avg_sentiment,
        }

    def detect_pump_pattern(self, token: str) -> Dict[str, Any]:
        mentions = self._mention_history.get(token.lower(), [])
        if len(mentions) < 10:
            return {"is_pump": False, "confidence": 0}
        now = time.time()
        hourly_buckets: Dict[int, int] = {}
        for m in mentions:
            if now - m["timestamp"] < self._window:
                hour = int((now - m["timestamp"]) / 3600)
                hourly_buckets[hour] = hourly_buckets.get(hour, 0) + 1
        if not hourly_buckets:
            return {"is_pump": False, "confidence": 0}
        counts = list(hourly_buckets.values())
        max_count = max(counts)
        avg_count = sum(counts) / len(counts)
        spike_ratio = max_count / max(avg_count, 1)
        is_pump = spike_ratio > 5 and max_count > 20
        return {
            "is_pump": is_pump,
            "spike_ratio": spike_ratio,
            "max_hourly_mentions": max_count,
            "avg_hourly_mentions": avg_count,
            "confidence": min(100.0, spike_ratio * 10) if is_pump else 0,
        }


class SocialSentimentAnalyzer:
    """Main social sentiment analysis module."""

    def __init__(self, config: Any = None):
        self.config = config
        self._keyword_detector = KeywordDetector()
        self._account_analyzer = AccountAnalyzer()
        self._trend_analyzer = TrendAnalyzer()
        self._posts: List[SocialPost] = []
        self._stats = {"total_checks": 0, "scam_signals_detected": 0}

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    @property
    def keyword_detector(self) -> KeywordDetector:
        return self._keyword_detector

    @property
    def account_analyzer(self) -> AccountAnalyzer:
        return self._account_analyzer

    @property
    def trend_analyzer(self) -> TrendAnalyzer:
        return self._trend_analyzer

    def add_post(self, post: SocialPost):
        self._posts.append(post)
        for token in post.token_mentions:
            self._trend_analyzer.add_mention(token, post.platform, post.timestamp, 0.0)

    def get_posts(self, token: str = "", platform: str = "", limit: int = 100) -> List[SocialPost]:
        filtered = self._posts
        if token:
            filtered = [p for p in filtered if token.lower() in [t.lower() for t in p.token_mentions]]
        if platform:
            filtered = [p for p in filtered if p.platform == platform]
        return filtered[-limit:]

    async def analyze(self, token_address: str, chain_id: int = 1) -> Dict[str, Any]:
        self._stats["total_checks"] += 1
        risk_score = 0.0
        alerts = []

        token_posts = self.get_posts(token=token_address)
        if not token_posts:
            return {
                "risk_score": 0.0,
                "confidence": 20.0,
                "alerts": [],
                "post_count": 0,
                "detector": "social_sentiment",
            }

        texts = [p.content for p in token_posts]
        keyword_result = self._keyword_detector.batch_analyze(texts)
        risk_score += keyword_result["average_risk"] * 0.4
        if keyword_result["suspicious_ratio"] > 0.5:
            alerts.append({"type": "high_scam_keyword_ratio", "details": keyword_result})

        bot_accounts = 0
        for post in token_posts:
            acct = self._account_analyzer.analyze_account(
                post.platform, post.author, post.author_followers, 0, 0,
                post.author_age_days, post.author_verified,
            )
            if acct.get("is_likely_bot"):
                bot_accounts += 1
        if bot_accounts > 0:
            bot_ratio = bot_accounts / len(token_posts)
            risk_score += bot_ratio * 30
            if bot_ratio > 0.3:
                alerts.append({"type": "bot_accounts_detected", "bot_count": bot_accounts, "total": len(token_posts)})

        trend = self._trend_analyzer.get_mention_velocity(token_address)
        pump = self._trend_analyzer.detect_pump_pattern(token_address)
        if pump.get("is_pump"):
            risk_score += 25
            alerts.append({"type": "pump_pattern", "details": pump})
            self._stats["scam_signals_detected"] += 1

        return {
            "risk_score": min(100.0, risk_score),
            "confidence": 55.0,
            "alerts": alerts,
            "post_count": len(token_posts),
            "keyword_analysis": keyword_result,
            "bot_accounts": bot_accounts,
            "trend": trend,
            "pump_detection": pump,
            "detector": "social_sentiment",
        }

    def quick_sentiment_check(self, token: str) -> Dict[str, Any]:
        posts = self.get_posts(token=token, limit=50)
        if not posts:
            return {"has_data": False, "sentiment": 0.0}
        texts = [p.content for p in posts]
        result = self._keyword_detector.batch_analyze(texts)
        return {
            "has_data": True,
            "average_risk": result["average_risk"],
            "suspicious_ratio": result["suspicious_ratio"],
            "post_count": len(posts),
        }
