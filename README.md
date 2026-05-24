# RugPullDetector

Real-time crypto rug pull detection system that monitors token contracts for suspicious activity.

## Features

- **Liquidity Monitoring**: Detects sudden liquidity removals and pool manipulation
- **Ownership Analysis**: Tracks ownership renouncements and suspicious transfers
- **Honeypot Detection**: Identifies tokens that prevent selling after purchase
- **Whale Tracking**: Monitors large holder movements and coordinated dumps
- **Contract Scanning**: Analyzes smart contracts for malicious patterns
- **Social Sentiment**: Tracks social media for pump-and-dump signals
- **Risk Scoring**: AI-powered risk assessment combining all signals
- **Alert System**: Real-time notifications for detected threats
- **Pattern Detection**: Identifies known rug pull patterns across chains
- **Multi-Chain Support**: Ethereum, BSC, Polygon, and more

## Architecture

```
src/
├── core/           # Configuration, data models, scanner orchestration
│   ├── config.py
│   ├── models.py
│   └── scanner.py
├── detectors/      # Individual detection modules
│   ├── liquidity_monitor.py
│   ├── ownership_analyzer.py
│   ├── honeypot_checker.py
│   ├── whale_tracker.py
│   ├── contract_scanner.py
│   └── social_sentiment.py
├── agents/         # AI agents for analysis
│   ├── risk_scorer.py
│   ├── alert_agent.py
│   ├── pattern_detector.py
│   └── chain_monitor.py
└── api/            # REST API
    ├── server.py
    └── routes.py
```

## Installation

```bash
pip install -r requirements.txt
```

## Running Tests

```bash
python -m pytest tests/ -v
```

## Usage

```python
from src.core.scanner import TokenScanner
from src.core.config import Config

config = Config()
scanner = TokenScanner(config)
results = await scanner.scan_token("0x...")
```
