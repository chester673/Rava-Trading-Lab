# Rava Trading Lab

Android-first trading research, strategy development,
backtesting and risk management platform.

## Product Decisions

- Platform: Android
- Trade execution: Confirm each order
- Strategy development: Visual Builder + Code Editor
- Hosting: Hybrid
- Initial broker integration: MetaTrader 5
- Initial research instrument: XAUUSD

## Architecture

- Android: Kotlin and Jetpack Compose
- Backend: Python and FastAPI
- Database: PostgreSQL
- Cache and job queue: Redis
- Live communication: WebSocket
- Strategy and backtesting: Python
- MT5 integration: MQL5 Expert Advisor and Windows Connector
- Hosting: Linux VPS + Windows VPS/PC

## Main Components

1. Strategy Builder
2. Strategy Specification
3. Backtesting Engine
4. Risk Management Engine
5. Live Market Data
6. Live Chart
7. Paper Trading
8. Trading Gateway
9. MT5 Connector

## Safety Principles

- No live order without explicit user approval.
- No broker credentials stored in Android.
- No arbitrary strategy code execution in the main backend.
- Every order must have a unique idempotency key.
- Order status must be reconciled after connection failures.
- All trading actions must be auditable.

## Development Roadmap

1. Architecture and shared contracts
2. Strategy Specification v1 (JSON + AST contract)
3. Market Data → Indicator → Expression Evaluator → Signal pipeline
4. Backend and Android foundations
5. Backtesting engine
6. Risk and position management
7. Live chart and paper trading
8. MT5 demo integration
9. Controlled live execution

## Current Status

Strategy Specification v1, deterministic indicator calculations and the initial completed-bar signal pipeline are implemented on the active feature branch. Local verification of the pipeline branch is pending. Live trading is not implemented.
