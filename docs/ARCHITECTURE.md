# Rava Trading Lab — Technical Architecture

## Hosting
Hybrid deployment:
- Linux VPS: API, strategy engine, backtesting, database,
  risk engine, market data and Trading Gateway.
- Windows VPS/PC: MetaTrader 5 terminal, MQL5 Expert Advisor
  and MT5 Connector.
- Android: primary user interface.

## Communication
Android uses HTTPS and WebSocket.
MT5 Connector uses authenticated TLS connections.

## Core Services
- API Service
- Authentication and Authorization
- Strategy Service
- Backtesting Service
- Market Data Service
- Risk Engine
- Trading Gateway
- Audit and Order Reconciliation

## Security
- TLS for network communication
- Short-lived access tokens
- No broker passwords in Android
- Isolated execution for user strategy code
- Idempotent order requests
- Replay protection
- Audit logging
- Explicit approval for every live order

## Execution Boundary
Strategies generate signals, not broker orders.
The Trading Gateway validates each order.
A live order requires separate user approval.
