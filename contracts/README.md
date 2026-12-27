# Shared Contracts

Canonical schemas shared by Android, Backend and MT5 Gateway.

Implemented contracts:
- Strategy Specification (`strategy-spec/schema/strategy.schema.json`)
- Signal (`signal.schema.json`)
- Market Data (`market-data.schema.json`): only completed bars are admissible (`is_closed: true`); timeframes accept both `M5` and `5M` notation.

Planned contracts:
- Order Request
- Order Approval
- Order Status
- Position
- Backtest Result

The signal pipeline is broker-independent and emits signals only. It does not
create or execute order requests.
