# MT5 XAUUSD Execution Collector — initial adapter

## Scope

The first increment is a pure Python adapter for already-captured MT5 deal
events. It does not connect to a terminal, send orders, or write data to disk.

## Safety and data contract

- Only an explicitly identified demo account is accepted.
- The symbol must be exactly `XAUUSD`; broker suffixes and aliases are rejected.
- One record represents one executed deal/fill. Partial fills are separate
  records and must carry their own deal ID and actual filled volume.
- Buy reference price is the submission Ask; sell reference price is the
  submission Bid. Spread is retained separately from slippage.
- The existing execution research normalizer validates price, volume,
  timestamp, pip size and cohort metadata.
- Only allow-listed fields are returned. Account numbers, credentials, tokens
  and unknown input fields are not copied.
- Demo observations are explicitly tagged `account_mode=demo`; this adapter
  cannot produce live observations.

## Event capture requirements for a future MQL5 EA

The eventual EA must capture the Bid/Ask snapshot immediately before the
request and associate it with the order/deal transaction. The transaction
handler must emit one event for each deal, preserving the deal ID, order ID,
actual deal volume and execution price. A quote captured after submission is
not an acceptable reference.

## Not implemented in this increment

- MQL5 Expert Advisor and terminal integration.
- Demo order scheduling, volume caps, experiment count caps and close policy.
- Persistent event transport/storage and deduplication.
- Read-only live observer (separate future component).
- MetaEditor compilation and terminal/demo validation.

The EA must remain disabled by default. No live order path is permitted.
