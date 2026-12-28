# MT5 Position Exit Lineage and Journal Schema v3

Status: implemented on PR #4; external MetaEditor/MT5 validation remains pending. The PR remains Draft and unmerged.

## 1. Problem

The collector currently correlates every retained collector-owned XAUUSD deal to an exact prepared-request order ticket. A broker-generated stop-loss or take-profit exit is a separate broker order/deal and therefore cannot be represented as another fill of the entry order. The current fail-closed orphan-deal guard is correct, but it makes broker-generated exits an unsupported lifecycle.

Magic number and symbol are not sufficient ownership evidence. The position lineage must be established through the broker's position identifier.

## 2. Identity model

Keep these identities distinct:

- `local_request_id`: one locally prepared request.
- `order_id`: one actual broker order ticket.
- `deal_id`: one actual broker deal ticket.
- `position_id`: MT5 `DEAL_POSITION_ID` / hedging position `POSITION_IDENTIFIER`; the stable lineage key for one position.
- `exit_local_request_id`
- `parent_local_request_id`: optional local prepared request that initiated a commanded exit (for example the existing timed exit).

No identifier is substituted for another. In particular, an exit order ticket must never be written as the entry order ticket.

## 3. Journal framing and event schema

The framed journal envelope version and event schema version advance together to v3 for newly written position-aware events. Legacy-shape v1/v2 appends remain available for exact compatibility paths; existing v1 and v2 frames remain readable without mutation. Python and MQL5 must agree on the v3 sorted-key list, field count, string-only values, canonical JSON encoding, checksum framing, and event validation. All new MQL5 EA events are emitted as v3.

V3 adds five string fields to the event shape:

- `position_id`
- `deal_reason`
- `deal_reason_code`
- `exit_local_request_id`
- `parent_local_request_id`

For event types that do not use a field, its value is the empty string. A `REQUEST_PREPARED` event with role `timed_exit` must carry its target `position_id` and `parent_local_request_id`; an entry request carries neither. V1/v2 retain their exact historical field sets and canonical bytes.

### Event semantics

- `DEAL_RECORDED` remains the entry-fill event for `DEAL_ENTRY_IN` only. It records the actual entry `order_id`, `deal_id`, `position_id`, price, volume and execution timestamp.
- `POSITION_EXIT_RECORDED` represents each `DEAL_ENTRY_OUT` deal, regardless of whether the exit was triggered by SL/TP, a user, mobile/web, an expert, or a local timed-exit request. It records the actual exit `order_id` and `deal_id`, the parent entry `local_request_id`, `position_id`, `deal_reason`, numeric `deal_reason_code`, volume, price and timestamp. `exit_local_request_id` is populated only when an exact prior locally prepared exit request is proven.
The supported account mode remains isolated retail hedging. A prepared entry request maps to exactly one position identifier, and a position identifier maps to exactly one prepared entry request. `DEAL_ENTRY_INOUT` and `DEAL_ENTRY_OUT_BY` close-by semantics are unsupported and fail closed.

The current demo EA attaches its configured emergency Stop Loss to entry orders and explicitly passes a zero Take Profit. Schema v3 and the exit recorder support TP-triggered broker deals if a TP is configured by a future, separately approved change or is otherwise present on the position; this implementation does not add or enable a Take Profit policy.

The `deal_reason` token is a stable normalized name (for example `sl`, `tp`, `client`, `mobile`, `web`, `expert`, `stop_out`, `rollover`, `variation_margin`, `split`, or `other`). The numeric broker enum value is retained in `deal_reason_code` so unknown future reasons are not silently discarded. Unknown numeric reasons map to `other` and remain distinguishable by their code.

## 4. Ownership and reconciliation invariants

1. An entry position identifier is positive, canonical decimal text and is established by at least one exact entry deal.
2. Every position identifier maps to exactly one prepared entry request. Multiple entry deals may map to the same position/request; a position may not map to multiple requests.
3. Every exit deal must resolve to exactly one previously established position identifier and therefore exactly one parent entry request.
4. An exit deal's symbol, magic, direction, position identifier, order ticket, deal ticket, entry type, price, volume and time must be successfully read and validated. Unreadable properties fail closed.
5. Exit order tickets and deal tickets are unique in their respective identity domains. A deal ticket may appear only once across entry and exit event types.
6. Exit volume is accumulated per position and may never exceed the total journaled entry volume for that position. Partial exits remain separate events. The position may remain open while residual volume is positive.
7. A local commanded exit is associated with `exit_local_request_id` only through exact order-ticket binding to one prepared request whose role is `timed_exit`; that prepared request must itself carry the same `position_id` and `parent_local_request_id` as the exit event. Otherwise recovery halts; no time/price/volume fuzzy matching is allowed.
8. A broker exit cannot be claimed by two positions or two requests. Orphan, ambiguous, duplicate, over-volume, wrong-direction, or conflicting lineage fails closed.
9. The collector does not infer a close merely from an absent open position. Broker history must contain the corresponding exit deals.
10. Recovery is read-only with respect to trading. It appends missing journal facts only after exact validation and never sends, modifies, or closes an order.

## 5. Projection and CSV

Keep the existing request CSV and entry-fill CSV contract stable for existing consumers. Add a separate deterministic position-exit CSV projection containing at least:

`timestamp,broker,account_type,account_mode,symbol,position_id,entry_local_request_id,exit_local_request_id,exit_order_id,exit_deal_id,deal_reason,deal_reason_code,position_side,exit_side,fill_price,volume_lots,deal_time_msc,deal_time_utc,deal_server_utc_offset_seconds,deal_time_utc_status`

The exit projection is rebuilt from the journal, never used as the source of truth. Decimal strings are preserved exactly from the canonical event rather than reformatted from binary floating-point values. Staging and replacement must follow the existing fail-closed CSV recovery rules. Existing request/fill CSV headers and legacy 21-column MT5 input compatibility must not be silently changed.

## 6. Python replay and recovery

- Accept mixed v1/v2/v3 event streams while preserving exact v1/v2 semantics.
- Write v3 frames for new position-aware events; exact retries of previously persisted v1/v2 events remain idempotent.
- Validate v3 event-specific fields and timestamp provenance.
- Reconcile entry deals first to establish position lineage, then reconcile exits through exact `position_id`.
- Emit independent `POSITION_EXIT_RECORDED` events and exit projection rows.
- Preserve deterministic event IDs and append idempotency across restart.
- Reject duplicate, ambiguous, orphaned, over-volume and conflicting exit history.
- Legacy v1/v2 entry-fill events remain replayable, but a request cannot mix a legacy entry fill without position lineage with later v3 entry fills. Legacy v1/v2 timed-exit fill events remain replayable, but native MT5 recovery refuses to infer missing position lineage from them. If such a legacy timed-exit request is still unresolved, startup remains halted until its ownership can be established safely outside this collector.

## 7. MQL5 parity

- Extend `RavaJournalEvent`, the sorted-key serializer, parser, schema field counts and event contract.
- Capture `DEAL_POSITION_ID` and `DEAL_REASON` in the normalized broker-deal snapshot; check every property read.
- Capture `POSITION_IDENTIFIER` when enumerating live hedging positions and verify it matches the journal lineage.
- Reconcile entry and exit deals in separate passes or with an equivalent ordering-independent lineage map; do not rely on history enumeration order.
- Validate exact exit-order ownership and local timed-exit linkage.
- Rebuild the new exit CSV deterministically.
- Keep v1/v2 replay and golden wire vectors unchanged.

## 8. Required test-first coverage

Before production implementation, add tests that fail because the feature is missing:

1. Mixed v1/v2 compatibility remains green while v3 entry/exit event shapes are accepted.
2. One entry and one broker SL exit produce distinct entry and exit records linked by position ID.
3. A TP exit is represented independently and preserves broker order/deal tickets and reason code.
4. Multiple entry partial fills establish one position lineage.
5. Multiple partial exits remain separate and total exit volume cannot exceed entry volume.
6. Duplicate exit deal tickets are rejected, including collision with an entry deal ID.
7. Orphan position IDs and ambiguous position-to-request mappings halt recovery.
8. Wrong symbol, magic, direction, entry type, or invalid position ID halt recovery.
9. Timed exit request linkage requires exact order ticket and unique position ownership.
10. Exit CSV reconstruction is deterministic and does not change legacy request/fill CSV bytes.
11. Restart replay is idempotent and produces byte-identical projections.
12. One prepared entry request cannot map to multiple position identifiers.
13. `DEAL_ENTRY_INOUT` and `DEAL_ENTRY_OUT_BY` are rejected for owned positions.
14. Mixed legacy v1/v2 entry fills without position lineage cannot be combined with later v3 entry fills for the same request.

## 9. External validation limits

Python tests and source-contract tests cannot prove broker-specific MT5 runtime semantics. Before any demo experiment is armed, validate in MetaEditor/MT5 on a retail-hedging demo account: MQL5 compilation, broker SL/TP behavior, partial exit history, restart recovery, position identifier stability, and CSV parity. The EA remains disabled by default; no order is to be sent during this implementation.
