# Strategy Expression Language — AST v1

The canonical expression tree is JSON. The Visual Builder emits nodes directly;
the Code Editor must compile source into the same node model. Neither editor
may implement separate trading semantics.

## Node types

- `literal`: constant number, string or boolean.
- `price`: OHLCV or bid/ask field for the current bar.
- `indicator`: reference to a declared indicator by stable ID and output.
- `unary`: `not`, `abs` or `negate`.
- `logical`: `and` / `or` over two or more operands.
- `comparison`: `gt`, `gte`, `lt`, `lte`, `eq` or `neq`.
- `cross`: crossing `above` or `below`; evaluation requires current and previous completed values.

## Runtime evaluator contract

The reference implementation is `strategy-spec/evaluator.py`. It is a pure,
broker-independent module with no filesystem, network, clock, credential or
order-submission capability.

The public API is:

- `EvaluationContext(current_bar, previous_bar, current_indicators, previous_indicators)`
- `evaluate_expression(node, context) -> EvalResult`
- `EvalResult.status` is `EvalStatus.AVAILABLE` or `EvalStatus.UNAVAILABLE`.
- When available, `EvalResult.value` contains the scalar result. An unavailable
  result has no value and must never be interpreted as zero or as a signal.

Indicator snapshots are maps of stable indicator IDs to output maps, for example
`{"ema_20": {"value": 2345.6}}` or
`{"macd_main": {"macd": 1.2, "signal": 0.9, "histogram": 0.3}}`.
A multi-output indicator is selected with the same `indicator_id` and the
specific `output` name. Price nodes read from the matching bar snapshot.
The caller is responsible for supplying completed-bar snapshots and indicator
values calculated from those snapshots.

## Evaluation semantics

1. Expressions are evaluated against the supplied current completed bar.
2. A cross compares the expression operands at both supplied snapshots. `above`
   is true only when previous-left is less than or equal to previous-right and
   current-left is strictly greater than current-right. `below` is the inverse.
3. Missing price or indicator values produce `UNAVAILABLE`, never an implicit zero.
4. Logical operators use three-valued logic: false AND unavailable is false;
   true OR unavailable is true; otherwise an unresolved operand propagates
   `UNAVAILABLE`.
5. Logical operands must be booleans. Arithmetic unary operators and ordered
   comparisons require numeric values; booleans are not numeric operands.
6. Equality comparisons require compatible scalar types.
7. The evaluator reads no bars beyond the two snapshots explicitly supplied by
   its caller. It cannot independently fetch or inspect future bars.
8. Indicator IDs are unique within one strategy document and every reference must resolve.
9. All timestamps and session filters must use explicit time zones.

## Safety boundary

AST nodes describe conditions only. They cannot call network APIs, access files,
read credentials, or submit broker orders. Order authorization belongs to the
Trading Gateway and requires explicit user approval.
