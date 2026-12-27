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

## Evaluation contract

1. Expressions are evaluated against completed bars by default.
2. A cross is true only when the relation changes between the previous and current completed bar.
3. Missing indicator values produce an unavailable result, never an implicit zero.
4. Logical operators use three-valued logic when an operand is unavailable; unavailable must not become an entry signal.
5. The evaluator must not inspect future bars (no look-ahead).
6. Indicator IDs are unique within one strategy document and every reference must resolve.
7. All timestamps and session filters must use explicit time zones.

## Safety boundary

AST nodes describe conditions only. They cannot call network APIs, access files,
read credentials, or submit broker orders. Order authorization belongs to the
Trading Gateway and requires explicit user approval.
