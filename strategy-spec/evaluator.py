"""Pure, broker-independent evaluator for Strategy Specification AST v1.

The evaluator reads only the explicitly supplied current and previous completed
bar snapshots. It has no I/O, clock, network, filesystem, or broker capability.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping


class EvalStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class EvalResult:
    status: EvalStatus
    value: Any = None

    @classmethod
    def available(cls, value: Any) -> "EvalResult":
        return cls(EvalStatus.AVAILABLE, value)

    @classmethod
    def unavailable(cls) -> "EvalResult":
        return cls(EvalStatus.UNAVAILABLE, None)


@dataclass(frozen=True)
class EvaluationContext:
    """Snapshots for two completed bars and their precomputed indicator outputs.

    Indicator maps have the shape:
      {"stable_indicator_id": {"output_name": numeric_value}}
    For simple indicators, the output name is normally "value".
    """

    current_bar: Mapping[str, Any]
    previous_bar: Mapping[str, Any]
    current_indicators: Mapping[str, Mapping[str, Any]]
    previous_indicators: Mapping[str, Mapping[str, Any]]


class ExpressionEvaluationError(ValueError):
    """Raised when an AST node is malformed or has invalid operand types."""


_MISSING = object()


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _snapshot(context: EvaluationContext, previous: bool):
    if previous:
        return context.previous_bar, context.previous_indicators
    return context.current_bar, context.current_indicators


def _evaluate(node: Mapping[str, Any], context: EvaluationContext, previous: bool) -> EvalResult:
    if not isinstance(node, Mapping):
        raise ExpressionEvaluationError("expression node must be an object")

    node_type = node.get("type")
    bar, indicators = _snapshot(context, previous)

    if node_type == "literal":
        if "value" not in node:
            raise ExpressionEvaluationError("literal node requires value")
        return EvalResult.available(node["value"])

    if node_type == "price":
        field = node.get("field")
        if not isinstance(field, str):
            raise ExpressionEvaluationError("price node requires a field")
        value = bar.get(field, _MISSING)
        return EvalResult.unavailable() if value is _MISSING or value is None else EvalResult.available(value)

    if node_type == "indicator":
        indicator_id = node.get("indicator_id")
        output = node.get("output")
        if not isinstance(indicator_id, str) or not isinstance(output, str):
            raise ExpressionEvaluationError("indicator node requires indicator_id and output")
        values = indicators.get(indicator_id)
        value = values.get(output, _MISSING) if isinstance(values, Mapping) else _MISSING
        return EvalResult.unavailable() if value is _MISSING or value is None else EvalResult.available(value)

    if node_type == "unary":
        operator = node.get("operator")
        operand = _evaluate(node.get("operand"), context, previous)
        if operand.status is EvalStatus.UNAVAILABLE:
            return operand
        if operator == "not":
            if not isinstance(operand.value, bool):
                raise ExpressionEvaluationError("not requires a boolean operand")
            return EvalResult.available(not operand.value)
        if operator in ("abs", "negate"):
            if not _is_number(operand.value):
                raise ExpressionEvaluationError(f"{operator} requires a numeric operand")
            return EvalResult.available(abs(operand.value) if operator == "abs" else -operand.value)
        raise ExpressionEvaluationError(f"unsupported unary operator: {operator}")

    if node_type == "logical":
        operator = node.get("operator")
        operands = node.get("operands")
        if operator not in ("and", "or") or not isinstance(operands, list) or len(operands) < 2:
            raise ExpressionEvaluationError("logical node requires and/or and at least two operands")
        results = [_evaluate(child, context, previous) for child in operands]
        for result in results:
            if result.status is EvalStatus.AVAILABLE and not isinstance(result.value, bool):
                raise ExpressionEvaluationError("logical operands must be boolean")
        values = [r.value for r in results if r.status is EvalStatus.AVAILABLE]
        if operator == "and":
            if False in values:
                return EvalResult.available(False)
            if any(r.status is EvalStatus.UNAVAILABLE for r in results):
                return EvalResult.unavailable()
            return EvalResult.available(True)
        if True in values:
            return EvalResult.available(True)
        if any(r.status is EvalStatus.UNAVAILABLE for r in results):
            return EvalResult.unavailable()
        return EvalResult.available(False)

    if node_type == "comparison":
        operator = node.get("operator")
        left = _evaluate(node.get("left"), context, previous)
        right = _evaluate(node.get("right"), context, previous)
        if left.status is EvalStatus.UNAVAILABLE or right.status is EvalStatus.UNAVAILABLE:
            return EvalResult.unavailable()
        a, b = left.value, right.value
        if operator in ("gt", "gte", "lt", "lte"):
            if not (_is_number(a) and _is_number(b)):
                raise ExpressionEvaluationError(f"{operator} requires numeric operands")
            operations = {
                "gt": lambda: a > b,
                "gte": lambda: a >= b,
                "lt": lambda: a < b,
                "lte": lambda: a <= b,
            }
            return EvalResult.available(operations[operator]())
        if operator in ("eq", "neq"):
            if type(a) is not type(b) and not (_is_number(a) and _is_number(b)):
                raise ExpressionEvaluationError(f"{operator} requires compatible operand types")
            equal = a == b
            return EvalResult.available(equal if operator == "eq" else not equal)
        raise ExpressionEvaluationError(f"unsupported comparison operator: {operator}")

    if node_type == "cross":
        direction = node.get("direction")
        if direction not in ("above", "below"):
            raise ExpressionEvaluationError(f"unsupported cross direction: {direction}")
        current_left = _evaluate(node.get("left"), context, False)
        current_right = _evaluate(node.get("right"), context, False)
        previous_left = _evaluate(node.get("left"), context, True)
        previous_right = _evaluate(node.get("right"), context, True)
        values = (current_left, current_right, previous_left, previous_right)
        if any(result.status is EvalStatus.UNAVAILABLE for result in values):
            return EvalResult.unavailable()
        cl, cr, pl, pr = (result.value for result in values)
        if not all(_is_number(value) for value in (cl, cr, pl, pr)):
            raise ExpressionEvaluationError("cross requires numeric operands on both completed bars")
        if direction == "above":
            return EvalResult.available(pl <= pr and cl > cr)
        return EvalResult.available(pl >= pr and cl < cr)

    raise ExpressionEvaluationError(f"unsupported expression node type: {node_type}")


def evaluate_expression(node: Mapping[str, Any], context: EvaluationContext) -> EvalResult:
    """Evaluate one AST expression against explicitly supplied completed-bar data.

    An unavailable input propagates as UNAVAILABLE unless three-valued logical
    semantics determine the result (False AND unavailable = False;
    True OR unavailable = True).
    """
    if not isinstance(context, EvaluationContext):
        raise ExpressionEvaluationError("context must be an EvaluationContext")
    return _evaluate(node, context, False)
