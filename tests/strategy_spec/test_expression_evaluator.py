import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from evaluator import (
    EvaluationContext,
    EvalStatus,
    ExpressionEvaluationError,
    evaluate_expression,
)


class ExpressionEvaluatorTests(unittest.TestCase):
    def setUp(self):
        self.context = EvaluationContext(
            current_bar={"open": 101.0, "high": 105.0, "low": 99.0, "close": 104.0, "volume": 1200},
            previous_bar={"open": 98.0, "high": 102.0, "low": 97.0, "close": 100.0, "volume": 900},
            current_indicators={"ema_fast": {"value": 103.0}, "ema_slow": {"value": 102.0}},
            previous_indicators={"ema_fast": {"value": 99.0}, "ema_slow": {"value": 100.0}},
        )

    def evaluate(self, node, context=None):
        return evaluate_expression(node, context or self.context)

    def test_literal_and_price_nodes_return_values(self):
        self.assertEqual(self.evaluate({"type": "literal", "value": 7}).value, 7)
        self.assertEqual(self.evaluate({"type": "price", "field": "close"}).value, 104.0)

    def test_indicator_node_resolves_declared_runtime_value(self):
        result = self.evaluate({"type": "indicator", "indicator_id": "ema_fast", "output": "value"})
        self.assertEqual(result.value, 103.0)

    def test_missing_price_or_indicator_is_unavailable(self):
        missing_price = self.evaluate({"type": "price", "field": "bid"})
        missing_indicator = self.evaluate(
            {"type": "indicator", "indicator_id": "not_ready", "output": "value"}
        )
        self.assertEqual(missing_price.status, EvalStatus.UNAVAILABLE)
        self.assertEqual(missing_indicator.status, EvalStatus.UNAVAILABLE)

    def test_comparison_and_unary_nodes(self):
        greater = {"type": "comparison", "operator": "gt",
                   "left": {"type": "price", "field": "close"},
                   "right": {"type": "literal", "value": 100}}
        negated = {"type": "unary", "operator": "not", "operand": greater}
        self.assertEqual(self.evaluate(greater).value, True)
        self.assertEqual(self.evaluate(negated).value, False)

    def test_logical_operators_use_three_valued_logic(self):
        unavailable = {"type": "price", "field": "bid"}
        false_node = {"type": "literal", "value": False}
        true_node = {"type": "literal", "value": True}
        and_node = {"type": "logical", "operator": "and", "operands": [unavailable, false_node]}
        or_node = {"type": "logical", "operator": "or", "operands": [unavailable, true_node]}
        unresolved_and = {"type": "logical", "operator": "and", "operands": [unavailable, true_node]}
        self.assertEqual(self.evaluate(and_node).value, False)
        self.assertEqual(self.evaluate(or_node).value, True)
        self.assertEqual(self.evaluate(unresolved_and).status, EvalStatus.UNAVAILABLE)

    def test_cross_above_uses_only_previous_and_current_completed_values(self):
        node = {"type": "cross", "direction": "above",
                "left": {"type": "indicator", "indicator_id": "ema_fast", "output": "value"},
                "right": {"type": "indicator", "indicator_id": "ema_slow", "output": "value"}}
        result = self.evaluate(node)
        self.assertEqual(result.value, True)

    def test_cross_below_is_detected(self):
        context = EvaluationContext(
            current_bar={}, previous_bar={},
            current_indicators={"a": {"value": 9}, "b": {"value": 10}},
            previous_indicators={"a": {"value": 11}, "b": {"value": 10}},
        )
        node = {"type": "cross", "direction": "below",
                "left": {"type": "indicator", "indicator_id": "a", "output": "value"},
                "right": {"type": "indicator", "indicator_id": "b", "output": "value"}}
        self.assertEqual(self.evaluate(node, context).value, True)

    def test_cross_without_previous_values_is_unavailable(self):
        context = EvaluationContext(
            current_bar={"close": 10}, previous_bar={},
            current_indicators={}, previous_indicators={},
        )
        node = {"type": "cross", "direction": "above",
                "left": {"type": "price", "field": "close"},
                "right": {"type": "literal", "value": 9}}
        self.assertEqual(self.evaluate(node, context).status, EvalStatus.UNAVAILABLE)

    def test_invalid_operator_raises_a_domain_error(self):
        node = {"type": "unary", "operator": "power",
                "operand": {"type": "literal", "value": 2}}
        with self.assertRaises(ExpressionEvaluationError):
            self.evaluate(node)


if __name__ == "__main__":
    unittest.main()
