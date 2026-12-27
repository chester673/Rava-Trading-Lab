import json
import sys
import unittest
import json
from jsonschema import Draft202012Validator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from signal_engine import SignalEngineError, generate_signal


FIXTURE = ROOT / "strategy-spec" / "examples" / "xauusd_m5_research.json"
GENERATED_AT = "2026-12-27T10:10:01Z"


def bar(timestamp, close):
    return {
        "symbol": "XAUUSD", "timeframe": "M5", "timestamp": timestamp,
        "open": close, "high": close + 1, "low": close - 1,
        "close": close, "volume": 1000, "is_closed": True,
    }


def strategy_with_rules(long_rule, short_rule=None, indicators=None, allow_long=True, allow_short=True):
    return {
        "schema_version": "1.0.0",
        "identity": {"id": "test-strategy", "name": "Test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5"},
        "indicators": indicators or [],
        "entry_rules": {
            "long": long_rule,
            "short": short_rule or {"type": "literal", "value": False},
        },
        "risk": {
            "sizing_method": "fixed_lot", "fixed_lot": 0.01,
            "stop_loss": {"method": "fixed_distance", "distance": 1, "unit": "price"},
        },
        "partial_exits": [
            {"stage": i, "target": {"unit": "r_multiple", "value": float(i)}, "close_percent": 25}
            for i in range(1, 5)
        ],
        "execution_preferences": {
            "allow_long": allow_long, "allow_short": allow_short,
            "confirmation_required": True, "entry_mode": "signal_only",
        },
    }


class SignalEngineTests(unittest.TestCase):
    def setUp(self):
        self.bars = [
            bar("2026-12-27T10:00:00Z", 100),
            bar("2026-12-27T10:05:00Z", 102),
        ]

    def test_emitted_signal_matches_shared_signal_schema(self):
        strategy = strategy_with_rules({"type": "literal", "value": True})
        signal = generate_signal(strategy, self.bars, generated_at=GENERATED_AT)
        schema = json.loads((ROOT / "contracts" / "signal.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        self.assertEqual(list(Draft202012Validator(schema).iter_errors(signal)), [])

    def test_generates_long_signal_from_completed_bar_pipeline(self):
        strategy = strategy_with_rules({"type": "comparison", "operator": "gt",
            "left": {"type": "price", "field": "close"},
            "right": {"type": "literal", "value": 101}})
        result = generate_signal(strategy, self.bars, generated_at=GENERATED_AT)
        self.assertEqual(result["direction"], "long")
        self.assertEqual(result["reference_price"], 102)
        self.assertEqual(result["bar_time"], self.bars[-1]["timestamp"])

    def test_generates_no_signal_when_rule_is_false_or_unavailable(self):
        false_strategy = strategy_with_rules({"type": "literal", "value": False})
        unavailable_strategy = strategy_with_rules({"type": "comparison", "operator": "gt",
            "left": {"type": "indicator", "indicator_id": "missing", "output": "value"},
            "right": {"type": "literal", "value": 1}})
        self.assertEqual(generate_signal(false_strategy, self.bars, generated_at=GENERATED_AT)["direction"], "none")
        self.assertEqual(generate_signal(unavailable_strategy, self.bars, generated_at=GENERATED_AT)["direction"], "none")

    def test_conflicting_entry_rules_fail_closed(self):
        strategy = strategy_with_rules(
            {"type": "literal", "value": True},
            {"type": "literal", "value": True},
        )
        result = generate_signal(strategy, self.bars, generated_at=GENERATED_AT)
        self.assertEqual(result["direction"], "none")
        self.assertIn("conflict", result["reason"])

    def test_execution_preferences_can_disable_a_direction(self):
        strategy = strategy_with_rules({"type": "literal", "value": True}, allow_long=False)
        self.assertEqual(generate_signal(strategy, self.bars, generated_at=GENERATED_AT)["direction"], "none")

    def test_exit_rule_is_evaluated_only_for_matching_open_position(self):
        strategy = strategy_with_rules({"type": "literal", "value": False})
        strategy["exit_rules"] = {"close_long": {"type": "literal", "value": True}}
        flat = generate_signal(strategy, self.bars, position_state="flat", generated_at=GENERATED_AT)
        long = generate_signal(strategy, self.bars, position_state="long", generated_at=GENERATED_AT)
        self.assertEqual(flat["direction"], "none")
        self.assertEqual(long["direction"], "close_long")

    def test_cross_rule_uses_previous_and_current_completed_bars(self):
        strategy = strategy_with_rules({
            "type": "cross", "direction": "above",
            "left": {"type": "price", "field": "close"},
            "right": {"type": "literal", "value": 101},
        })
        result = generate_signal(strategy, self.bars, generated_at=GENERATED_AT)
        self.assertEqual(result["direction"], "long")

    def test_indicator_warmup_never_becomes_a_signal(self):
        strategy = strategy_with_rules(
            {"type": "comparison", "operator": "gt",
             "left": {"type": "indicator", "indicator_id": "ema", "output": "value"},
             "right": {"type": "literal", "value": 0}},
            indicators=[{"id": "ema", "type": "ema", "parameters": {"period": 3}}],
        )
        result = generate_signal(strategy, self.bars, generated_at=GENERATED_AT)
        self.assertEqual(result["direction"], "none")

    def test_signal_id_is_deterministic_for_same_strategy_bar_and_direction(self):
        strategy = strategy_with_rules({"type": "literal", "value": True})
        first = generate_signal(strategy, self.bars, generated_at=GENERATED_AT)
        second = generate_signal(strategy, self.bars, generated_at=GENERATED_AT)
        self.assertEqual(first["signal_id"], second["signal_id"])
        self.assertEqual(first, second)

    def test_requires_explicit_generation_time_and_two_bars(self):
        strategy = strategy_with_rules({"type": "literal", "value": True})
        with self.assertRaisesRegex(SignalEngineError, "generated_at"):
            generate_signal(strategy, self.bars)
        with self.assertRaisesRegex(SignalEngineError, "two"):
            generate_signal(strategy, self.bars[:1], generated_at=GENERATED_AT)

    def test_rejects_unsupported_session_filters_instead_of_ignoring_them(self):
        strategy = strategy_with_rules({"type": "literal", "value": True})
        strategy["session_filters"] = [{"name": "London", "timezone": "Europe/London",
                                        "start": "08:00", "end": "12:00"}]
        with self.assertRaisesRegex(SignalEngineError, "session filters"):
            generate_signal(strategy, self.bars, generated_at=GENERATED_AT)


if __name__ == "__main__":
    unittest.main()
