import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from jsonschema import Draft202012Validator

from validate import validate_strategy


class StrategySpecificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (ROOT / "strategy-spec" / "examples" / "xauusd_m5_research.json").open() as f:
            cls.valid_strategy = json.load(f)

    def test_all_json_schemas_are_valid_draft_2020_12(self):
        for schema_path in (ROOT / "strategy-spec" / "schema", ROOT / "contracts"):
            for path in schema_path.glob("*.schema.json"):
                with path.open(encoding="utf-8") as source:
                    Draft202012Validator.check_schema(json.load(source))

    def test_valid_xauusd_example_is_accepted(self):
        self.assertEqual(validate_strategy(self.valid_strategy), [])

    def test_unknown_top_level_property_is_rejected(self):
        strategy = dict(self.valid_strategy)
        strategy["broker_password"] = "must-never-be-part-of-a-strategy"
        self.assertTrue(validate_strategy(strategy))

    def test_partial_exit_percentages_must_total_100(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["partial_exits"][0]["close_percent"] = 20
        self.assertTrue(any("sum to 100" in e for e in validate_strategy(strategy)))

    def test_partial_exit_targets_must_be_increasing(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["partial_exits"][2]["target"]["value"] = 1.5
        self.assertTrue(any("strictly increasing" in e for e in validate_strategy(strategy)))

    def test_indicator_references_must_resolve(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["entry_rules"]["long"]["operands"][0]["right"]["indicator_id"] = "missing-indicator"
        self.assertTrue(any("unknown indicator" in e for e in validate_strategy(strategy)))

    def test_exactly_four_partial_exit_stages_are_required(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["partial_exits"].pop()
        self.assertTrue(validate_strategy(strategy))

    def test_duplicate_indicator_ids_are_rejected(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["indicators"][1]["id"] = strategy["indicators"][0]["id"]
        self.assertTrue(any("indicator ids must be unique" in e for e in validate_strategy(strategy)))

    def test_macd_requires_fast_slow_and_signal_periods(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["indicators"].append({
            "id": "macd_main",
            "type": "macd",
            "parameters": {"fast_period": 12, "slow_period": 26}
        })
        self.assertTrue(any("signal_period" in e for e in validate_strategy(strategy)))

    def test_macd_fast_period_must_be_less_than_slow_period(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["indicators"].append({
            "id": "macd_main",
            "type": "macd",
            "parameters": {"fast_period": 26, "slow_period": 12, "signal_period": 9}
        })
        self.assertTrue(any("fast_period < slow_period" in e for e in validate_strategy(strategy)))

    def test_bollinger_bands_requires_period(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["indicators"].append({
            "id": "bands",
            "type": "bollinger_bands",
            "parameters": {"deviation": 2}
        })
        self.assertTrue(any("period" in e for e in validate_strategy(strategy)))

    def test_fixed_lot_mode_does_not_require_risk_percent(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["risk"]["sizing_method"] = "fixed_lot"
        strategy["risk"]["fixed_lot"] = 0.1
        strategy["risk"].pop("risk_percent")
        self.assertEqual(validate_strategy(strategy), [])


if __name__ == "__main__":
    unittest.main()
