import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

from validate import validate_strategy


class StrategySpecificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (ROOT / "strategy-spec" / "examples" / "xauusd_m5_research.json").open() as f:
            cls.valid_strategy = json.load(f)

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
        strategy["entry_rules"]["long"]["right"]["indicator_id"] = "missing-indicator"
        self.assertTrue(any("unknown indicator" in e for e in validate_strategy(strategy)))

    def test_exactly_four_partial_exit_stages_are_required(self):
        strategy = json.loads(json.dumps(self.valid_strategy))
        strategy["partial_exits"].pop()
        self.assertTrue(validate_strategy(strategy))


if __name__ == "__main__":
    unittest.main()
