"""Static safety contracts for the MT5 collector's event handler.

These checks do not replace MetaEditor compilation or MT5 runtime validation.
They prevent source edits from silently weakening fail-closed behavior when
broker history cannot be read or an owned deal cannot be correlated.
"""
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EA_PATH = ROOT / "mt5" / "Rava_XAUUSD_Demo_Execution_Collector.mq5"


class MT5CollectorEventSafetyContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = EA_PATH.read_text(encoding="utf-8")
        marker = "void OnTradeTransaction("
        if marker not in cls.source:
            raise AssertionError("MT5 trade transaction handler is missing")
        cls.handler = cls.source.split(marker, 1)[1]

    def test_unavailable_deal_history_halts_collector(self):
        self.assertRegex(
            self.handler,
            r"if\s*\(!HistoryDealSelect\(trans\.deal\)\)\s*"
            r"\{[\s\S]*?g_halted\s*=\s*true;",
            "An unreadable deal must halt new experiments rather than be silently dropped.",
        )

    def test_unmatched_owned_deal_halts_collector(self):
        self.assertRegex(
            self.handler,
            r"if\s*\(snapshot_index\s*<\s*0\)\s*"
            r"\{[^}]*g_halted\s*=\s*true;",
            "An owned deal without its pre-submission quote snapshot must fail closed.",
        )


if __name__ == "__main__":
    unittest.main()
