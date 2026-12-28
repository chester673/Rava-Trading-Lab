"""Fail-closed contracts for MT5 position enumeration.

These source checks complement, but do not replace, MetaEditor/terminal tests.
"""
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EA = ROOT / "mt5" / "Rava_XAUUSD_Demo_Execution_Collector.mq5"


class MT5PositionEnumerationSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = EA.read_text(encoding="utf-8")

    def function_body(self, signature, next_signature):
        self.assertIn(signature, self.source)
        self.assertIn(next_signature, self.source)
        return self.source.split(signature, 1)[1].split(next_signature, 1)[0]

    def test_configuration_rejects_netting_accounts_for_position_isolation(self):
        body = self.function_body(
            "bool ValidateConfiguration()",
            "bool LoadPersistentCount()",
        )
        self.assertIn("ACCOUNT_MARGIN_MODE", body)
        self.assertIn("ACCOUNT_MARGIN_MODE_RETAIL_HEDGING", body)
        self.assertRegex(body, r"margin_mode\s*!=\s*ACCOUNT_MARGIN_MODE_RETAIL_HEDGING")
        self.assertRegex(body, r"return false")

    def test_entry_gate_distinguishes_position_found_from_enumeration_failure(self):
        body = self.function_body(
            "bool HasAnyPositionOnSymbol(",
            "bool CountOurPositions(",
        )
        self.assertIn("bool &has_position", body)
        self.assertRegex(body, r"PositionGetTicket\(i\)\s*;")
        self.assertRegex(body, r"ticket\s*==\s*0")
        self.assertIn("PositionGetString(POSITION_SYMBOL,", body)
        self.assertRegex(body, r"g_halted\s*=\s*true")
        self.assertRegex(body, r"return false")
        self.assertIn("has_position = true", body)

    def test_timed_close_reconciliation_requires_successful_owned_position_count(self):
        body = self.function_body(
            "bool RefreshTimedCloseState()",
            "void ManageOurPosition()",
        )
        self.assertIn("CountOurPositions(remaining_positions)", body)
        self.assertRegex(body, r"if\s*\(!CountOurPositions\(remaining_positions\)\)\s*return false;")
        self.assertIn("if(remaining_positions > 0)", body)

    def test_entry_submission_aborts_when_position_enumeration_is_unreliable(self):
        body = self.function_body(
            "void TrySubmitExperiment()",
            "void OnTimer()",
        )
        self.assertIn("HasAnyPositionOnSymbol(has_position)", body)
        self.assertRegex(body, r"if\s*\(!HasAnyPositionOnSymbol\(has_position\)\)\s*return;")
        self.assertIn("if(has_position)", body)

    def test_owned_position_count_distinguishes_empty_from_enumeration_failure(self):
        body = self.function_body(
            "bool CountOurPositions(",
            "bool SubmitTimedClose(",
        )
        self.assertIn("int &count", body)
        self.assertRegex(body, r"PositionGetTicket\(i\)")
        self.assertRegex(body, r"ticket\s*==\s*0")
        self.assertIn("PositionGetString(POSITION_SYMBOL,", body)
        self.assertIn("PositionGetInteger(POSITION_MAGIC,", body)
        self.assertRegex(body, r"g_halted\s*=\s*true")
        self.assertRegex(body, r"return false")
        self.assertRegex(body, r"count\+\+")

    def test_timed_close_requires_selected_position_and_checked_type_volume(self):
        body = self.function_body(
            "bool SubmitTimedClose(",
            "bool RefreshTimedCloseState(",
        )
        self.assertRegex(body, r"if\\s*\\(!PositionSelectByTicket\\(ticket\\)\\)")
        self.assertIn("PositionGetInteger(POSITION_TYPE, position_type_value)", body)
        self.assertIn("PositionGetDouble(POSITION_VOLUME, position_volume)", body)
        self.assertRegex(body, r"g_halted\\s*=\\s*true")
        self.assertRegex(body, r"return false")

    def test_timed_exit_management_halts_on_unreadable_position_properties(self):
        body = self.function_body(
            "void ManageOurPosition()",
            "void TrySubmitExperiment()",
        )
        self.assertRegex(body, r"ticket\s*==\s*0")
        self.assertIn("PositionGetString(POSITION_SYMBOL,", body)
        self.assertIn("PositionGetInteger(POSITION_MAGIC,", body)
        self.assertIn("PositionGetInteger(POSITION_TIME,", body)
        self.assertRegex(body, r"g_halted\s*=\s*true")
        self.assertRegex(body, r"return")


if __name__ == "__main__":
    unittest.main()
