"""Static integration contract for the MT5 EA journal write ordering.

These checks do not replace MetaEditor compilation or MT5 demo execution.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EA = (ROOT / "mt5" / "Rava_XAUUSD_Demo_Execution_Collector.mq5").read_text(
    encoding="utf-8"
)


class MT5EAJournalIntegrationTests(unittest.TestCase):
    def test_ea_includes_event_serializer_and_wire_writer(self):
        self.assertIn('#include "Rava_Journal_Event.mqh"', EA)
        self.assertIn('#include "Rava_Journal_Wire.mqh"', EA)

    def test_each_request_is_prepared_before_broker_submission(self):
        entry = EA[EA.index("void TrySubmitExperiment()"):EA.index("int OnInit()")]
        self.assertIn("AppendPreparedRequest(", entry)
        self.assertLess(entry.index("AppendPreparedRequest("), entry.index("g_trade.Buy("))
        self.assertLess(entry.index("AppendPreparedRequest("), entry.index("g_trade.Sell("))
        self.assertIn("if(!AppendPreparedRequest(", entry)

    def test_timed_exit_is_prepared_before_position_close(self):
        close = EA[EA.index("bool SubmitTimedClose("):EA.index("void ManageOurPosition()")]
        self.assertIn("AppendPreparedRequest(", close)
        self.assertLess(close.index("AppendPreparedRequest("), close.index("OrderSend(request, result)"))

    def test_order_binding_is_journaled_after_acceptance(self):
        entry = EA[EA.index("void TrySubmitExperiment()"):EA.index("int OnInit()")]
        self.assertIn("AppendOrderBound(", entry)
        self.assertGreater(entry.index("AppendOrderBound("), entry.index("g_trade.Buy("))
        self.assertGreater(entry.index("AppendOrderBound("), entry.index("g_trade.Sell("))

    def test_each_fill_is_journaled_before_csv_export(self):
        handler = EA[EA.index("void OnTradeTransaction("):]
        self.assertIn("AppendDealRecorded(", handler)
        self.assertLess(handler.index("AppendDealRecorded("), handler.index("AppendFill("))

    def test_snapshot_retains_request_correlation(self):
        snapshot = EA[EA.index("struct QuoteSnapshot"):EA.index("QuoteSnapshot g_snapshots")]
        self.assertIn("local_request_id", snapshot)
        self.assertIn("client_tag", snapshot)

    def test_experiments_remain_disabled_by_default(self):
        self.assertIn("input bool   EnableDemoExperiments       = false;", EA)



    def test_request_identity_uses_persistent_monotonic_sequence(self):
        identity = EA[EA.index("bool CreateRequestIdentity("):EA.index("bool AppendJournalEvent(")]
        self.assertIn("GlobalVariableSetOnCondition(", identity)
        self.assertIn("GlobalVariablesFlush();", identity)
        self.assertIn("RequestSequenceKey()", identity)

    def test_entry_comment_carries_the_generated_correlation_tag(self):
        entry = EA[EA.index("void TrySubmitExperiment()"):EA.index("int OnInit()")]
        self.assertIn('g_trade.Buy(LotsPerExperiment, _Symbol, 0.0, stop_loss, 0.0, client_tag)', entry)
        self.assertIn('g_trade.Sell(LotsPerExperiment, _Symbol, 0.0, stop_loss, 0.0, client_tag)', entry)


    def test_existing_journal_blocks_arming_until_reconciliation_exists(self):
        on_init = EA[EA.index("int OnInit()"):EA.index("void OnDeinit(")]
        self.assertIn("HasPriorJournalRecords()", on_init)
        self.assertIn("startup reconciliation is not yet implemented", on_init)

    def test_rejected_prepared_requests_halt_the_current_ea(self):
        entry = EA[EA.index("void TrySubmitExperiment()"):EA.index("int OnInit()")]
        close = EA[EA.index("bool SubmitTimedClose("):EA.index("void ManageOurPosition()")]
        self.assertIn("g_halted = true; // Prepared intent remains unresolved", entry)
        self.assertIn("g_halted = true; // Prepared intent remains unresolved", close)


    def test_timed_exit_uses_comment_bearing_exact_position_request(self):
        close = EA[EA.index("bool SubmitTimedClose("):EA.index("void ManageOurPosition()")]
        self.assertIn("request.position = ticket;", close)
        self.assertIn("request.comment = client_tag;", close)
        self.assertIn("request.type_filling = ORDER_FILLING_FOK;", close)
        self.assertIn("OrderSend(request, result)", close)
        self.assertNotIn("g_trade.PositionClose(", close)

    def test_timed_exit_requires_supported_fok_before_preparing_intent(self):
        close = EA[EA.index("bool SubmitTimedClose("):EA.index("void ManageOurPosition()")]
        self.assertIn("IsFokCloseSupported()", close)
        self.assertLess(close.index("IsFokCloseSupported()"), close.index("AppendPreparedRequest("))
        helper = EA[EA.index("bool IsFokCloseSupported()"):EA.index("bool ValidateConfiguration()")]
        self.assertIn("SYMBOL_TRADE_EXECUTION_REQUEST", helper)
        self.assertIn("SYMBOL_TRADE_EXECUTION_INSTANT", helper)
        self.assertIn("SYMBOL_FILLING_MODE", helper)
        self.assertIn("SYMBOL_FILLING_FOK", helper)


    def test_timed_close_is_not_submitted_twice_while_pending(self):
        self.assertIn("bool   g_timed_close_submitted = false;", EA)
        close = EA[EA.index("bool SubmitTimedClose("):EA.index("void ManageOurPosition()")]
        manage = EA[EA.index("void ManageOurPosition()"):EA.index("void TrySubmitExperiment()")]
        self.assertIn("g_timed_close_submitted = true;", close)
        self.assertIn("!g_timed_close_submitted", manage)

if __name__ == "__main__":
    unittest.main()
