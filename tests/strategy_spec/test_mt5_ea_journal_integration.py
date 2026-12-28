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

    def test_accepted_entry_and_timed_exit_requests_are_exported_after_journaling(self):
        entry = EA[EA.index("void TrySubmitExperiment()"):EA.index("int OnInit()")]
        close = EA[EA.index("bool SubmitTimedClose("):EA.index("bool RefreshTimedCloseState(")]

        self.assertIn("AppendRequest(", entry)
        self.assertGreater(entry.index("AppendRequest("), entry.index("AddSnapshot("))
        compact_entry = "".join(entry.split())
        self.assertIn(
            'AppendRequest(order_id,side,"entry",tick.bid,tick.ask,LotsPerExperiment,request_time)',
            compact_entry
        )

        self.assertIn("AppendRequest(", close)
        self.assertGreater(close.index("AppendRequest("), close.index("AddSnapshot("))
        compact_close = "".join(close.split())
        self.assertIn(
            'AppendRequest(order_id,side,"timed_exit",tick.bid,tick.ask,position_volume,request_time)',
            compact_close
        )


    def test_timed_exit_is_prepared_before_position_close(self):
        close = EA[EA.index("bool SubmitTimedClose("):EA.index("void ManageOurPosition()")]
        self.assertIn("AppendPreparedRequest(", close)
        self.assertLess(close.index("AppendPreparedRequest("), close.index("OrderSend(request, result)"))

    def test_order_binding_is_journaled_after_acceptance(self):
        entry = EA[EA.index("void TrySubmitExperiment()"):EA.index("int OnInit()")]
        self.assertIn("AppendOrderBound(", entry)
        self.assertGreater(entry.index("AppendOrderBound("), entry.index("g_trade.Buy("))
        self.assertGreater(entry.index("AppendOrderBound("), entry.index("g_trade.Sell("))

    def test_csv_appenders_report_write_and_size_failures(self):
        for function_name, next_function in (
            ("bool AppendRequest(", "bool AppendFill("),
            ("bool AppendFill(", "bool HasAnyPositionOnSymbol("),
        ):
            writer = EA[EA.index(function_name):EA.index(next_function)]
            self.assertIn("FileWrite(", writer)
            self.assertIn("GetLastError()", writer)
            self.assertIn("FileSize(handle)", writer)
            self.assertIn("return false;", writer)


    def test_prepared_request_persists_the_exact_server_utc_offset(self):
        prepared = EA[EA.index("bool AppendPreparedRequest("):EA.index("bool AppendOrderBound(")]
        self.assertIn("server_utc_offset_seconds", prepared)
        self.assertIn('event.server_utc_offset_seconds = IntegerToString(server_utc_offset_seconds)', prepared)
        self.assertIn("ServerUtcOffsetSeconds()", EA)
        self.assertIn("IsoUtcWithOffset(TimeTradeServer(),", EA)

    def test_live_deal_captures_execution_utc_separately_from_observation_time(self):
        handler = EA[EA.index("void OnTradeTransaction("):]
        self.assertIn("ServerUtcOffsetSeconds()", handler)
        self.assertIn("IsoUtcFromServerMilliseconds(", handler)
        self.assertIn("string event_time = CurrentUtcIso()", handler)
        entry_writer = EA[EA.index("bool AppendDealRecorded("):EA.index("bool AppendPositionExitRecorded(")]
        exit_writer = EA[EA.index("bool AppendPositionExitRecorded("):EA.index("bool HasPriorJournalRecords(")]
        self.assertIn("deal_time_utc", entry_writer)
        self.assertIn("deal_server_utc_offset_seconds", entry_writer)
        self.assertIn("deal_time_utc", exit_writer)
        self.assertIn("deal_server_utc_offset_seconds", exit_writer)
        self.assertIn("AppendPositionExitRecorded(", handler)
        self.assertNotIn("IsoUtc((datetime)(deal_time_msc / 1000))", handler)
        self.assertLess(handler.index("AppendDealRecorded("), handler.index("AppendFill("))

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


    def test_on_init_runs_native_recovery_before_loading_state_or_timer(self):
        on_init = EA[EA.index("int OnInit()"):EA.index("void OnDeinit(")]
        self.assertIn("RavaRunNativeStartupRecovery(", on_init)
        self.assertLess(on_init.index("RavaRunNativeStartupRecovery("),
                        on_init.index("LoadPersistentCount("))
        self.assertLess(on_init.index("RavaRunNativeStartupRecovery("),
                        on_init.index("EventSetTimer("))
        self.assertNotIn("startup reconciliation is not yet implemented", on_init)

    def test_on_init_restores_snapshots_and_timed_close_before_timer(self):
        on_init = EA[EA.index("int OnInit()"):EA.index("void OnDeinit(")]
        self.assertIn("recovery.snapshots", on_init)
        self.assertIn("recovery.timed_close_submitted", on_init)
        self.assertLess(on_init.index("recovery.snapshots"), on_init.index("EventSetTimer("))
        self.assertLess(on_init.index("recovery.timed_close_submitted"), on_init.index("EventSetTimer("))

    def test_disabled_mode_skips_recovery_and_order_workflow(self):
        on_init = EA[EA.index("int OnInit()"):EA.index("void OnDeinit(")]
        disabled = on_init.index("if(!EnableDemoExperiments)")
        recovery = on_init.index("RavaRunNativeStartupRecovery(")
        self.assertLess(disabled, recovery)
        self.assertLess(on_init.index("return INIT_SUCCEEDED;", disabled), recovery)

    def test_startup_recovery_is_a_fail_closed_ordered_pipeline(self):
        startup_path = ROOT / "mt5" / "Rava_Journal_Startup.mqh"
        self.assertTrue(startup_path.exists())
        startup = startup_path.read_text(encoding="utf-8")
        steps = [
            "RavaJournalReplay(",
            "RavaCollectBrokerHistory(",
            "RavaReconcileBrokerSnapshot(",
            "RavaJournalReplay(",
            "RavaNativeBuildRuntimeState(",
            "RavaRebuildRecoveredCsvs("
        ]
        positions = []
        cursor = 0
        for step in steps:
            position = startup.find(step, cursor)
            self.assertNotEqual(position, -1, f"missing or out-of-order startup step: {step}")
            positions.append(position)
            cursor = position + len(step)
        self.assertEqual(positions, sorted(positions))
        self.assertIn("return false;", startup)
        for forbidden in ("OrderSend(", ".Buy(", ".Sell(", "PositionClose("):
            self.assertNotIn(forbidden, startup)

    def test_native_recovery_header_restores_only_correlated_active_exit(self):
        recovery = (ROOT / "mt5" / "Rava_Journal_Recovery.mqh").read_text(encoding="utf-8")
        self.assertIn("RavaRecoveredQuoteSnapshot", recovery)
        self.assertIn("timed_close_submitted", recovery)
        self.assertIn("RavaNativeBuildRuntimeState(", recovery)
        active_branch = recovery[recovery.index("if(candidate.is_active)"):
                                 recovery.index("if(candidate.order_state == ORDER_STATE_FILLED)")]
        self.assertIn('prepared.role == "timed_exit"', active_branch)
        self.assertIn("RAVA_NATIVE_RECOVERY_UNRESOLVED", active_branch)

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

    def test_timed_close_returns_false_when_utc_timestamp_is_invalid(self):
        close = EA[EA.index("bool SubmitTimedClose("):EA.index("bool RefreshTimedCloseState(")]
        invalid_timestamp = close[
            close.index("if(!ParseIsoUtc(request_time, request_time_utc))"):
            close.index("string local_request_id, client_tag")
        ]
        self.assertIn("g_halted = true;", invalid_timestamp)
        self.assertIn("return false;", invalid_timestamp)
        self.assertNotRegex(invalid_timestamp, r"(?m)^\s*return\s*;\s*$")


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

    def test_persistent_cooldown_is_saved_before_count(self):
        persist = EA[EA.index("bool PersistCount()"):EA.index("string RequestSequenceKey()")]
        self.assertLess(
            persist.index("GlobalVariableSet(LastEntryKey()"),
            persist.index("GlobalVariableSet(CountKey()")
        )

    def test_timed_close_manager_waits_when_order_state_is_not_final(self):
        manage = EA[EA.index("void ManageOurPosition()"):EA.index("void TrySubmitExperiment()")]
        self.assertRegex(
            manage,
            r"if\s*\(\s*!RefreshTimedCloseState\(\)\s*\|\|\s*g_halted\s*\)\s*return\s*;"
        )

    def test_terminal_nonfilled_timed_close_halts_without_retry(self):
        refresh = EA[EA.index("bool RefreshTimedCloseState()"):EA.index("void ManageOurPosition()")]
        self.assertIn("ORDER_STATE_CANCELED", refresh)
        self.assertIn("ORDER_STATE_REJECTED", refresh)
        self.assertIn("ORDER_STATE_EXPIRED", refresh)
        self.assertIn("g_halted = true;", refresh)
        self.assertIn("return false;", refresh)

    def test_filled_timed_close_requires_position_to_be_gone(self):
        refresh = EA[EA.index("bool RefreshTimedCloseState()"):EA.index("void ManageOurPosition()")]
        self.assertIn("close_state == ORDER_STATE_FILLED", refresh)
        self.assertIn("CountOurPositions(remaining_positions)", refresh)
        self.assertIn("g_halted = true;", refresh)


    def test_entry_cooldown_timestamp_is_parsed_from_the_exact_journal_request_time(self):
        entry = EA[EA.index("void TrySubmitExperiment()"):EA.index("int OnInit()")]
        parse = entry.index("ParseIsoUtc(request_time, request_time_utc)")
        prepare = entry.index("AppendPreparedRequest(")
        self.assertIn("datetime request_time_utc = 0;", entry)
        self.assertLess(parse, prepare)
        self.assertRegex(entry, r"g_last_entry_time\s*=\s*request_time_utc")


    def test_persistent_entry_count_must_exactly_match_recovered_journal(self):
        load = EA[EA.index("bool LoadPersistentCount()"):EA.index("bool PersistCount()")]
        self.assertRegex(
            load,
            r"g_experiments_sent\s*!=\s*g_recovered_entry_request_count"
        )

    def test_native_recovery_exposes_latest_entry_request_utc(self):
        recovery = (ROOT / "mt5" / "Rava_Journal_Recovery.mqh").read_text(encoding="utf-8")
        result = recovery[
            recovery.index("struct RavaRecoveryResult"):
            recovery.index("string RavaNativeOrderSide(")
        ]
        builder = recovery[
            recovery.index("bool RavaNativeBuildRuntimeState("):
            recovery.index("bool RavaNativeHasDeal(")
        ]
        self.assertIn("last_entry_request_time_utc", result)
        self.assertIn('prepared.role == "entry"', builder)
        self.assertIn("prepared.request_time_utc", builder)
        self.assertIn("result.last_entry_request_time_utc", builder)

    def test_persistent_cooldown_uses_exact_journal_utc_timestamp(self):
        load = EA[EA.index("bool LoadPersistentCount()"):EA.index("bool PersistCount()")]
        entry = EA[EA.index("void TrySubmitExperiment()"):EA.index("int OnInit()")]
        self.assertIn("last_entry_request_time_utc", load)
        self.assertIn("TimeGMT()", entry)
        self.assertNotIn("(TimeCurrent() - g_last_entry_time)", entry)
        self.assertIn("request_time", entry)
        self.assertRegex(entry, r"g_last_entry_time\s*=\s*.*request_time")

    def test_live_position_enumeration_requires_exact_position_identifier_lineage(self):
        count_positions = EA[EA.index("bool CountOurPositions("):EA.index("bool SubmitTimedClose(")]
        manage_position = EA[EA.index("void ManageOurPosition("):EA.index("void TrySubmitExperiment(")]
        init = EA[EA.index("int OnInit("):EA.index("void OnDeinit(")]
        self.assertIn("POSITION_IDENTIFIER", count_positions)
        self.assertIn("FindEntrySnapshotByPositionId", count_positions)
        self.assertIn("POSITION_IDENTIFIER", manage_position)
        self.assertIn("FindEntrySnapshotByPositionId", manage_position)
        self.assertIn("CountOurPositions(verified_owned_positions)", init)


    def test_live_exit_without_snapshot_runs_exact_broker_history_recovery(self):
        self.assertIn("bool RecoverUnmatchedLiveExit(", EA)
        helper_start = EA.index("bool RecoverUnmatchedLiveExit(")
        helper_end = EA.index("void OnTradeTransaction(", helper_start)
        helper = EA[helper_start:helper_end]
        handler = EA[EA.index("void OnTradeTransaction("):]
        missing_parent = handler.index("if(!FindEntrySnapshotByPositionId(position_id, parent_index))")
        recovery_call = handler.index("RecoverUnmatchedLiveExit(", missing_parent)
        self.assertLess(missing_parent, recovery_call)
        self.assertIn("RavaRunNativeStartupRecovery(", helper)
        self.assertIn("RavaJournalReplay(", helper)
        self.assertIn('event.event_type != "POSITION_EXIT_RECORDED"', helper)
        self.assertIn("event.deal_id != (string)deal_id", helper)
        self.assertIn("position_id", helper)
        self.assertIn("g_snapshots", helper)
        self.assertIn("g_halted = true;", helper)
        self.assertNotRegex(
            handler[missing_parent:handler.index("const QuoteSnapshot parent_entry", missing_parent)],
            r"(?s)if\s*\(magic\s*==\s*MagicNumber\s*\).*?return\s*;"
        )




if __name__ == "__main__":
    unittest.main()
