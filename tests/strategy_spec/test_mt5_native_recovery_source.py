"""Source-contract tests for the native MQL5 journal recovery reader.

These checks complement, but do not replace, MetaEditor compilation and MT5
terminal golden-script execution.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RECOVERY = ROOT / "mt5" / "Rava_Journal_Recovery.mqh"
EVENT = ROOT / "mt5" / "Rava_Journal_Event.mqh"
GOLDEN = ROOT / "mt5" / "tests" / "Rava_Journal_Recovery_Golden.mq5"


class NativeJournalReaderSourceTests(unittest.TestCase):
    def recovery_source(self):
        self.assertTrue(
            RECOVERY.is_file(),
            "native recovery reader is missing: mt5/Rava_Journal_Recovery.mqh",
        )
        return RECOVERY.read_text(encoding="utf-8")

    def test_reader_exposes_replay_and_semantic_validation_interfaces(self):
        source = self.recovery_source()
        self.assertIn("bool RavaJournalReplay(", source)
        self.assertIn("bool RavaJournalValidateReplay(", source)
        self.assertIn("RavaJournalReplayResult", source)
        self.assertIn("valid_byte_boundary", source)
        self.assertIn("incomplete_final_record", source)

    def test_reader_validates_binary_frame_length_digest_and_schema(self):
        source = self.recovery_source()
        for token in (
            "FileReadArray",
            "CRYPT_HASH_SHA256",
            "CryptEncode",
            "RAVA_JOURNAL_SCHEMA_VERSION",
            "RAVA_JOURNAL_EVENT_FIELD_COUNT_V1 24",
            "RAVA_JOURNAL_EVENT_FIELD_COUNT_V2 28",
            "RAVA_JOURNAL_EVENT_FIELD_COUNT_V3 33",
            "suffix_v1",
            "suffix_v2",
            "suffix_v3",
            "schema_version",
            "CP_UTF8",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)

    def test_reader_distinguishes_torn_tail_from_complete_record_corruption(self):
        source = self.recovery_source()
        self.assertIn("incomplete_final_record", source)
        self.assertIn("valid_byte_boundary", source)
        self.assertRegex(source, r"(?i)(torn|incomplete).{0,100}(tail|record)")
        self.assertRegex(source, r"(?i)(checksum|digest).{0,100}(mismatch|invalid|fail)")

    def test_semantic_replay_rejects_conflicting_ids_and_invalid_event_order(self):
        source = self.recovery_source()
        for token in (
            "event_id",
            "local_request_id",
            "ORDER_BOUND",
            "ORDER_RECOVERED",
            "DEAL_RECORDED",
            "REQUEST_STATE",
            "RavaJournalEventContractValid",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)
        self.assertRegex(source, r"(?i)(duplicate|conflict).{0,100}(event|deal|order)")

    def test_reader_is_read_only_and_has_an_order_free_golden_script(self):
        source = self.recovery_source()
        for forbidden in (
            "OrderSend(",
            "CTrade.Buy(",
            "CTrade.Sell(",
            "PositionClose(",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)
        self.assertTrue(
            GOLDEN.is_file(),
            "native journal recovery golden script is missing",
        )

    def test_broker_snapshot_exposes_active_orders_history_and_deals(self):
        source = self.recovery_source()
        for token in (
            "struct RavaBrokerOrder",
            "struct RavaBrokerDeal",
            "class RavaBrokerSnapshot",
            "active_orders",
            "historical_orders",
            "historical_deals",
            "bool RavaCollectBrokerHistory(",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)

    def test_broker_snapshot_checks_history_selection_and_all_property_reads(self):
        source = self.recovery_source()
        for token in (
            "HistorySelect(0, TimeCurrent())",
            "OrdersTotal()",
            "OrderGetTicket(",
            "HistoryOrdersTotal()",
            "HistoryOrderGetTicket(",
            "HistoryDealsTotal()",
            "HistoryDealGetTicket(",
            "OrderGetString(",
            "OrderGetInteger(",
            "OrderGetDouble(",
            "HistoryOrderGetString(",
            "HistoryOrderGetInteger(",
            "HistoryOrderGetDouble(",
            "HistoryDealGetString(",
            "HistoryDealGetInteger(",
            "HistoryDealGetDouble(",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)

    def test_broker_history_enumeration_does_not_reset_selected_lists(self):
        source = self.recovery_source()
        self.assertNotIn("HistoryOrderSelect(", source)
        self.assertNotIn("HistoryDealSelect(", source)
        self.assertRegex(source, r"(?i)(zero|0).{0,80}(ticket|history)")
        self.assertRegex(source, r"(?i)(property|read).{0,100}(fail|failed|unavailable)")

    def test_event_contract_validates_v2_timestamp_provenance(self):
        source = EVENT.read_text(encoding="utf-8")
        for token in (
            "RavaJournalV2MetadataValid",
            "RavaJournalParseUtcOffset",
            "RavaJournalParseCanonicalUtcMilliseconds",
            'event.deal_time_utc_status == "unknown"',
            'event.deal_time_utc_status != "observed"',
            "expected_utc_milliseconds == observed_utc_milliseconds",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)

    def test_event_serializer_preserves_utf16_surrogate_pairs(self):
        source = EVENT.read_text(encoding="utf-8")
        self.assertRegex(source, r"(?i)(surrogate|high_surrogate|low_surrogate)")
        self.assertRegex(source, r"(?i)(0xd800|55296)")
        self.assertRegex(source, r"(?i)(0xdc00|56320)")

    def test_native_reconciliation_uses_exact_ticket_or_unique_client_tag(self):
        source = self.recovery_source()
        for token in (
            "bool RavaReconcileBrokerSnapshot(",
            "active_orders",
            "historical_orders",
            "client_tag",
            "RAVA_NATIVE_RECOVERY_AMBIGUOUS",
            "ORDER_RECOVERED",
            "DEAL_RECORDED",
            "RavaJournalAppendCanonicalEvent",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)
        self.assertRegex(source, r"(?i)(exact|ticket).{0,120}(match|correlat)")
        self.assertRegex(source, r"(?i)(ambiguous|multiple).{0,120}(order|candidate)")

    def test_native_reconciliation_checks_side_magic_volume_and_partial_fills(self):
        source = self.recovery_source()
        for token in (
            "magic_number",
            "initial_volume",
            "current_volume",
            "DEAL_TYPE_BUY",
            "DEAL_TYPE_SELL",
            "ORDER_STATE_FILLED",
            "RAVA_NATIVE_RECOVERY_VOLUME_MISMATCH",
            "filled_volume",
            "requested_volume_lots",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)

    def test_native_recovery_validates_deal_entry_against_request_role(self):
        source = self.recovery_source()
        self.assertIn("long entry_type;", source)
        reader = source[
            source.index("bool RavaReadHistoricalBrokerDeal("):
            source.index("bool RavaCollectBrokerHistory(")
        ]
        self.assertIn("HistoryDealGetInteger(ticket, DEAL_ENTRY, entry_type)", reader)
        self.assertIn("item.entry_type = entry_type", reader)
        reconcile = source[
            source.index("bool RavaReconcileBrokerSnapshot("):
            source.index("#endif // RAVA_JOURNAL_RECOVERY_MQH")
        ]
        self.assertIn("DEAL_ENTRY_IN", reconcile)
        self.assertIn("DEAL_ENTRY_OUT", reconcile)
        self.assertIn('prepared.role == "entry"', reconcile)
        self.assertIn('prepared.role == "timed_exit"', reconcile)

    def test_native_recovery_rejects_unclaimed_owned_symbol_deals(self):
        source = self.recovery_source()
        self.assertIn("bool RavaNativeValidateOwnedDealClaims(", source)
        helper = source[
            source.index("bool RavaNativeValidateOwnedDealClaims("):
            source.index("bool RavaReconcileBrokerSnapshot(")
        ]
        for token in ("snapshot.historical_deals", "expected_magic", "\"XAUUSD\"",
                      "claimed_order_tickets", "return false"):
            self.assertIn(token, helper)
        reconcile = source[
            source.index("bool RavaReconcileBrokerSnapshot("):
            source.index("#endif // RAVA_JOURNAL_RECOVERY_MQH")
        ]
        self.assertIn("RavaNativeValidateOwnedDealClaims(", reconcile)

    def test_native_reconciliation_is_read_only_except_append_only_journal(self):
        source = self.recovery_source()
        for forbidden in ("OrderSend(", "CTrade.Buy(", "CTrade.Sell(", "PositionClose("):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)
        self.assertIn("RavaJournalAppendCanonicalEvent", source)

    def test_native_reconciliation_refuses_to_append_after_a_torn_tail(self):
        source = self.recovery_source()
        self.assertIn("replay.incomplete_final_record", source)
        self.assertRegex(source, r"(?i)incomplete final append.{0,100}(must not|refus|behind)")


class NativeJournalCsvSourceTests(unittest.TestCase):
    CSV = ROOT / "mt5" / "Rava_Journal_Csv.mqh"
    RECOVERY = ROOT / "mt5" / "Rava_Journal_Recovery.mqh"
    GOLDEN = ROOT / "mt5" / "tests" / "Rava_Journal_Recovery_Golden.mq5"

    def recovery_source(self):
        self.assertTrue(self.RECOVERY.is_file(), "native recovery reader is missing")
        return self.RECOVERY.read_text(encoding="utf-8")

    def csv_source(self):
        self.assertTrue(
            self.CSV.is_file(),
            "native journal CSV exporter is missing: mt5/Rava_Journal_Csv.mqh",
        )
        return self.CSV.read_text(encoding="utf-8")

    def test_native_exporter_exposes_request_fill_and_combined_rebuild(self):
        source = self.csv_source()
        for token in (
            "bool RavaRebuildRequestCsv(",
            "bool RavaRebuildFillCsv(",
            "bool RavaRebuildRecoveredCsvs(",
            "RavaJournalReplayResult",
            "RavaNativeRecoveryState",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)

    def test_native_exporter_pins_python_csv_field_order(self):
        source = self.csv_source()
        request_fields = (
            "request_time_utc", "broker", "account_type", "account_mode",
            "symbol", "side", "role", "bid", "ask", "volume_lots",
            "pip_size", "order_id", "session", "volatility_regime",
        )
        fill_fields = (
            "timestamp", "broker", "account_type", "account_mode", "symbol",
            "session", "side", "execution_type", "bid", "ask", "reference_price",
            "fill_price", "spread_price", "volume_lots", "pip_size",
            "volatility_regime", "deal_id", "order_id", "order_role",
            "request_time_utc", "deal_time_msc", "deal_time_utc",
            "deal_server_utc_offset_seconds", "deal_time_utc_status",
        )
        for field in request_fields + fill_fields:
            with self.subTest(field=field):
                self.assertIn('"' + field + '"', source)
        self.assertIn("RAVA_REQUEST_CSV_FIELD_COUNT", source)
        self.assertIn("RAVA_FILL_CSV_FIELD_COUNT", source)

    def test_native_exporter_uses_utf8_binary_csv_escaping_and_lf(self):
        source = self.csv_source()
        for token in (
            "FILE_BIN",
            "CP_UTF8",
            "StringToCharArray",
            "RavaCsvEscapeField",
            "\\n",
            '""',
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)

    def test_native_exporter_projects_each_deal_event_independently(self):
        source = self.csv_source()
        self.assertIn('event_type != "DEAL_RECORDED"', source)
        self.assertIn("deal_id", source)
        self.assertIn("deal_time_msc", source)
        self.assertIn("RavaJournalReplayResult", source)

    def test_native_exporter_stages_both_files_before_replacing_destinations(self):
        source = self.csv_source()
        for token in (
            "Rava_XAUUSD_requests.csv.tmp",
            "Rava_XAUUSD_fills.csv.tmp",
            "FileMove(",
            "FileFlush(",
            "FileDelete(",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)
        self.assertRegex(source, r"(?s)RavaRebuildRecoveredCsvs\(.*?stage.*?request.*?stage.*?fill")

    def test_native_exporter_refuses_unresolved_or_torn_journal(self):
        source = self.csv_source()
        self.assertIn("incomplete_final_record", source)
        self.assertIn("unresolved_requests", source)
        self.assertRegex(source, r"(?is)(unresolved|incomplete).{0,120}(refus|fail|return false)")

    def test_native_exporter_is_deterministic_and_does_not_read_old_csv_rows(self):
        source = self.csv_source()
        self.assertIn("ArraySize(journal.events)", source)
        self.assertIn("FileOpen(", source)
        self.assertNotIn("FILE_READ", source)
        self.assertIn("RavaRebuildRecoveredCsvs(", source)


    def test_native_fill_projection_has_exactly_24_columns(self):
        source = self.csv_source()
        self.assertIn("#define RAVA_FILL_CSV_FIELD_COUNT 24", source)
        self.assertIn("RavaCsvBuildRow(fields, RAVA_FILL_CSV_FIELD_COUNT)", source)

    def test_native_fill_timestamp_is_observation_time_with_separate_execution_utc(self):
        source = self.csv_source()
        self.assertIn("deal_event.deal_time_msc", source)
        self.assertIn("fields[0] = deal_event.event_time_utc", source)
        self.assertIn("fields[21] = deal_event.deal_time_utc", source)
        self.assertIn("fields[22] = deal_event.deal_server_utc_offset_seconds", source)
        self.assertIn("fields[23] = deal_event.deal_time_utc_status", source)

    def test_recovered_deal_timestamp_remains_unknown_without_historical_offset(self):
        source = self.recovery_source()
        self.assertNotIn("RavaRecoveryDealTimestampUtc", source)
        self.assertIn("captured.event_time_utc = RavaRecoveryObservationUtc()", source)
        self.assertIn('captured.deal_time_utc = ""', source)
        self.assertIn('captured.deal_server_utc_offset_seconds = ""', source)
        self.assertIn('captured.deal_time_utc_status = "unknown"', source)
        self.assertIn("captured.deal_time_msc = (string)deal.time_msc", source)


    def test_order_free_golden_script_checks_native_csv_headers_and_escaping(self):
        golden = self.GOLDEN.read_text(encoding="utf-8")
        self.assertIn('#include "../Rava_Journal_Csv.mqh"', golden)
        self.assertIn("RavaCsvRequestHeader()", golden)
        self.assertIn("RavaCsvFillHeader()", golden)
        self.assertIn("RavaCsvEscapeField(", golden)
        self.assertNotIn("RavaRebuildRecoveredCsvs(", golden)


    def test_v3_position_exit_lineage_and_close_by_guards_are_present(self):
        source = self.recovery_source()
        for token in (
            "DEAL_POSITION_ID",
            "DEAL_REASON",
            "POSITION_EXIT_RECORDED",
            "one entry request maps to multiple position identifiers",
            "DEAL_ENTRY_OUT_BY",
            "owned position contains unsupported INOUT or close-by deal semantics",
            "claimed_entry_order_tickets",
            "claimed_timed_exit_position_ids",
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)



    def test_native_exit_csv_header_matches_python_projection_field_order(self):
        native = self.csv_source()
        header_start = native.index("string RavaCsvExitHeader()")
        header_end = native.index("bool RavaCsvWriteUtf8(", header_start)
        native_header = native[header_start:header_end]
        native_fields = re.findall(r'fields\[\d+\] = "([^"]+)";', native_header)

        python_source = (ROOT / "strategy-spec" / "mt5_execution_journal.py").read_text(encoding="utf-8")
        fields_start = python_source.index("_EXIT_FIELDS = (")
        fields_end = python_source.index("\n)", fields_start)
        python_fields = re.findall(r'"([^"]+)"', python_source[fields_start:fields_end])
        expected = (
            "timestamp", "broker", "account_type", "account_mode", "symbol",
            "position_id", "entry_local_request_id", "exit_local_request_id",
            "exit_order_id", "exit_deal_id", "deal_reason", "deal_reason_code",
            "position_side", "exit_side", "fill_price", "volume_lots",
            "deal_time_msc", "deal_time_utc", "deal_server_utc_offset_seconds",
            "deal_time_utc_status",
        )
        self.assertIn("#define RAVA_EXIT_CSV_FIELD_COUNT 20", native)
        self.assertEqual(tuple(native_fields), expected)
        self.assertEqual(tuple(python_fields), expected)


    def test_live_and_restart_recovery_fail_closed_on_unknown_owned_deal_entry_types(self):
        ea = (ROOT / "mt5" / "Rava_XAUUSD_Demo_Execution_Collector.mq5").read_text(encoding="utf-8")
        callback = ea[ea.index("void OnTradeTransaction("):]
        unknown_live_guard = callback[
            callback.index("if(entry_type != DEAL_ENTRY_OUT)"):
            callback.index("int parent_index = -1;")
        ]
        self.assertIn("FindEntrySnapshotByPositionId(position_id, unknown_entry_parent)", unknown_live_guard)
        self.assertIn("magic == MagicNumber", unknown_live_guard)

        recovery = self.recovery_source()
        exit_pass = recovery[
            recovery.index("for(int exit_index = 0;"):
            recovery.index("RavaJournalReplayResult final_replay;", recovery.index("for(int exit_index = 0;"))
        ]
        self.assertIn("exit_deal.entry_type != DEAL_ENTRY_IN", exit_pass)
        self.assertIn("exit_deal.entry_type != DEAL_ENTRY_OUT", exit_pass)
        self.assertIn("exit_deal.entry_type != DEAL_ENTRY_INOUT", exit_pass)
        self.assertIn("exit_deal.entry_type != DEAL_ENTRY_OUT_BY", exit_pass)
        self.assertIn("owned position contains an unknown broker deal entry type", exit_pass)



    def test_native_recovery_rejects_aggregate_position_exit_volume_over_entry_volume(self):
        recovery = self.recovery_source()
        start = recovery.index("for(int exit_index = 0;")
        end = recovery.index("RavaJournalReplayResult final_replay;", start)
        exit_pass = recovery[start:end]
        self.assertIn("entry_volume_by_position", exit_pass)
        self.assertIn("exit_volume_by_position", exit_pass)
        self.assertIn("aggregate exit volume exceeds entry volume for position", exit_pass)
        self.assertIn("RAVA_NATIVE_RECOVERY_VOLUME_MISMATCH", exit_pass)

if __name__ == "__main__":
    unittest.main()
