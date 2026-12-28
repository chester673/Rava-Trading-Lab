import csv
import io
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "strategy-spec"))

import mt5_execution_collector as collector
from execution_research import ExecutionResearchError


def sample_csv_row(**overrides):
    row = {
        "timestamp": "2026-12-27T10:00:01Z",
        "broker": "Broker-A",
        "account_type": "ECN",
        "account_mode": "demo",
        "symbol": "XAUUSD",
        "session": "London",
        "side": "buy",
        "execution_type": "market",
        "bid": "2650.00",
        "ask": "2650.20",
        "reference_price": "2650.20",
        "fill_price": "2650.25",
        "spread_price": "0.20",
        "volume_lots": "0.01",
        "pip_size": "0.01",
        "volatility_regime": "normal",
        "deal_id": "987654",
        "order_id": "123456",
        "order_role": "entry",
        "request_time_utc": "2026-12-27T10:00:00Z",
        "deal_time_msc": "1798365601000",
        "deal_time_utc": "",
        "deal_server_utc_offset_seconds": "",
        "deal_time_utc_status": "unknown",
    }
    row.update(overrides)
    return row


def dict_reader_row(row):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=collector.MT5_FILL_CSV_FIELDS)
    writer.writeheader()
    writer.writerow(row)
    buffer.seek(0)
    return next(csv.DictReader(buffer))


def ea_csv_header(filename, first_field):
    source = (ROOT / "mt5" / filename).read_text(encoding="utf-8")
    pattern = re.compile(
        r"FileWrite\(handle,\s*" + re.escape('"' + first_field + '"') + r"(.*?)\);",
        re.DOTALL,
    )
    match = pattern.search(source)
    if not match:
        raise AssertionError(f"CSV header beginning with {first_field!r} was not found")
    return [first_field, *re.findall(r'"([^"]+)"', match.group(1))]


class MT5CsvContractTests(unittest.TestCase):
    def parser(self):
        parser = getattr(collector, "normalize_mt5_demo_csv_row", None)
        self.assertTrue(
            callable(parser),
            "normalize_mt5_demo_csv_row must convert EA CSV strings into the research contract",
        )
        return parser

    def test_fill_csv_row_is_normalized_from_strings(self):
        result = self.parser()(dict_reader_row(sample_csv_row()))
        self.assertEqual(result["reference_price"], 2650.20)
        self.assertAlmostEqual(result["spread_price"], 0.20)
        self.assertAlmostEqual(result["signed_slippage_price"], 0.05)
        self.assertEqual(result["source_deal_id"], "987654")
        self.assertEqual(result["source_order_id"], "123456")
        self.assertEqual(result["account_mode"], "demo")
        self.assertEqual(result["timestamp"], "2026-12-27T10:00:01Z")

    def test_legacy_v1_csv_without_provenance_remains_unknown(self):
        row = sample_csv_row()
        del row["deal_time_utc"]
        del row["deal_server_utc_offset_seconds"]
        del row["deal_time_utc_status"]
        result = self.parser()(row)
        self.assertEqual(result["timestamp"], "2026-12-27T10:00:01Z")
        self.assertEqual(result["deal_time_utc"], "")
        self.assertEqual(result["deal_server_utc_offset_seconds"], "")
        self.assertEqual(result["deal_time_utc_status"], "unknown")

    def test_observed_deal_utc_is_preserved_separately_from_observation_time(self):
        result = self.parser()(sample_csv_row(
            deal_time_utc="2026-12-27T09:00:01Z",
            deal_server_utc_offset_seconds="3600",
            deal_time_utc_status="observed",
        ))
        self.assertEqual(result["timestamp"], "2026-12-27T10:00:01Z")
        self.assertEqual(result["deal_time_utc"], "2026-12-27T09:00:01Z")
        self.assertEqual(result["deal_server_utc_offset_seconds"], "3600")
        self.assertEqual(result["deal_time_utc_status"], "observed")

    def test_observed_deal_utc_preserves_milliseconds(self):
        row = sample_csv_row(
            deal_time_utc="2026-12-27T09:00:01.123Z",
            deal_server_utc_offset_seconds="3600",
            deal_time_utc_status="observed",
            deal_time_msc="1798365601123",
        )
        result = self.parser()(row)
        self.assertEqual(result["deal_time_utc"], "2026-12-27T09:00:01.123Z")

    def test_observed_deal_utc_rejects_redundant_zero_milliseconds(self):
        with self.assertRaisesRegex(ExecutionResearchError, "zero millisecond"):
            self.parser()(sample_csv_row(
                deal_time_utc="2026-12-27T09:00:01.000Z",
                deal_server_utc_offset_seconds="3600",
                deal_time_utc_status="observed",
            ))

    def test_observed_deal_utc_must_match_raw_server_milliseconds_and_offset(self):
        with self.assertRaisesRegex(ExecutionResearchError, "deal_time_utc"):
            self.parser()(sample_csv_row(
                deal_time_utc="2026-12-27T09:00:02Z",
                deal_server_utc_offset_seconds="3600",
                deal_time_utc_status="observed",
            ))

    def test_unknown_deal_status_rejects_fabricated_utc(self):
        with self.assertRaisesRegex(ExecutionResearchError, "unknown"):
            self.parser()(sample_csv_row(
                deal_time_utc="2026-12-27T09:00:01Z",
                deal_server_utc_offset_seconds="3600",
                deal_time_utc_status="unknown",
            ))

    def test_partial_timestamp_provenance_columns_are_rejected(self):
        row = sample_csv_row()
        del row["deal_time_utc_status"]
        with self.assertRaisesRegex(ExecutionResearchError, "provenance"):
            self.parser()(row)

    def test_sell_fill_csv_uses_bid_as_executable_reference(self):
        result = self.parser()(sample_csv_row(
            side="sell", bid="2650.00", ask="2650.20",
            reference_price="2650.00", fill_price="2649.98",
        ))
        self.assertEqual(result["reference_price"], 2650.00)
        self.assertAlmostEqual(result["signed_slippage_price"], 0.02)

    def test_csv_row_does_not_copy_unrecognized_or_sensitive_fields(self):
        result = self.parser()(sample_csv_row(
            account_number="12345678", password="do-not-store",
            access_token="secret",
        ))
        self.assertNotIn("account_number", result)
        self.assertNotIn("password", result)
        self.assertNotIn("access_token", result)

    def test_fill_csv_rejects_reference_price_that_disagrees_with_side_quote(self):
        with self.assertRaisesRegex(ExecutionResearchError, "reference_price"):
            self.parser()(sample_csv_row(reference_price="2650.00"))

    def test_fill_csv_rejects_spread_that_disagrees_with_bid_ask(self):
        with self.assertRaisesRegex(ExecutionResearchError, "spread_price"):
            self.parser()(sample_csv_row(spread_price="0.25"))

    def test_fill_csv_rejects_missing_required_column(self):
        row = sample_csv_row()
        del row["request_time_utc"]
        with self.assertRaisesRegex(ExecutionResearchError, "missing required CSV field"):
            self.parser()(row)

    def test_fill_csv_rejects_noncanonical_raw_deal_timestamp(self):
        with self.assertRaisesRegex(ExecutionResearchError, "canonical"):
            self.parser()(sample_csv_row(deal_time_msc=" 1798365601000"))

    def test_fill_csv_rejects_malformed_numeric_value(self):
        with self.assertRaisesRegex(ExecutionResearchError, "bid"):
            self.parser()(sample_csv_row(bid="not-a-price"))

    def test_fill_csv_rejects_non_demo_rows(self):
        with self.assertRaisesRegex(ExecutionResearchError, "demo accounts only"):
            self.parser()(sample_csv_row(account_mode="real"))

    def test_ea_fill_header_matches_python_contract(self):
        actual = ea_csv_header(
            "Rava_XAUUSD_Demo_Execution_Collector.mq5", "timestamp"
        )
        expected = getattr(collector, "MT5_FILL_CSV_FIELDS", None)
        self.assertIsNotNone(expected, "Python fill CSV field contract is missing")
        self.assertEqual(tuple(actual), tuple(expected))

    def test_ea_request_header_matches_python_contract(self):
        actual = ea_csv_header(
            "Rava_XAUUSD_Demo_Execution_Collector.mq5", "request_time_utc"
        )
        expected = getattr(collector, "MT5_REQUEST_CSV_FIELDS", None)
        self.assertIsNotNone(expected, "Python request CSV field contract is missing")
        self.assertEqual(tuple(actual), tuple(expected))


    def test_native_position_exit_header_matches_python_contract(self):
        source = (ROOT / "mt5" / "Rava_Journal_Csv.mqh").read_text(encoding="utf-8")
        start = source.index("string RavaCsvExitHeader()")
        end = source.index("\\n}", start) + 2
        header_source = source[start:end]
        actual = [
            value for _, value in sorted(
                (int(index), value)
                for index, value in re.findall(
                    r'fields\\[(\\d+)\\]\\s*=\\s*"([^"]+)"\\s*;',
                    header_source,
                )
            )
        ]
        expected = getattr(collector, "MT5_EXIT_CSV_FIELDS", None)
        self.assertIsNotNone(expected, "Python position-exit CSV field contract is missing")
        self.assertEqual(tuple(actual), tuple(expected))


if __name__ == "__main__":
    unittest.main()
