"""Static contract checks for the MQL5 journal writer and golden script.

These checks do not replace MetaEditor compilation or terminal execution.
"""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MT5_DIR = ROOT / "mt5"
sys.path.insert(0, str(ROOT / "strategy-spec"))

from mt5_execution_journal import MT5_JOURNAL_FIELDS, replay_journal


class MQL5JournalWireSourceTests(unittest.TestCase):
    def test_writer_uses_utf8_sha256_binary_append_and_flush(self):
        source = (MT5_DIR / "Rava_Journal_Wire.mqh").read_text(encoding="utf-8")
        for required in (
            "CP_UTF8",
            "CRYPT_HASH_SHA256",
            "FILE_BIN",
            "FileWriteArray",
            "FileFlush",
            "FileSize",
            "FileReadArray",
            "existing_size - 1",
            "last_byte[0] != 10",
            "SEEK_END",
            "schema_version",
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)

    def test_mql5_golden_script_embeds_python_compatible_record(self):
        source = (MT5_DIR / "tests" / "Rava_Journal_Wire_Golden.mq5").read_text(
            encoding="utf-8"
        )
        expected_payload = (
            b'{"event":{"deal_server_utc_offset_seconds":"","deal_time_utc":"",'
            b'"deal_time_utc_status":"","event_id":"WIRE-1",'
            b'"event_time_utc":"2026-12-28T00:00:00Z",'
            b'"event_type":"REQUEST_PREPARED","server_utc_offset_seconds":"0"},'
            b'"schema_version":2}'
        )
        expected_header = (
            f"{len(expected_payload):08x}:"
            f"{hashlib.sha256(expected_payload).hexdigest()}:"
        )
        self.assertIn(expected_header, source)
        self.assertIn('Print("PASS: MQL5 journal record matches Python golden wire vector byte-for-byte.")', source)

        # The independent Python reader must accept the exact bytes that the
        # MQL5 script expects to produce.
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mql5-golden.journal"
            path.write_bytes(expected_header.encode("ascii") + expected_payload + b"\n")
            self.assertEqual(
                replay_journal(path),
                [{
                    "deal_server_utc_offset_seconds": "",
                    "deal_time_utc": "",
                    "deal_time_utc_status": "",
                    "event_id": "WIRE-1",
                    "event_time_utc": "2026-12-28T00:00:00Z",
                    "event_type": "REQUEST_PREPARED",
                    "server_utc_offset_seconds": "0",
                }],
            )


    def test_canonical_event_serializer_has_escape_and_sorted_key_contract(self):
        source = (MT5_DIR / "Rava_Journal_Event.mqh").read_text(encoding="utf-8")
        for required in (
            "RavaJsonQuote",
            "RavaJournalBuildCanonicalEvent",
            'RavaJsonAppendStringField(event_json, "account_mode"',
            'RavaJsonAppendStringField(event_json, "volatility_regime"',
            'StringSubstr(value, i, 1)',
            'StringFormat("\\\\u%04x"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, source)

        keys = sorted((
            *MT5_JOURNAL_FIELDS,
            "state",
            "server_utc_offset_seconds",
            "deal_time_utc",
            "deal_server_utc_offset_seconds",
            "deal_time_utc_status",
            "position_id",
            "deal_reason",
            "deal_reason_code",
            "exit_local_request_id",
            "parent_local_request_id",
        ))
        emitted = [
            line.split('"')[1]
            for line in source.splitlines()
            if line.strip().startswith('RavaJsonAppendStringField(event_json, "')
        ]
        self.assertEqual(emitted, keys)

    def test_event_serializer_validates_each_python_event_type_contract(self):
        source = (MT5_DIR / "Rava_Journal_Event.mqh").read_text(encoding="utf-8")
        required_contract_markers = (
            "RavaJournalEventContractValid",
            'event.event_type == "REQUEST_PREPARED"',
            'event.event_type == "ORDER_BOUND"',
            'event.event_type == "ORDER_RECOVERED"',
            'event.event_type == "DEAL_RECORDED"',
            'event.event_type == "POSITION_EXIT_RECORDED"',
            'event.event_type == "REQUEST_STATE"',
            "RavaJournalV3MetadataValid",
            "parent_local_request_id",
            'event.account_mode == "demo"',
            'event.symbol == "XAUUSD"',
            'event.state == "finalized"',
            "RavaJournalRequired(event.local_request_id)",
        )
        for marker in required_contract_markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, source)
        self.assertIn("if(!RavaJournalEventContractValid(event))", source)



    def test_full_request_event_golden_vector_matches_python_replay(self):
        source = (MT5_DIR / "tests" / "Rava_Journal_Event_Golden.mq5").read_text(
            encoding="utf-8"
        )
        event = {
            "account_mode": "demo",
            "account_type": "demo-standard",
            "ask": "2650.20",
            "bid": "2650.10",
            "broker": "Test Broker",
            "client_tag": "RAVA-TEST-1",
            "deal_id": "",
            "deal_server_utc_offset_seconds": "",
            "deal_time_msc": "",
            "deal_time_utc": "",
            "deal_time_utc_status": "",
            "event_id": "WIRE-REQUEST-1",
            "event_time_utc": "2026-12-28T00:00:00Z",
            "event_type": "REQUEST_PREPARED",
            "fill_price": "",
            "fill_volume_lots": "",
            "local_request_id": "LOCAL-1",
            "order_id": "",
            "pip_size": "0.01",
            "request_time_utc": "2026-12-28T00:00:00Z",
            "requested_volume_lots": "0.01",
            "role": "entry",
            "server_utc_offset_seconds": "0",
            "session": "london",
            "side": "buy",
            "state": "",
            "symbol": "XAUUSD",
            "volatility_regime": "normal",
        }
        payload = (
            __import__("json").dumps(
                {"event": event, "schema_version": 2},
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        header = (
            f"{len(payload):08x}:"
            f"{hashlib.sha256(payload).hexdigest()}:"
        )
        self.assertIn(header, source)
        self.assertIn("RavaJournalBuildCanonicalEvent(event, event_json)", source)
        self.assertIn("RavaJournalAppendCanonicalEvent(event_json, filename)", source)

        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "event-golden.journal"
            path.write_bytes(header.encode("ascii") + payload + b"\n")
            self.assertEqual(replay_journal(path), [event])

if __name__ == "__main__":
    unittest.main()
