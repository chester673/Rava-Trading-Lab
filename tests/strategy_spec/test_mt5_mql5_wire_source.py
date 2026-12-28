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
            b'{"event":{"event_id":"WIRE-1","event_time_utc":'
            b'"2026-12-28T00:00:00Z","event_type":"REQUEST_PREPARED"},'
            b'"schema_version":1}'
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
                    "event_id": "WIRE-1",
                    "event_time_utc": "2026-12-28T00:00:00Z",
                    "event_type": "REQUEST_PREPARED",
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

        keys = sorted((*MT5_JOURNAL_FIELDS, "state"))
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
            'event.event_type == "REQUEST_STATE"',
            'event.account_mode == "demo"',
            'event.symbol == "XAUUSD"',
            'event.state == "finalized"',
            "RavaJournalRequired(event.local_request_id)",
        )
        for marker in required_contract_markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, source)
        self.assertIn("if(!RavaJournalEventContractValid(event))", source)


if __name__ == "__main__":
    unittest.main()
