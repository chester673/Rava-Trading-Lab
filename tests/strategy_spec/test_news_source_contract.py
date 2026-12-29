"""Behavioral contract tests for independent canonical RNI title/body fields."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from source_contract import canonical_source_fields


class CanonicalSourceFieldTests(unittest.TestCase):
    def test_title_and_body_have_independent_exact_utf8_hashes(self):
        title = "  CPI rose 3.2%\n"
        body = "USD inflation remained elevated.\u00a0"
        fields = canonical_source_fields(title, body)
        self.assertEqual(fields.title_text, title)
        self.assertEqual(fields.body_text, body)
        self.assertEqual(fields.title_sha256, hashlib.sha256(title.encode("utf-8")).hexdigest())
        self.assertEqual(fields.body_sha256, hashlib.sha256(body.encode("utf-8")).hexdigest())
        self.assertNotEqual(fields.title_sha256, fields.body_sha256)

    def test_title_only_change_does_not_change_body_hash(self):
        first = canonical_source_fields("Original title", "Unchanged body")
        second = canonical_source_fields("Revised title", "Unchanged body")
        self.assertNotEqual(first.title_sha256, second.title_sha256)
        self.assertEqual(first.body_sha256, second.body_sha256)

    def test_body_only_change_does_not_change_title_hash(self):
        first = canonical_source_fields("Unchanged title", "Original body")
        second = canonical_source_fields("Unchanged title", "Revised body")
        self.assertEqual(first.title_sha256, second.title_sha256)
        self.assertNotEqual(first.body_sha256, second.body_sha256)

    def test_swapping_fields_swaps_hashes_and_changes_identity(self):
        normal = canonical_source_fields("Title", "Body")
        swapped = canonical_source_fields("Body", "Title")
        self.assertEqual(normal.title_sha256, swapped.body_sha256)
        self.assertEqual(normal.body_sha256, swapped.title_sha256)
        self.assertNotEqual(normal, swapped)

    def test_missing_empty_or_non_string_fields_fail_closed(self):
        invalid = (
            (None, "body"), ("title", None), ("", "body"), ("title", ""),
            ("   ", "body"), ("title", "\\t\\n"), (1, "body"), ("title", []),
        )
        for title, body in invalid:
            with self.subTest(title=title, body=body):
                with self.assertRaises((TypeError, ValueError)):
                    canonical_source_fields(title, body)


if __name__ == "__main__":
    unittest.main()
