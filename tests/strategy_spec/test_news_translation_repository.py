"""Security tests for the PostgreSQL translation persistence boundary."""
import json
import sys
import unittest
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from translation import TranslationArtifact
from translation_repository import PostgresTranslationRepository


class NeverAcquirePool:
    def __init__(self):
        self.acquire_calls = 0

    def acquire(self):
        self.acquire_calls += 1
        raise AssertionError("database must not be reached for an unverified attestation")


def artifact(envelope):
    return TranslationArtifact(
        translation_id=str(uuid4()),
        idempotency_key="a" * 64,
        source_id="provider:item-1",
        provider_id="provider",
        provider_item_id="item-1",
        source_revision="rev-1",
        source_text_hash="b" * 64,
        source_language="en",
        target_language="fa",
        translated_text="ترجمه",
        engine_id="fixture",
        engine_version="1",
        glossary_version="fa-1",
        translated_at="2026-12-29T00:00:00Z",
        quality_status="integrity_passed",
        review_status="pending",
        rights_attestation_json=json.dumps(envelope),
    )


class TranslationRepositorySecurityTests(unittest.IsolatedAsyncioTestCase):
    async def test_postgres_writer_rejects_untrusted_signature_before_database_access(self):
        pool = NeverAcquirePool()
        forged = {
            "payloadType": "application/vnd.in-toto+json",
            "payload": "e30=",
            "signatures": [{"keyid": "unknown-key", "sig": "AA=="}],
        }
        repository = PostgresTranslationRepository(pool)
        with self.assertRaises(PermissionError):
            await repository.append_translation(artifact(forged))
        self.assertEqual(pool.acquire_calls, 0)


if __name__ == "__main__":
    unittest.main()
