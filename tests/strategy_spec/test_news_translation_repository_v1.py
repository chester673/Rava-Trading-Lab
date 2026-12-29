"""Security tests for the v1 PostgreSQL translation writer boundary."""
import json
import sys
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from translation_v1 import TranslationFieldsArtifact
from translation_repository_v1 import PostgresTranslationV1Repository
from translation_permit_service import TranslationPermit


class NeverAcquirePool:
    def __init__(self): self.calls = 0
    def acquire(self):
        self.calls += 1
        raise AssertionError("database must not be reached before v1 rights verification")


def artifact():
    return TranslationFieldsArtifact(
        translation_id=str(uuid4()), idempotency_key="a" * 64,
        source_id="provider:story", provider_id="provider",
        provider_item_id="story", source_revision="rev-1",
        source_contract_version="rni-canonical-source-v1",
        source_title_hash="b" * 64, source_body_hash="c" * 64,
        source_language="en", target_language="fa",
        translated_title="عنوان", translated_body="متن",
        engine_id="fixture", engine_version="1", glossary_version="fa-v1",
        translated_at="2026-12-29T04:00:00Z",
        title_quality_status="integrity_passed",
        body_quality_status="integrity_passed",
        title_review_status="pending", body_review_status="pending",
        rights_attestation_json=json.dumps({
            "payloadType":"application/vnd.in-toto+json",
            "payload":"e30=",
            "signatures":[{"keyid":"unknown","sig":"AA=="}],
        }),
    )


class TranslationV1RepositorySecurityTests(unittest.IsolatedAsyncioTestCase):
    async def test_untrusted_two_field_attestation_is_rejected_before_database_access(self):
        pool = NeverAcquirePool()
        repository = PostgresTranslationV1Repository(pool)
        item = artifact()
        permit = TranslationPermit(
            permit_id=str(uuid4()),
            operation_id=item.idempotency_key,
            decision_id="decision-1",
            decision_version=1,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
            operation_kind="provider_translation",
        )
        with self.assertRaises(PermissionError):
            await repository.append_translation_v1(item, permit=permit)
        self.assertEqual(pool.calls, 0)

    async def test_missing_permit_is_rejected_before_database_access(self):
        pool = NeverAcquirePool()
        repository = PostgresTranslationV1Repository(pool)
        with self.assertRaises(PermissionError):
            await repository.append_translation_v1(artifact())
        self.assertEqual(pool.calls, 0)


if __name__ == "__main__":
    unittest.main()
