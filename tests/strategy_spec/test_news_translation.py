"""Behavioral tests for versioned Persian news translation."""
import asyncio
import hashlib
import sys
import unittest
from datetime import datetime, timezone, timedelta
import base64
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from glossary import Glossary
from rights_attestation import source_subject_name
from translation import (
    TranslationRequest,
    append_human_correction,
    translate_text,
    validate_translation_integrity,
)


class FakeTranslationProvider:
    engine_id = "fixture-translator"
    engine_version = "1.2.3"

    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = 0

    async def translate(self, request, glossary):
        self.calls += 1
        if self.error:
            raise self.error
        return self.response


class FakeTranslationRepository:
    def __init__(self):
        self.artifacts = {}

    async def get_translation(self, key):
        return self.artifacts.get(key)

    async def append_translation(self, artifact):
        key = artifact.idempotency_key
        existing = self.artifacts.get(key)
        if existing is not None:
            return existing
        self.artifacts[key] = artifact
        return artifact

    async def list_translations(self):
        return list(self.artifacts.values())


def make_request(text, revision="rev-1"):
    return TranslationRequest(
        source_id="provider:item-1",
        provider_id="provider",
        provider_item_id="item-1",
        source_revision=revision,
        source_text_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        source_language="en",
    )


class NewsTranslationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.glossary = Glossary(
            version="fa-finance-1.0.0",
            terms={
                "Non-Farm Payrolls": "اشتغال بخش غیرکشاورزی",
                "Consumer Price Index": "شاخص قیمت مصرف‌کننده",
            },
        )
        self.now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
        self.signing_key = Ed25519PrivateKey.generate()
        public_key = self.signing_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.trusted_keys = {"test-rights-key": public_key}

    def rights_attestation(self, request, issued_at=None, expires_at=None, rights=None):
        issued = issued_at or self.now - timedelta(minutes=1)
        expires = expires_at or self.now + timedelta(hours=1)
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": source_subject_name(
                    request.provider_id, request.provider_item_id, request.source_revision
                ),
                "digest": {"sha256": request.source_text_hash},
            }],
            "predicateType": "https://ravatronix.dev/attestations/news-rights/v1",
            "predicate": {
                "decision_id": "decision-fixture-001",
                "authorization_document_ref": "urn:fixture:license:001",
                "scope": {"action": "translate", "target_language": request.target_language},
                "target_language": request.target_language,
                "approver_id": "rights-reviewer-1",
                "issued_at": issued.isoformat().replace("+00:00", "Z"),
                "expires_at": expires.isoformat().replace("+00:00", "Z"),
                "rights_classification": rights or {
                    "collection": "permitted", "storage": "permitted",
                    "internal_research": "permitted", "translation": "permitted",
                    "display": "unknown", "redistribution": "prohibited",
                },
            },
        }
        payload = json.dumps(statement, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        payload_type = b"application/vnd.in-toto+json"
        pae = (b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type
               + b" " + str(len(payload)).encode() + b" " + payload)
        return {
            "payloadType": payload_type.decode(),
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{
                "keyid": "test-rights-key",
                "sig": base64.b64encode(self.signing_key.sign(pae)).decode(),
            }],
        }

    def attestation_kwargs(self, source):
        request = make_request(source)
        return {
            "rights_attestation": self.rights_attestation(request),
            "trusted_public_keys": self.trusted_keys,
        }

    async def test_source_hash_must_match_exact_source_text(self):
        source = "USD inflation rose 3.2%."
        request = make_request(source)
        request = TranslationRequest(
            source_id=request.source_id,
            provider_id=request.provider_id,
            provider_item_id=request.provider_item_id,
            source_revision=request.source_revision,
            source_text_hash="0" * 64,
            source_language="en",
        )
        with self.assertRaises(ValueError):
            await translate_text(
                request, source,
                FakeTranslationProvider("تورم دلار 3.2 درصد افزایش یافت."),
                self.glossary, FakeTranslationRepository(),
                translation_permitted=True, rights_attestation=self.rights_attestation(request), trusted_public_keys=self.trusted_keys, now=self.now,
            )

    async def test_currency_codes_numbers_dates_and_percentages_are_protected(self):
        source = "USD CPI was 3.2% on 2026-12-28; prior value was 1,234.50."
        translated = "شاخص قیمت USD برابر 3.2% در 2026-12-28 بود؛ مقدار قبلی 1,234.50 بود."
        report = validate_translation_integrity(source, translated)
        self.assertTrue(report.valid, report.missing_tokens)

    async def test_company_names_and_glossary_event_labels_are_protected(self):
        source = "Acme Corp reported Non-Farm Payrolls and Consumer Price Index."
        translated = "شرکت Acme Corp گزارش اشتغال بخش غیرکشاورزی و شاخص قیمت مصرف‌کننده را منتشر کرد."
        report = validate_translation_integrity(
            source, translated,
            protected_entities=("Acme Corp",),
            glossary=self.glossary,
        )
        self.assertTrue(report.valid, report.missing_tokens)

    async def test_missing_protected_entity_marks_translation_for_review(self):
        source = "Acme Corp reported USD revenue of 12.5%."
        provider = FakeTranslationProvider("درآمد شرکت 12.5 درصد بود.")
        repository = FakeTranslationRepository()
        artifact = await translate_text(
            make_request(source), source, provider, self.glossary, repository,
            translation_permitted=True,
            rights_attestation=self.rights_attestation(make_request(source)),
            trusted_public_keys=self.trusted_keys, protected_entities=("Acme Corp",),
            now=self.now,
        )
        self.assertEqual(artifact.quality_status, "integrity_failed")
        self.assertEqual(artifact.review_status, "needs_review")
        self.assertEqual(artifact.translated_text, "درآمد شرکت 12.5 درصد بود.")

    async def test_translation_failure_is_explicit_and_does_not_mutate_source(self):
        source = "Federal Reserve raised rates by 0.25%."
        original = {"body": source, "revision_id": "rev-1"}
        artifact = await translate_text(
            make_request(source), source,
            FakeTranslationProvider(error=RuntimeError("provider unavailable")),
            self.glossary, FakeTranslationRepository(),
            translation_permitted=True,
            rights_attestation=self.rights_attestation(make_request(source)),
            trusted_public_keys=self.trusted_keys, now=self.now,
        )
        self.assertEqual(artifact.quality_status, "unavailable")
        self.assertIsNone(artifact.translated_text)
        self.assertEqual(original["body"], source)
        self.assertEqual(artifact.source_text_hash, make_request(source).source_text_hash)

    async def test_retry_is_idempotent_for_same_source_engine_and_glossary(self):
        source = "USD rose 2.0%."
        provider = FakeTranslationProvider("USD دو درصد رشد کرد.")
        repository = FakeTranslationRepository()
        first = await translate_text(
            make_request(source), source, provider, self.glossary, repository,
            translation_permitted=True,
            rights_attestation=self.rights_attestation(make_request(source)),
            trusted_public_keys=self.trusted_keys, now=self.now,
        )
        second = await translate_text(
            make_request(source), source, provider, self.glossary, repository,
            translation_permitted=True,
            rights_attestation=self.rights_attestation(make_request(source)),
            trusted_public_keys=self.trusted_keys, now=self.now,
        )
        self.assertEqual(first, second)
        self.assertEqual(provider.calls, 1)
        self.assertEqual(len(await repository.list_translations()), 1)

    async def test_source_revision_and_engine_glossary_versions_are_recorded(self):
        source = "USD rose 2.0%."
        repository = FakeTranslationRepository()
        first = await translate_text(
            make_request(source, "rev-1"), source,
            FakeTranslationProvider("USD دو درصد رشد کرد."),
            self.glossary, repository, translation_permitted=True, rights_attestation=self.rights_attestation(make_request(source, "rev-1")), trusted_public_keys=self.trusted_keys, now=self.now,
        )
        second = await translate_text(
            make_request(source, "rev-2"), source,
            FakeTranslationProvider("USD دو درصد افزایش یافت."),
            self.glossary, repository, translation_permitted=True, rights_attestation=self.rights_attestation(make_request(source, "rev-2")), trusted_public_keys=self.trusted_keys, now=self.now,
        )
        self.assertNotEqual(first.idempotency_key, second.idempotency_key)
        self.assertEqual(first.source_revision, "rev-1")
        self.assertEqual(first.engine_id, "fixture-translator")
        self.assertEqual(first.engine_version, "1.2.3")
        self.assertEqual(first.glossary_version, "fa-finance-1.0.0")


    async def test_attestation_source_identity_segments_cannot_collide_on_slashes(self):
        source = "USD rose 2.0%."
        source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
        signed_request = TranslationRequest(
            source_id="provider/a:item",
            provider_id="provider/a",
            provider_item_id="item",
            source_revision="rev",
            source_text_hash=source_hash,
            source_language="en",
        )
        colliding_request = TranslationRequest(
            source_id="provider:a/item",
            provider_id="provider",
            provider_item_id="a/item",
            source_revision="rev",
            source_text_hash=source_hash,
            source_language="en",
        )
        provider = FakeTranslationProvider("USD دو درصد رشد کرد.")
        with self.assertRaises(PermissionError):
            await translate_text(
                colliding_request, source, provider, self.glossary,
                FakeTranslationRepository(), translation_permitted=True,
                rights_attestation=self.rights_attestation(signed_request),
                trusted_public_keys=self.trusted_keys, now=self.now,
            )
        self.assertEqual(provider.calls, 0)

    async def test_boolean_translation_flag_without_revision_bound_rights_evidence_is_rejected(self):
        source = "USD rose 2.0%."
        provider = FakeTranslationProvider("USD دو درصد رشد کرد.")
        with self.assertRaises(PermissionError):
            await translate_text(
                make_request(source), source, provider, self.glossary,
                FakeTranslationRepository(), translation_permitted=True,
                now=self.now,
            )
        self.assertEqual(provider.calls, 0)

    async def test_translation_is_blocked_without_explicit_translation_right(self):
        source = "USD rose 2.0%."
        provider = FakeTranslationProvider("USD دو درصد رشد کرد.")
        with self.assertRaises(PermissionError):
            await translate_text(
                make_request(source), source, provider, self.glossary,
                FakeTranslationRepository(), translation_permitted=None,
                now=self.now,
            )
        self.assertEqual(provider.calls, 0)

    async def test_human_correction_requires_explicit_current_translation_permission(self):
        source = "USD CPI increased 2.0%."
        repository = FakeTranslationRepository()
        initial = await translate_text(
            make_request(source), source,
            FakeTranslationProvider("شاخص CPI آمریکا 2.0% افزایش یافت."),
            self.glossary, repository, translation_permitted=True,
            rights_attestation=self.rights_attestation(make_request(source)),
            trusted_public_keys=self.trusted_keys, now=self.now,
        )
        with self.assertRaises(PermissionError):
            await append_human_correction(
                repository, initial,
                source_text=source,
                corrected_text="شاخص قیمت USD به میزان 2.0% افزایش یافت.",
                reviewer_id="reviewer-1", now=self.now, glossary=self.glossary,
            )
        with self.assertRaises(PermissionError):
            await append_human_correction(
                repository, initial,
                source_text=source,
                corrected_text="شاخص قیمت USD به میزان 2.0% افزایش یافت.",
                reviewer_id="reviewer-1", now=self.now, glossary=self.glossary,
                translation_permitted=False,
            )

    async def test_human_correction_appends_revision_without_mutating_source(self):
        source = "USD CPI increased 2.0%."
        repository = FakeTranslationRepository()
        initial = await translate_text(
            make_request(source), source,
            FakeTranslationProvider("شاخص CPI آمریکا 2.0% افزایش یافت."),
            self.glossary, repository, translation_permitted=True,
            **self.attestation_kwargs(source), now=self.now,
        )
        corrected = await append_human_correction(
            repository, initial,
            source_text=source,
            corrected_text="شاخص قیمت USD به میزان 2.0% افزایش یافت.",
            reviewer_id="reviewer-1", now=self.now, glossary=self.glossary,
            translation_permitted=True,
            **self.attestation_kwargs(source),
        )
        self.assertEqual(corrected.revision, 2)
        self.assertEqual(corrected.supersedes_translation_id, initial.translation_id)
        self.assertEqual(initial.revision, 1)
        self.assertEqual(initial.translated_text, "شاخص CPI آمریکا 2.0% افزایش یافت.")
        self.assertEqual(corrected.source_text_hash, initial.source_text_hash)

    async def test_signed_attestation_rejects_tampering_expiry_and_identity_mismatch(self):
        source = "USD rose 2.0%."
        request = make_request(source)
        provider = FakeTranslationProvider("USD دو درصد رشد کرد.")
        repository = FakeTranslationRepository()
        envelope = self.rights_attestation(request)
        envelope["payload"] = envelope["payload"][:-4] + "AAAA"
        with self.assertRaises(PermissionError):
            await translate_text(
                request, source, provider, self.glossary, repository,
                translation_permitted=True, rights_attestation=envelope,
                trusted_public_keys=self.trusted_keys, now=self.now,
            )
        self.assertEqual(provider.calls, 0)

        expired = self.rights_attestation(
            request,
            issued_at=self.now - timedelta(hours=2),
            expires_at=self.now - timedelta(hours=1),
        )
        with self.assertRaises(PermissionError):
            await translate_text(
                request, source, provider, self.glossary, repository,
                translation_permitted=True, rights_attestation=expired,
                trusted_public_keys=self.trusted_keys, now=self.now,
            )

        wrong_identity = make_request(source)
        wrong_identity = TranslationRequest(
            source_id=wrong_identity.source_id,
            provider_id="different-provider",
            provider_item_id=wrong_identity.provider_item_id,
            source_revision=wrong_identity.source_revision,
            source_text_hash=wrong_identity.source_text_hash,
            source_language=wrong_identity.source_language,
        )
        with self.assertRaises(PermissionError):
            await translate_text(
                wrong_identity, source, provider, self.glossary, repository,
                translation_permitted=True,
                rights_attestation=self.rights_attestation(request),
                trusted_public_keys=self.trusted_keys, now=self.now,
            )
        german_request = TranslationRequest(
            source_id=request.source_id,
            provider_id=request.provider_id,
            provider_item_id=request.provider_item_id,
            source_revision=request.source_revision,
            source_text_hash=request.source_text_hash,
            source_language=request.source_language,
            target_language="de",
        )
        with self.assertRaises(PermissionError):
            await translate_text(
                german_request, source, provider, self.glossary, repository,
                translation_permitted=True,
                rights_attestation=self.rights_attestation(request),
                trusted_public_keys=self.trusted_keys, now=self.now,
            )
        self.assertEqual(provider.calls, 0)


    async def test_translation_requires_collection_storage_and_internal_research_rights(self):
        source = "USD rose 2.0%."
        request = make_request(source)
        required_rights = ("collection", "storage", "internal_research")
        for required_right in required_rights:
            for denied_state in ("prohibited", "limited", "unknown", "unverified"):
                rights = {
                    "collection": "permitted",
                    "storage": "permitted",
                    "internal_research": "permitted",
                    "translation": "permitted",
                    "display": "unknown",
                    "redistribution": "prohibited",
                }
                rights[required_right] = denied_state
                provider = FakeTranslationProvider("USD دو درصد رشد کرد.")
                with self.subTest(right=required_right, state=denied_state):
                    with self.assertRaises(PermissionError):
                        await translate_text(
                            request, source, provider, self.glossary,
                            FakeTranslationRepository(), translation_permitted=True,
                            rights_attestation=self.rights_attestation(request, rights=rights),
                            trusted_public_keys=self.trusted_keys, now=self.now,
                        )
                    self.assertEqual(provider.calls, 0)

    async def test_signed_attestation_requires_explicit_translation_permission(self):
        source = "USD rose 2.0%."
        request = make_request(source)
        rights = {
            "collection": "permitted", "storage": "permitted",
            "internal_research": "permitted", "translation": "unknown",
            "display": "permitted", "redistribution": "permitted",
        }
        envelope = self.rights_attestation(request, rights=rights)
        provider = FakeTranslationProvider("USD دو درصد رشد کرد.")
        with self.assertRaises(PermissionError):
            await translate_text(
                request, source, provider, self.glossary, FakeTranslationRepository(),
                translation_permitted=True, rights_attestation=envelope,
                trusted_public_keys=self.trusted_keys, now=self.now,
            )
        self.assertEqual(provider.calls, 0)


if __name__ == "__main__":
    unittest.main()
