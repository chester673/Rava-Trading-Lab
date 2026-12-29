"""Security tests for the provider-neutral KMS/HSM rights signer."""
import hashlib
import sys
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from kms_signer_adapter import KmsRightsSigner, RightsSigningError
from rights_signer import KmsSignatureResponse, TrustedKeyVersion


class FakeKeyRegistry:
    def __init__(self, record):
        self.record = record
        self.calls = 0

    async def get_key_version(self, key_version_id):
        self.calls += 1
        if self.record is None or self.record.key_version_id != key_version_id:
            return None
        return self.record


class FakeKmsClient:
    def __init__(self, response):
        self.response = response
        self.calls = []

    async def sign(self, key_version_id, message):
        self.calls.append((key_version_id, message))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


class KmsRightsSignerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self.key_id = "kms/rights-ed25519/version/7"
        self.message = b"DSSEv1 exact pre-authentication encoding"
        self.signature = self.private_key.sign(self.message)

    def _signer(self, *, status="active", response=None, public_key=None):
        registry = FakeKeyRegistry(TrustedKeyVersion(
            self.key_id,
            self.public_key if public_key is None else public_key,
            status,
            "Ed25519",
        ))
        kms = FakeKmsClient(
            response if response is not None else KmsSignatureResponse(self.key_id, self.signature)
        )
        return KmsRightsSigner(
            kms, registry, self.key_id, hashlib.sha256(
                (self.public_key if public_key is None else public_key)
            ).hexdigest()
        ), registry, kms

    async def test_valid_kms_signature_is_independently_verified(self):
        signer, registry, kms = self._signer()
        result = await signer.sign_dsse_pae(self.message)
        self.private_key.public_key().verify(result.signature, self.message)
        self.assertEqual(result.key_id, self.key_id)
        self.assertEqual(registry.calls, 2)
        self.assertEqual(kms.calls, [(self.key_id, self.message)])

    async def test_inactive_key_version_is_rejected_before_kms_call(self):
        signer, registry, kms = self._signer(status="revoked")
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(registry.calls, 1)
        self.assertEqual(kms.calls, [])

    async def test_unknown_key_version_is_rejected_before_kms_call(self):
        registry = FakeKeyRegistry(None)
        kms = FakeKmsClient(KmsSignatureResponse(self.key_id, self.signature))
        signer = KmsRightsSigner(kms, registry, self.key_id, hashlib.sha256(self.public_key).hexdigest())
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(kms.calls, [])

    async def test_wrong_key_version_returned_by_kms_is_rejected(self):
        signer, _, kms = self._signer(
            response=KmsSignatureResponse("kms/other-key/version/1", self.signature)
        )
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(len(kms.calls), 1)

    async def test_invalid_signature_is_rejected(self):
        signer, _, _ = self._signer(
            response=KmsSignatureResponse(self.key_id, b"z" * 64)
        )
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)

    async def test_malformed_signature_length_is_rejected(self):
        signer, _, _ = self._signer(
            response=KmsSignatureResponse(self.key_id, b"short")
        )
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)

    async def test_invalid_public_key_is_rejected_before_kms_call(self):
        signer, _, kms = self._signer(public_key=b"short")
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(kms.calls, [])

    async def test_wrong_algorithm_is_rejected_before_kms_call(self):
        registry = FakeKeyRegistry(TrustedKeyVersion(
            self.key_id, self.public_key, "active", "RSA"
        ))
        kms = FakeKmsClient(KmsSignatureResponse(self.key_id, self.signature))
        signer = KmsRightsSigner(kms, registry, self.key_id, hashlib.sha256(self.public_key).hexdigest())
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(kms.calls, [])

    async def test_empty_or_non_byte_message_is_rejected(self):
        signer, _, kms = self._signer()
        for message in (b"", "not-bytes", None):
            with self.subTest(message=message):
                with self.assertRaises(RightsSigningError):
                    await signer.sign_dsse_pae(message)
        self.assertEqual(kms.calls, [])


    async def test_registry_key_substitution_fails_pinned_fingerprint_check(self):
        other_private = Ed25519PrivateKey.generate()
        other_public = other_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        registry = FakeKeyRegistry(TrustedKeyVersion(
            self.key_id, other_public, "active", "Ed25519"
        ))
        kms = FakeKmsClient(KmsSignatureResponse(
            self.key_id, other_private.sign(self.message)
        ))
        signer = KmsRightsSigner(
            kms, registry, self.key_id, hashlib.sha256(self.public_key).hexdigest()
        )
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(kms.calls, [])

    async def test_key_registry_revocation_takes_effect_without_restarting_signer(self):
        signer, registry, kms = self._signer()
        await signer.sign_dsse_pae(self.message)
        registry.record = TrustedKeyVersion(
            self.key_id, self.public_key, "revoked", "Ed25519"
        )
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(len(kms.calls), 1)

    async def test_registry_revocation_during_kms_call_discards_signature(self):
        registry = FakeKeyRegistry(TrustedKeyVersion(
            self.key_id, self.public_key, "active", "Ed25519"
        ))

        class RevokingKmsClient:
            async def sign(inner_self, key_version_id, message):
                registry.record = TrustedKeyVersion(
                    self.key_id, self.public_key, "revoked", "Ed25519"
                )
                return KmsSignatureResponse(
                    key_version_id, self.private_key.sign(message)
                )

        signer = KmsRightsSigner(
            RevokingKmsClient(), registry, self.key_id,
            hashlib.sha256(self.public_key).hexdigest(),
        )
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(registry.calls, 2)

    async def test_registry_unavailable_after_kms_call_discards_signature(self):
        class UnavailableAfterSigningRegistry:
            def __init__(inner_self):
                inner_self.calls = 0

            async def get_key_version(inner_self, key_version_id):
                inner_self.calls += 1
                if inner_self.calls == 1:
                    return TrustedKeyVersion(
                        self.key_id, self.public_key, "active", "Ed25519"
                    )
                raise RuntimeError("registry unavailable")

        kms = FakeKmsClient(KmsSignatureResponse(self.key_id, self.signature))
        registry = UnavailableAfterSigningRegistry()
        signer = KmsRightsSigner(
            kms, registry, self.key_id, hashlib.sha256(self.public_key).hexdigest()
        )
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)
        self.assertEqual(registry.calls, 2)
        self.assertEqual(len(kms.calls), 1)

    async def test_unexpected_kms_response_type_is_rejected(self):
        signer, _, _ = self._signer(response={"key_version_id": self.key_id, "signature": self.signature})
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)

    async def test_kms_unavailability_fails_closed(self):
        signer, _, _ = self._signer(response=TimeoutError("kms unavailable"))
        with self.assertRaises(RightsSigningError):
            await signer.sign_dsse_pae(self.message)


if __name__ == "__main__":
    unittest.main()
