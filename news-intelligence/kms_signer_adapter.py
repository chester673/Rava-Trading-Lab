"""KMS/HSM adapter; private-key material is never accepted or exported."""
from __future__ import annotations

import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from rights_signer import KmsSignatureResponse, RightsSignature, TrustedKeyVersion


class RightsSigningError(RuntimeError):
    """Raised when KMS key identity, lifecycle or signature verification fails."""


class KmsRightsSigner:
    """Sign DSSE PAE through one pinned, currently active KMS key version.

    The adapter accepts only a key-version identifier and public-key pin. It
    never accepts private-key bytes, exports keys, or persists signing material.
    Registry status and public-key fingerprint are checked on every call so a
    revoked/retired key cannot continue signing through a long-lived process.
    """

    def __init__(
        self,
        kms_client,
        key_registry,
        active_key_version_id: str,
        expected_public_key_sha256: str,
    ):
        if not isinstance(active_key_version_id, str) or not active_key_version_id.strip():
            raise ValueError("an active KMS key-version identifier is required")
        if (
            not isinstance(expected_public_key_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_public_key_sha256) is None
        ):
            raise ValueError("a pinned lowercase SHA-256 public-key fingerprint is required")
        self._kms_client = kms_client
        self._key_registry = key_registry
        self._active_key_version_id = active_key_version_id
        self._expected_public_key_sha256 = expected_public_key_sha256

    async def sign_dsse_pae(self, message: bytes) -> RightsSignature:
        if not isinstance(message, bytes) or not message:
            raise RightsSigningError("DSSE PAE message must be non-empty bytes")

        try:
            key = await self._key_registry.get_key_version(
                self._active_key_version_id
            )
        except Exception as exc:
            raise RightsSigningError("trusted key registry is unavailable") from exc

        if not isinstance(key, TrustedKeyVersion):
            raise RightsSigningError("active trusted KMS key version is unavailable")
        if key.key_version_id != self._active_key_version_id:
            raise RightsSigningError("trusted key registry returned an unexpected key version")
        if key.status != "active":
            raise RightsSigningError("KMS key version is not active")
        if key.algorithm != "Ed25519":
            raise RightsSigningError("KMS key version uses an unsupported signing algorithm")
        if not isinstance(key.public_key, bytes) or len(key.public_key) != 32:
            raise RightsSigningError("trusted Ed25519 public key is malformed")
        fingerprint = hashlib.sha256(key.public_key).hexdigest()
        if fingerprint != self._expected_public_key_sha256:
            raise RightsSigningError("trusted public key does not match the pinned fingerprint")

        try:
            response = await self._kms_client.sign(
                self._active_key_version_id, message
            )
        except Exception as exc:
            raise RightsSigningError("KMS signing operation failed") from exc

        if not isinstance(response, KmsSignatureResponse):
            raise RightsSigningError("KMS returned an invalid signing response")
        if response.key_version_id != self._active_key_version_id:
            raise RightsSigningError("KMS signed with an unexpected key version")
        if not isinstance(response.signature, bytes) or len(response.signature) != 64:
            raise RightsSigningError("KMS returned a malformed Ed25519 signature")

        # Re-read lifecycle state after the remote signing operation. If the
        # key was revoked/retired while KMS was processing, discard the result.
        try:
            current_key = await self._key_registry.get_key_version(
                self._active_key_version_id
            )
        except Exception as exc:
            raise RightsSigningError(
                "trusted key registry is unavailable after KMS signing"
            ) from exc
        if not isinstance(current_key, TrustedKeyVersion):
            raise RightsSigningError("active trusted KMS key version disappeared during signing")
        if (
            current_key.key_version_id != self._active_key_version_id
            or current_key.status != "active"
            or current_key.algorithm != "Ed25519"
            or not isinstance(current_key.public_key, bytes)
            or len(current_key.public_key) != 32
            or hashlib.sha256(current_key.public_key).hexdigest()
                != self._expected_public_key_sha256
        ):
            raise RightsSigningError("KMS key version changed or was revoked during signing")

        try:
            Ed25519PublicKey.from_public_bytes(key.public_key).verify(
                response.signature, message
            )
        except (InvalidSignature, ValueError) as exc:
            raise RightsSigningError(
                "KMS signature failed independent Ed25519 verification"
            ) from exc

        return RightsSignature(
            key_id=self._active_key_version_id,
            signature=response.signature,
        )
