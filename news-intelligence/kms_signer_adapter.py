"""KMS/HSM adapter; private-key material is never accepted or exported."""
from __future__ import annotations

from rights_signer import RightsSignature


class RightsSigningError(RuntimeError):
    """Raised when KMS key identity, lifecycle or signature verification fails."""


class KmsRightsSigner:
    def __init__(self, kms_client, key_registry, active_key_version_id: str):
        self._kms_client = kms_client
        self._key_registry = key_registry
        self._active_key_version_id = active_key_version_id

    async def sign_dsse_pae(self, message: bytes) -> RightsSignature:
        raise NotImplementedError("KMS signing behavior is not implemented yet")
