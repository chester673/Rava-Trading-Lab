"""Provider-neutral interfaces for KMS-backed rights signing."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class RightsSignature:
    key_id: str
    signature: bytes


@dataclass(frozen=True)
class KmsSignatureResponse:
    key_version_id: str
    signature: bytes


@dataclass(frozen=True)
class TrustedKeyVersion:
    key_version_id: str
    public_key: bytes
    status: str
    algorithm: str = "Ed25519"


class KmsSigningClient(Protocol):
    async def sign(self, key_version_id: str, message: bytes) -> KmsSignatureResponse: ...


class TrustedPublicKeyRegistry(Protocol):
    async def get_key_version(self, key_version_id: str) -> TrustedKeyVersion | None: ...
