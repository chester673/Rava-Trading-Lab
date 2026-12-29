"""One-time, operation-bound translation permits for RNI."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import re
from uuid import UUID, uuid4

from rights_attestation import verify_translation_rights_attestation_v2


_OPERATION_ID = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class TranslationPermit:
    permit_id: str
    operation_id: str
    decision_id: str
    decision_version: int
    expires_at: datetime
    operation_kind: str


@dataclass(frozen=True)
class ProviderOperationStatus:
    operation_id: str
    permit_id: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_title_hash: str
    source_body_hash: str
    target_language: str
    operation_kind: str
    state: str
    created_at: datetime
    updated_at: datetime
    finalized_translation_id: str | None


def _verified_envelope(envelope, request, trusted_public_keys, expected_decision_id=None, operation_kind=None):
    canonical = verify_translation_rights_attestation_v2(
        envelope, request, trusted_public_keys
    )
    try:
        parsed = json.loads(canonical)
        payload = base64.b64decode(parsed["payload"], validate=True)
        statement = json.loads(payload)
        decision_id = statement["predicate"]["decision_id"]
        signer_key_id = parsed["signatures"][0]["keyid"]
        signed_operation_kind = statement["predicate"]["scope"]["operation_kind"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise PermissionError("could not extract verified rights decision identity") from exc
    if expected_decision_id is not None and decision_id != expected_decision_id:
        raise PermissionError("permit decision_id does not match signed rights evidence")
    if operation_kind is not None and signed_operation_kind != operation_kind:
        raise PermissionError("requested operation kind does not match signed rights evidence")
    return (
        canonical,
        json.loads(canonical),
        hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        decision_id,
        signer_key_id,
        signed_operation_kind,
    )


class PostgresTranslationPermitService:
    """Separate authority-side issuance and writer-side consumption capabilities.

    The authority deployment supplies only authority_pool. The translation
    writer deployment supplies only writer_pool. Neither service receives
    credentials for the other's database capability.
    """

    def __init__(
        self, *, authority_pool=None, writer_pool=None,
        trusted_public_keys=None, max_permit_lifetime_seconds=None,
    ):
        if trusted_public_keys is not None and not isinstance(trusted_public_keys, dict):
            raise TypeError("trusted_public_keys must be a mapping")
        if max_permit_lifetime_seconds is not None and (
            isinstance(max_permit_lifetime_seconds, bool)
            or not isinstance(max_permit_lifetime_seconds, int)
            or not 1 <= max_permit_lifetime_seconds <= 3600
        ):
            raise ValueError("max_permit_lifetime_seconds must be between 1 and 3600")
        self._authority_pool = authority_pool
        self._writer_pool = writer_pool
        self._trusted_public_keys = trusted_public_keys
        self._max_permit_lifetime_seconds = max_permit_lifetime_seconds

    async def issue(
        self, decision_id: str, operation_id: str, request, envelope,
        *, operation_kind: str, actor_id: str, correlation_id: str,
    ) -> TranslationPermit:
        if self._authority_pool is None:
            raise PermissionError("permit issuance capability is unavailable")
        if not isinstance(decision_id, str) or not decision_id.strip():
            raise ValueError("decision_id must be a non-empty string")
        if not isinstance(operation_id, str) or not _OPERATION_ID.fullmatch(operation_id):
            raise ValueError("operation_id must be a lowercase SHA-256 idempotency key")
        if self._max_permit_lifetime_seconds is None:
            raise ValueError("permit lifetime policy is not configured")
        for name, value in (("actor_id", actor_id), ("correlation_id", correlation_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

        if not isinstance(operation_kind, str) or operation_kind not in {"provider_translation", "human_correction"}:
            raise ValueError("operation_kind must be explicitly provider_translation or human_correction")
        _canonical, envelope_json, digest, signed_decision_id, key_id, signed_kind = _verified_envelope(
            envelope, request, self._trusted_public_keys, decision_id, operation_kind
        )
        async with self._authority_pool.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT * FROM public.rni_issue_translation_permit(
                    $1::uuid, $2::text, $3::text, $4::text, $5::text,
                    $6::text, $7::text, $8::text, $9::text, $10::text,
                    $11::text, $12::text, $13::jsonb, $14::integer, $15::text, $16::text
                )
                """,
                uuid4(), signed_decision_id, operation_id,
                request.provider_id, request.provider_item_id, request.source_revision,
                request.source_title_hash, request.source_body_hash,
                request.target_language, signed_kind, digest, key_id,
                json.dumps(envelope_json, ensure_ascii=False, separators=(",", ":")),
                self._max_permit_lifetime_seconds, actor_id, correlation_id,
            )
        if row is None:
            raise RuntimeError("permit issuance did not return a permit")
        expires_at = row["expires_at"]
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
            raise RuntimeError("permit database returned an invalid expiry timestamp")
        return TranslationPermit(
            permit_id=str(row["permit_id"]),
            operation_id=operation_id,
            decision_id=signed_decision_id,
            decision_version=int(row["decision_version"]),
            expires_at=expires_at,
            operation_kind=signed_kind,
        )

    async def consume(
        self, permit: TranslationPermit, request, envelope,
        *, operation_id: str, operation_kind: str, actor_id: str = "translation-writer", correlation_id: str | None = None,
    ) -> bool:
        """Atomically claim a permit; return only for the first issued->consumed transition.

        Replays return false at the database boundary and are rejected here, so
        callers cannot mistake an idempotent retry for permission to call a provider.
        """
        if self._writer_pool is None:
            raise PermissionError("permit consumption capability is unavailable")
        if not isinstance(permit, TranslationPermit):
            raise TypeError("permit must be a TranslationPermit")
        if not _OPERATION_ID.fullmatch(permit.operation_id):
            raise PermissionError("permit operation identity is invalid")
        if not isinstance(operation_id, str) or operation_id != permit.operation_id:
            raise PermissionError("permit is bound to a different requested operation")
        correlation_id = correlation_id or permit.operation_id
        for name, value in (("actor_id", actor_id), ("correlation_id", correlation_id)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

        if not isinstance(operation_kind, str) or operation_kind not in {"provider_translation", "human_correction"}:
            raise ValueError("operation_kind must be explicit")
        if permit.operation_kind != operation_kind:
            raise PermissionError("permit is bound to a different operation kind")
        canonical, envelope_json, digest, _, _, signed_kind = _verified_envelope(
            envelope, request, self._trusted_public_keys, permit.decision_id, operation_kind
        )
        async with self._writer_pool.acquire() as connection:
            result = await connection.fetchval(
                """
                SELECT public.rni_consume_translation_permit(
                    $1::uuid, $2::text, $3::text, $4::text, $5::text,
                    $6::text, $7::text, $8::text, $9::text, $10::text, $11::jsonb,
                    $12::text, $13::text
                )
                """,
                UUID(permit.permit_id), permit.operation_id,
                request.provider_id, request.provider_item_id, request.source_revision,
                request.source_title_hash, request.source_body_hash,
                request.target_language, signed_kind, digest,
                json.dumps(envelope_json, ensure_ascii=False, separators=(",", ":")),
                actor_id, correlation_id,
            )
        if result is not True:
            raise PermissionError("translation permit was not consumed")
        return True

    async def begin_provider_dispatch(self, operation_id: str) -> bool:
        """Atomically mark the one allowed provider dispatch for this operation."""
        if self._writer_pool is None:
            raise PermissionError("provider dispatch capability is unavailable")
        if not isinstance(operation_id, str) or not _OPERATION_ID.fullmatch(operation_id):
            raise ValueError("operation_id must be a lowercase SHA-256 idempotency key")
        try:
            async with self._writer_pool.acquire() as connection:
                result = await connection.fetchval(
                    "SELECT public.rni_mark_translation_provider_dispatch_v1($1::text)",
                    operation_id,
                )
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "42501":
                raise PermissionError("provider dispatch is not authorized") from exc
            raise
        if result is not True:
            raise PermissionError("provider dispatch was already claimed or permit is not consumed")
        return True

    async def get_provider_operation_status(
        self, operation_id: str
    ) -> ProviderOperationStatus | None:
        """Read metadata for a previously consumed operation; never authorizes replay.

        A durable 'dispatching' record means the provider outcome may be unknown.
        Callers must reconcile upstream by operation_id and must not invoke the
        provider again merely because no finalized artifact is present.
        """
        if self._writer_pool is None:
            raise PermissionError("provider operation read capability is unavailable")
        if not isinstance(operation_id, str) or not _OPERATION_ID.fullmatch(operation_id):
            raise ValueError("operation_id must be a lowercase SHA-256 idempotency key")
        async with self._writer_pool.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT * FROM public.rni_get_translation_provider_operation_v1($1::text)",
                operation_id,
            )
        if row is None:
            return None
        if row["state"] not in {"claimed", "dispatching", "finalized"}:
            raise RuntimeError("provider operation ledger returned an unknown state")
        if row["operation_kind"] not in {"provider_translation", "human_correction"}:
            raise RuntimeError("provider operation ledger has no valid signed operation kind")
        for field in ("created_at", "updated_at"):
            value = row[field]
            if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
                raise RuntimeError("provider operation ledger returned an invalid timestamp")
        return ProviderOperationStatus(
            operation_id=row["operation_id"],
            permit_id=str(row["permit_id"]),
            provider_id=row["provider_id"],
            provider_item_id=row["provider_item_id"],
            source_revision=row["source_revision"],
            source_title_hash=row["source_title_hash"],
            source_body_hash=row["source_body_hash"],
            target_language=row["target_language"],
            operation_kind=row["operation_kind"],
            state=row["state"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            finalized_translation_id=(
                str(row["finalized_translation_id"])
                if row["finalized_translation_id"] is not None else None
            ),
        )
