"""Append-only PostgreSQL storage for versioned RNI rights decisions."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
import json
import re
from typing import Mapping


_RIGHTS = frozenset({
    "collection", "storage", "internal_research",
    "translation", "display", "redistribution",
})
_STATES = frozenset({"permitted", "prohibited", "limited", "unknown", "unverified"})
_HASH = re.compile(r"^[0-9a-f]{64}$")
_OPERATION_KINDS = frozenset({"provider_translation", "human_correction"})


@dataclass(frozen=True)
class RightsDecisionRecord:
    decision_id: str
    decision_series_id: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_contract_version: str
    source_title_hash: str
    source_body_hash: str
    rights_classification: Mapping[str, str]
    scope: Mapping[str, str]
    authorization_document_ref: str
    approver_id: str
    issued_at: datetime
    expires_at: datetime
    recorded_by: str
    correlation_id: str


def validate_rights_decision(record: RightsDecisionRecord) -> None:
    """Validate immutable approval facts before any database operation."""
    if not isinstance(record, RightsDecisionRecord):
        raise TypeError("record must be a RightsDecisionRecord")
    for field in (
        "decision_id", "decision_series_id", "provider_id", "provider_item_id", "source_revision",
        "authorization_document_ref", "approver_id", "recorded_by", "correlation_id",
    ):
        value = getattr(record, field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} must be a non-empty string")
    if record.source_contract_version != "rni-canonical-source-v1":
        raise ValueError("unsupported source contract version")
    if not isinstance(record.source_title_hash, str) or not _HASH.fullmatch(record.source_title_hash):
        raise ValueError("source_title_hash must be a lowercase SHA-256 digest")
    if not isinstance(record.source_body_hash, str) or not _HASH.fullmatch(record.source_body_hash):
        raise ValueError("source_body_hash must be a lowercase SHA-256 digest")
    rights = record.rights_classification
    if not isinstance(rights, Mapping) or set(rights) != _RIGHTS:
        raise ValueError("rights_classification must contain exactly the six rights")
    if any(not isinstance(value, str) or value not in _STATES for value in rights.values()):
        raise ValueError("rights_classification contains an invalid state")
    if any(rights[key] != "permitted" for key in (
        "collection", "storage", "internal_research", "translation"
    )):
        raise PermissionError("decision does not permit internal translation")
    scope = record.scope
    if (
        not isinstance(scope, Mapping)
        or set(scope) != {"action", "target_language", "operation_kind"}
        or scope.get("action") != "translate"
        or not isinstance(scope.get("target_language"), str)
        or not scope["target_language"].strip()
        or not isinstance(scope.get("operation_kind"), str)
        or scope.get("operation_kind") not in _OPERATION_KINDS
    ):
        raise ValueError(
            "scope must bind translate action, target language and an explicit operation kind"
        )
    for field in ("issued_at", "expires_at"):
        value = getattr(record, field)
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"{field} must be timezone-aware")
    if record.expires_at <= record.issued_at:
        raise ValueError("expires_at must be later than issued_at")


class PostgresRightsDecisionStore:
    """Stores immutable decision facts and a separate current-state projection."""

    def __init__(self, pool):
        self._pool = pool

    async def append_decision_version(self, record: RightsDecisionRecord) -> int:
        validate_rights_decision(record)
        # Snapshot mutable mappings before the first await, then validate the
        # exact values that will be persisted. The caller may retain references
        # to the original dicts and mutate them while pool acquisition waits.
        record = replace(
            record,
            rights_classification=dict(record.rights_classification),
            scope=dict(record.scope),
        )
        validate_rights_decision(record)
        async with self._pool.acquire() as connection:
            version = await connection.fetchval(
                """
                SELECT public.rni_append_rights_decision_v1(
                    $1::text, $2::text, $3::text, $4::text, $5::text, $6::text,
                    $7::text, $8::text, $9::jsonb, $10::jsonb, $11::text,
                    $12::text, $13::timestamptz, $14::timestamptz,
                    $15::text, $16::text
                )
                """,
                record.decision_id, record.decision_series_id,
                record.provider_id, record.provider_item_id, record.source_revision,
                record.source_contract_version, record.source_title_hash,
                record.source_body_hash, json.dumps(dict(record.rights_classification)),
                json.dumps(dict(record.scope)), record.authorization_document_ref,
                record.approver_id, record.issued_at, record.expires_at,
                record.recorded_by, record.correlation_id,
            )
        return int(version)

    async def get_approved_decision(self, decision_id: str):
        if not isinstance(decision_id, str) or not decision_id.strip():
            raise ValueError("decision_id must be a non-empty string")
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT d.decision_id, 'approved' AS approval_status,
                       d.decision_version, d.provider_id, d.provider_item_id,
                       d.source_revision, d.source_contract_version,
                       d.source_title_hash, d.source_body_hash,
                       d.rights_classification, d.scope,
                       d.authorization_document_ref, d.approver_id,
                       d.issued_at, d.expires_at
                FROM public.rni_rights_decisions AS d
                JOIN public.rni_rights_decision_current AS c
                  ON c.decision_id = d.decision_id
                WHERE d.decision_id = $1
                  AND c.state = 'approved'
                  AND d.expires_at > clock_timestamp()
                """,
                decision_id,
            )
        if row is None:
            return None
        result = dict(row)
        for field in ("rights_classification", "scope"):
            value = result[field]
            if isinstance(value, str):
                result[field] = json.loads(value)
        return result

    async def revoke_decision(
        self, decision_id: str, version: int, actor_id: str,
        reason_code: str, correlation_id: str,
    ) -> bool:
        for name, value in (
            ("decision_id", decision_id), ("actor_id", actor_id),
            ("reason_code", reason_code), ("correlation_id", correlation_id),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ValueError("version must be a positive integer")
        async with self._pool.acquire() as connection:
            result = await connection.fetchval(
                """
                SELECT public.rni_revoke_rights_decision_v1(
                    $1::text, $2::integer, $3::text, $4::text, $5::text
                )
                """,
                decision_id, version, actor_id, reason_code, correlation_id,
            )
        return result is True
