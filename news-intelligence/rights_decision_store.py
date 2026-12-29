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
        or set(scope) != {"action", "target_language"}
        or scope.get("action") != "translate"
        or not isinstance(scope.get("target_language"), str)
        or not scope["target_language"].strip()
    ):
        raise ValueError("scope must bind translate action and a target language")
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
            async with connection.transaction():
                await connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                    record.decision_series_id,
                )
                current = await connection.fetchrow(
                    "SELECT d.decision_version, c.state FROM public.rni_rights_decision_current AS c "
                    "JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id "
                    "WHERE c.decision_series_id = $1 FOR UPDATE OF c",
                    record.decision_series_id,
                )
                version = (int(current["decision_version"]) + 1) if current else 1
                await connection.execute(
                    """
                    INSERT INTO public.rni_rights_decisions (
                        decision_id, decision_series_id, decision_version, provider_id, provider_item_id,
                        source_revision, source_contract_version, source_title_hash,
                        source_body_hash, rights_classification, scope,
                        authorization_document_ref, approver_id, issued_at, expires_at,
                        recorded_by, correlation_id
                    ) VALUES (
                        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,
                        $12,$13,$14,$15,$16,$17
                    )
                    """,
                    record.decision_id, record.decision_series_id, version,
                    record.provider_id, record.provider_item_id, record.source_revision,
                    record.source_contract_version, record.source_title_hash,
                    record.source_body_hash, json.dumps(dict(record.rights_classification)),
                    json.dumps(dict(record.scope)), record.authorization_document_ref,
                    record.approver_id, record.issued_at, record.expires_at,
                    record.recorded_by, record.correlation_id,
                )
                await connection.execute(
                    """
                    INSERT INTO public.rni_rights_decision_current
                        (decision_series_id, decision_id, state)
                    VALUES ($1,$2,'approved')
                    ON CONFLICT (decision_series_id) DO UPDATE SET
                        decision_id = EXCLUDED.decision_id,
                        state = 'approved',
                        updated_at = clock_timestamp()
                    """,
                    record.decision_series_id, record.decision_id,
                )
                await connection.execute(
                    """
                    INSERT INTO public.rni_rights_decision_events
                        (decision_id, decision_version, event_type, actor_id,
                         reason_code, correlation_id)
                    VALUES ($1,$2,$3,$4,$5,$6)
                    """,
                    record.decision_id, version,
                    "approved" if version == 1 else "revised",
                    record.recorded_by, "decision_version_recorded",
                    record.correlation_id,
                )
                return version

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
            async with connection.transaction():
                row = await connection.fetchrow(
                    """
                    UPDATE public.rni_rights_decision_current AS c
                       SET state = 'revoked', updated_at = clock_timestamp()
                     WHERE c.decision_id = $1 AND c.state = 'approved'
                       AND EXISTS (
                           SELECT 1 FROM public.rni_rights_decisions AS d
                            WHERE d.decision_id = c.decision_id
                              AND d.decision_version = $2
                       )
                    RETURNING decision_id
                    """,
                    decision_id, version,
                )
                if row is None:
                    return False
                await connection.execute(
                    """
                    INSERT INTO public.rni_rights_decision_events
                        (decision_id, decision_version, event_type, actor_id,
                         reason_code, correlation_id)
                    VALUES ($1,$2,'revoked',$3,$4,$5)
                    """,
                    decision_id, version, actor_id, reason_code, correlation_id,
                )
                return True
