"""Fail-closed evaluation of Rava News Intelligence provider rights.

This module evaluates documented capability evidence. It does not interpret
copyright law, replace a provider contract, or activate a provider connector.
Unknown and missing permissions are never treated as permission.
"""
from __future__ import annotations

from datetime import date
from typing import Any, Mapping


EVALUATOR_VERSION = "1.0.0"

_RIGHT_FIELDS = ("collection", "storage", "translation", "display", "redistribution")
_RESEARCH_RIGHT_FIELD = "internal_research"
_RIGHT_STATES = frozenset({"permitted", "prohibited", "limited", "unknown", "unverified"})
_ACCESS_STATES = frozenset({"permitted", "prohibited", "limited", "unknown", "unverified"})
_HISTORY_STATES = frozenset({"full", "limited", "unavailable", "unknown", "unverified"})


class ProviderCapabilityError(ValueError):
    """Raised when a provider review record is malformed or lacks review provenance."""


def _non_empty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _require_review_provenance(record: Mapping[str, Any]) -> None:
    if not _non_empty_text(record.get("provider_id")):
        raise ProviderCapabilityError("provider_id is required")

    evidence = record.get("evidence_refs")
    if (
        not isinstance(evidence, list)
        or not evidence
        or any(not _non_empty_text(item) for item in evidence)
    ):
        raise ProviderCapabilityError("evidence_refs are required and must be non-empty strings")

    reviewed_at = record.get("reviewed_at")
    if not _non_empty_text(reviewed_at):
        raise ProviderCapabilityError("reviewed_at is required")
    try:
        date.fromisoformat(reviewed_at)
    except ValueError as exc:
        raise ProviderCapabilityError("reviewed_at must be an ISO-8601 calendar date") from exc


def _state(value: Any, allowed: frozenset[str], *, field: str) -> str:
    if value is None:
        return "unknown"
    if not isinstance(value, str):
        raise ProviderCapabilityError(f"{field} must be a string state")
    normalized = value.strip().lower()
    if normalized not in allowed:
        raise ProviderCapabilityError(f"{field} has unsupported state: {value!r}")
    return normalized


def evaluate_provider_capability(record: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate provider rights for Rava's intended collection and app use.

    Status precedence is: rejected > pending_verification >
    approved_with_limits > approved. A missing right is treated as unknown.
    """
    if not isinstance(record, Mapping):
        raise ProviderCapabilityError("provider record must be a mapping")
    _require_review_provenance(record)

    reasons: list[str] = []
    limits: dict[str, Any] = {}
    content_rights: dict[str, dict[str, Any]] = {}
    rejected = False
    pending = False
    limited = False

    access = record.get("access_method")
    if not isinstance(access, Mapping):
        access = {}
    access_state = _state(
        access.get("programmatic_access"), _ACCESS_STATES,
        field="access_method.programmatic_access",
    )
    if access_state == "prohibited":
        rejected = True
        reasons.append("programmatic_access_not_permitted")
    elif access_state in {"unknown", "unverified"}:
        pending = True
        reasons.append("programmatic_access_unverified")
    elif access_state == "limited":
        limited = True
        reasons.append("programmatic_access_limited")
        access_limits = access.get("limits")
        if not isinstance(access_limits, Mapping) or not access_limits:
            pending = True
            reasons.append("programmatic_access_limit_unverified")
        else:
            limits["access_method"] = dict(access_limits)
    if access_state in {"permitted", "limited"}:
        if not _non_empty_text(access.get("method")) or not _non_empty_text(access.get("evidence_ref")):
            pending = True
            reasons.append("programmatic_access_evidence_missing")

    raw_rights = record.get("content_rights")
    if not isinstance(raw_rights, list) or not raw_rights:
        pending = True
        reasons.append("content_rights_unverified")
        raw_rights = []

    seen_types: set[str] = set()
    for entry in raw_rights:
        if not isinstance(entry, Mapping):
            raise ProviderCapabilityError("each content_rights entry must be a mapping")
        content_type = entry.get("content_type")
        if not _non_empty_text(content_type):
            raise ProviderCapabilityError("content_rights.content_type is required")
        content_type = content_type.strip()
        if content_type in seen_types:
            raise ProviderCapabilityError(f"duplicate content type: {content_type}")
        seen_types.add(content_type)

        rights_for_type: dict[str, str] = {}
        for field in _RIGHT_FIELDS:
            state = _state(entry.get(field), _RIGHT_STATES,
                           field=f"content_rights.{content_type}.{field}")
            rights_for_type[field] = state
            if state == "prohibited":
                rejected = True
                reasons.append(f"{field}_not_permitted:{content_type}")
            elif state in {"unknown", "unverified"}:
                pending = True
                reasons.append(f"{field}_rights_unverified:{content_type}")
            elif state == "limited":
                limited = True
                reasons.append(f"{field}_rights_limited:{content_type}")
                declared_limits = entry.get("limits")
                detail = declared_limits.get(field) if isinstance(declared_limits, Mapping) else None
                if not _non_empty_text(detail):
                    pending = True
                    reasons.append(f"{field}_limit_unverified:{content_type}")

        # Internal research is an independent downstream use right. It is
        # recorded per content type but does not block unrelated provider
        # capabilities such as collection or licensed display.
        research_state = _state(
            entry.get(_RESEARCH_RIGHT_FIELD), _RIGHT_STATES,
            field=f"content_rights.{content_type}.{_RESEARCH_RIGHT_FIELD}",
        )
        rights_for_type[_RESEARCH_RIGHT_FIELD] = research_state
        if research_state == "permitted":
            rights_for_type["internal_research_status"] = "approved"
        elif research_state == "prohibited":
            rights_for_type["internal_research_status"] = "rejected"
        elif research_state == "limited":
            research_limits = entry.get("limits")
            rights_for_type["internal_research_status"] = (
                "approved_with_limits"
                if isinstance(research_limits, Mapping)
                and _non_empty_text(research_limits.get(_RESEARCH_RIGHT_FIELD))
                else "pending_verification"
            )
        else:
            rights_for_type["internal_research_status"] = "pending_verification"
        if not _non_empty_text(entry.get("evidence_ref")):
            pending = True
            reasons.append(f"content_rights_evidence_missing:{content_type}")
        rights_for_type["evidence_ref"] = entry.get("evidence_ref")
        content_rights[content_type] = rights_for_type

    history = record.get("historical_data")
    if not isinstance(history, Mapping):
        history = {}
    history_access = _state(
        history.get("access"), _HISTORY_STATES, field="historical_data.access"
    )
    history_storage = _state(
        history.get("storage"), _RIGHT_STATES, field="historical_data.storage"
    )
    history_limit = history.get("max_days")

    if history_access in {"unknown", "unverified"}:
        pending = True
        reasons.append("historical_access_unverified")
    elif history_access == "unavailable":
        limited = True
        reasons.append("historical_data_unavailable")
    elif history_access == "limited":
        if isinstance(history_limit, bool) or not isinstance(history_limit, int) or history_limit <= 0:
            pending = True
            reasons.append("historical_limit_unverified")
        else:
            limited = True
            reasons.append("historical_data_limited")
    elif history_access == "full":
        if history_limit is not None:
            raise ProviderCapabilityError("historical_data.max_days must be null for full history")

    if history_access in {"full", "limited"}:
        if history_storage == "prohibited":
            rejected = True
            reasons.append("historical_storage_not_permitted")
        elif history_storage in {"unknown", "unverified"}:
            pending = True
            reasons.append("historical_storage_unverified")
        elif history_storage == "limited":
            limited = True
            reasons.append("historical_storage_limited")
            storage_limit = history.get("storage_limit")
            if not _non_empty_text(storage_limit):
                pending = True
                reasons.append("historical_storage_limit_unverified")
            else:
                limits["historical_storage"] = storage_limit
    if history_access in {"full", "limited"} and not _non_empty_text(history.get("evidence_ref")):
        pending = True
        reasons.append("historical_evidence_missing")

    limits["historical_access"] = history_access
    limits["historical_max_days"] = history_limit if history_access == "limited" else None
    limited_rights = []
    for content_type, rights in content_rights.items():
        source_entry = next(
            item for item in raw_rights if item.get("content_type") == content_type
        )
        declared_limits = source_entry.get("limits")
        for field, state in rights.items():
            if state == "limited":
                detail = (
                    declared_limits.get(field)
                    if isinstance(declared_limits, Mapping)
                    else None
                )
                limited_rights.append({
                    "content_type": content_type,
                    "right": field,
                    "detail": detail,
                })
    if limited_rights:
        limits["content_rights"] = limited_rights

    if rejected:
        status = "rejected"
    elif pending:
        status = "pending_verification"
    elif limited:
        status = "approved_with_limits"
    else:
        status = "approved"

    return {
        "evaluator_version": EVALUATOR_VERSION,
        "provider_id": record["provider_id"].strip(),
        "reviewed_at": record["reviewed_at"],
        "evidence_refs": list(record["evidence_refs"]),
        "status": status,
        "reasons": sorted(set(reasons)),
        "limits": limits,
        "access_method": {
            "programmatic_access": access_state,
            "method": access.get("method"),
            "evidence_ref": access.get("evidence_ref"),
        },
        "content_rights": content_rights,
        "historical_data": {
            "access": history_access,
            "max_days": history_limit,
            "storage": history_storage,
            "evidence_ref": history.get("evidence_ref"),
        },
    }
