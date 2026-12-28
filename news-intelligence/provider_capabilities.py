"""Fail-closed scaffold for the RNI provider capability evaluator.

This module exists only to make the contract tests executable. The evaluator
intentionally remains unimplemented until the tests demonstrate behavioral
failures; do not treat this scaffold as a production rights decision.
"""
from __future__ import annotations


class ProviderCapabilityError(ValueError):
    """Raised when a provider review record is structurally invalid."""


def evaluate_provider_capability(record: dict) -> dict:
    """Validate review metadata, then fail closed pending full evaluation."""
    if not isinstance(record, dict):
        raise ProviderCapabilityError("provider record must be a mapping")

    if not record.get("evidence_refs"):
        raise ProviderCapabilityError("evidence_refs are required")
    if not record.get("reviewed_at"):
        raise ProviderCapabilityError("reviewed_at is required")

    # Safe baseline: no provider is approved by an incomplete evaluator.
    return {
        "provider_id": record.get("provider_id"),
        "status": "pending_verification",
        "reasons": ["capability_evaluation_not_implemented"],
        "limits": {},
        "content_rights": {},
    }
