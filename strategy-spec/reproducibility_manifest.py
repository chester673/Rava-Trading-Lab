"""Canonical JSON and immutable provenance manifests for backtest runs.

This module deliberately has no filesystem, database, API, or engine dependencies.
"""
from __future__ import annotations

import copy
import hashlib
import math
import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

import rfc8785

CANONICALIZATION_VERSION = "rfc8785-jcs-v1"
_BAR_FIELDS = (
    "symbol", "timeframe", "timestamp", "open", "high", "low", "close",
    "volume", "is_closed",
)
_SOURCE_KINDS = {"uploaded_file", "api_payload", "connector_capture", "unknown"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_REQUIRED_EXECUTION_FIELDS = {
    "initial_balance", "account_currency", "point_size", "cost_model",
    "risk_sizing", "price_basis", "trade_start_time", "split_timestamp",
    "warmup_policy", "session_timezone", "session_calendar_id", "engine_behavior",
}


class ManifestCanonicalizationError(ValueError):
    """Raised when a value cannot be represented by the manifest JCS contract."""


def _validate_json_value(value: Any, path: str = "$") -> None:
    """Reject non-JSON values before handing them to the JCS implementation."""
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        # JCS represents numbers as IEEE-754 binary64 values. Restrict integers
        # to the interoperable exact-integer range instead of allowing rounding.
        if abs(value) > (2**53 - 1):
            raise ManifestCanonicalizationError(
                f"{path} contains an integer outside the exact JSON number range"
            )
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ManifestCanonicalizationError(f"{path} contains a non-finite number")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ManifestCanonicalizationError(
                    f"{path} contains a non-string object key"
                )
            _validate_json_value(item, f"{path}.{key}")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_json_value(item, f"{path}[{index}]")
        return
    raise ManifestCanonicalizationError(
        f"{path} contains unsupported JSON value type: {type(value).__name__}"
    )


def canonical_json_bytes(
    value: Any, *, version: str = CANONICALIZATION_VERSION
) -> bytes:
    """Serialize JSON-compatible data using the versioned RFC 8785 JCS contract."""
    if version != CANONICALIZATION_VERSION:
        raise ManifestCanonicalizationError(
            f"unsupported canonicalization version: {version}"
        )
    _validate_json_value(value)
    try:
        return rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, OverflowError, TypeError, ValueError) as exc:
        raise ManifestCanonicalizationError(
            f"value cannot be canonicalized with {version}"
        ) from exc


def sha256_digest(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of exact bytes."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(
    value: Any, *, version: str = CANONICALIZATION_VERSION
) -> str:
    """Return the SHA-256 digest of a value's canonical JSON representation."""
    return sha256_digest(canonical_json_bytes(value, version=version))


def _utc_timestamp(value: Any, field: str) -> tuple[datetime, str]:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an offset-aware ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone offset")
    normalized = parsed.astimezone(timezone.utc)
    rendered = normalized.isoformat().replace("+00:00", "Z")
    return normalized, rendered


def _finite_number(value: Any, field: str, *, positive: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be numeric")
    number = float(value)
    if not math.isfinite(number) or (positive and number <= 0):
        qualifier = "finite and positive" if positive else "finite"
        raise ValueError(f"{field} must be {qualifier}")
    return number


def _normalized_bars(
    bars: Sequence[Mapping[str, Any]], *, symbol: str, timeframe: str
) -> list[dict[str, Any]]:
    if isinstance(bars, (str, bytes)) or not isinstance(bars, Sequence) or len(bars) < 2:
        raise ValueError("at least two completed historical bars are required")

    normalized: list[dict[str, Any]] = []
    previous_time: datetime | None = None
    for index, source in enumerate(bars):
        if not isinstance(source, Mapping):
            raise ValueError(f"bar {index} must be an object")
        missing = [field for field in _BAR_FIELDS if field not in source]
        if missing:
            raise ValueError(f"bar {index} is missing fields: {', '.join(missing)}")
        if source["symbol"] != symbol or source["timeframe"] != timeframe:
            raise ValueError(f"bar {index} symbol/timeframe does not match dataset metadata")
        if source["is_closed"] is not True:
            raise ValueError(f"bar {index} is not explicitly marked completed")

        parsed_time, timestamp = _utc_timestamp(source["timestamp"], f"bar {index} timestamp")
        if previous_time is not None and parsed_time <= previous_time:
            raise ValueError("bars must be unique and strictly chronological oldest-to-newest")
        previous_time = parsed_time

        row: dict[str, Any] = {
            "symbol": symbol,
            "timeframe": timeframe,
            "timestamp": timestamp,
            "open": _finite_number(source["open"], f"bar {index} open", positive=True),
            "high": _finite_number(source["high"], f"bar {index} high", positive=True),
            "low": _finite_number(source["low"], f"bar {index} low", positive=True),
            "close": _finite_number(source["close"], f"bar {index} close", positive=True),
            "volume": _finite_number(source["volume"], f"bar {index} volume"),
            "is_closed": True,
        }
        if row["volume"] < 0:
            raise ValueError(f"bar {index} volume cannot be negative")
        if row["high"] < max(row["open"], row["close"]) or row["low"] > min(row["open"], row["close"]):
            raise ValueError(f"bar {index} OHLC values are inconsistent")
        normalized.append(row)
    return normalized


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def classify_reproducibility(manifest: Mapping[str, Any]) -> str:
    """Return replayable only when snapshots and all required pins are resolvable."""
    try:
        strategy = manifest["strategy"]
        dataset = manifest["dataset"]
        engine = manifest["engine"]
        runtime = manifest["runtime"]
        execution = manifest["execution"]
        validation = manifest["validation"]
    except (KeyError, TypeError):
        return "incomplete"

    if not strategy.get("snapshot_ref") or not _is_sha256(strategy.get("specification_sha256")):
        return "incomplete"
    if not dataset.get("snapshot_ref") or not _is_sha256(dataset.get("canonical_bars_sha256")):
        return "incomplete"
    if not _COMMIT_RE.fullmatch(str(engine.get("engine_source_commit", ""))):
        return "incomplete"
    if not _is_sha256(engine.get("engine_tree_sha256")):
        return "incomplete"
    if not _is_sha256(runtime.get("dependency_lock_sha256")) or not runtime.get("dependency_lock_ref"):
        return "incomplete"
    if not all(runtime.get(field) for field in (
        "python_version", "implementation", "platform_system",
        "machine_architecture", "randomness_policy",
    )):
        return "incomplete"
    if not _REQUIRED_EXECUTION_FIELDS.issubset(execution):
        return "incomplete"
    if not validation.get("strategy_validator_version") or not validation.get("market_data_validator_version"):
        return "incomplete"
    if validation.get("strategy_valid") is not True or validation.get("bars_valid") is not True:
        return "incomplete"
    return "replayable"


def build_manifest(
    *,
    run_id: str,
    created_at: str,
    strategy_snapshot: Mapping[str, Any],
    strategy_snapshot_ref: str,
    dataset_metadata: Mapping[str, Any],
    bars: Sequence[Mapping[str, Any]],
    dataset_snapshot_ref: str,
    engine: Mapping[str, Any],
    runtime: Mapping[str, Any],
    execution: Mapping[str, Any],
    validation: Mapping[str, Any],
) -> dict[str, Any]:
    """Build an immutable, input-complete manifest envelope for one backtest."""
    try:
        normalized_run_id = str(uuid.UUID(run_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("run_id must be a valid UUID") from exc
    _, normalized_created_at = _utc_timestamp(created_at, "created_at")

    for ref, field in (
        (strategy_snapshot_ref, "strategy_snapshot_ref"),
        (dataset_snapshot_ref, "dataset_snapshot_ref"),
    ):
        if not isinstance(ref, str) or not ref.strip():
            raise ValueError(f"{field} must be a non-empty immutable reference")

    if not isinstance(strategy_snapshot, Mapping):
        raise ValueError("strategy_snapshot must be an object")
    if not isinstance(dataset_metadata, Mapping):
        raise ValueError("dataset_metadata must be an object")
    for section, name in (
        (engine, "engine"), (runtime, "runtime"),
        (execution, "execution"), (validation, "validation"),
    ):
        if not isinstance(section, Mapping):
            raise ValueError(f"{name} must be an object")

    strategy_copy = copy.deepcopy(dict(strategy_snapshot))
    metadata = copy.deepcopy(dict(dataset_metadata))
    engine_copy = copy.deepcopy(dict(engine))
    runtime_copy = copy.deepcopy(dict(runtime))
    execution_copy = copy.deepcopy(dict(execution))
    validation_copy = copy.deepcopy(dict(validation))

    required_dataset_fields = ("dataset_id", "source_kind", "symbol", "timeframe", "price_basis")
    missing_dataset = [field for field in required_dataset_fields if not metadata.get(field)]
    if missing_dataset:
        raise ValueError("dataset_metadata is missing required fields: " + ", ".join(missing_dataset))
    if metadata["source_kind"] not in _SOURCE_KINDS:
        raise ValueError("dataset_metadata.source_kind is unsupported")

    identity = strategy_copy.get("identity")
    if not isinstance(identity, Mapping):
        raise ValueError("strategy_snapshot.identity must be an object")
    if not strategy_copy.get("schema_version"):
        raise ValueError("strategy_snapshot.schema_version is required")

    normalized = _normalized_bars(
        bars, symbol=metadata["symbol"], timeframe=metadata["timeframe"]
    )
    strategy_section = {
        "strategy_record_id": None,
        "strategy_id": identity.get("id"),
        "strategy_name": identity.get("name"),
        "strategy_version": identity.get("version"),
        "schema_version": strategy_copy["schema_version"],
        "validator_version": validation_copy.get("strategy_validator_version"),
        "canonicalization_version": CANONICALIZATION_VERSION,
        "specification_sha256": canonical_sha256(strategy_copy),
        "snapshot_ref": strategy_snapshot_ref,
    }
    dataset_section = {
        **metadata,
        "canonicalization_version": CANONICALIZATION_VERSION,
        "canonical_bars_sha256": canonical_sha256(normalized),
        "snapshot_ref": dataset_snapshot_ref,
        "bar_count": len(normalized),
        "first_timestamp_utc": normalized[0]["timestamp"],
        "last_timestamp_utc": normalized[-1]["timestamp"],
        "all_bars_closed": True,
    }

    # Validate every persisted section against the JSON/JCS data model now,
    # rather than failing later while finalizing a completed run.
    for section in (strategy_section, dataset_section, engine_copy, runtime_copy, execution_copy, validation_copy):
        canonical_json_bytes(section)

    manifest: dict[str, Any] = {
        "manifest_version": "1.0.0",
        "run_id": normalized_run_id,
        "created_at": normalized_created_at,
        "execution_state": "running",
        "strategy": strategy_section,
        "dataset": dataset_section,
        "engine": engine_copy,
        "runtime": runtime_copy,
        "execution": execution_copy,
        "validation": validation_copy,
        "artifacts": {
            "strategy_snapshot_ref": strategy_snapshot_ref,
            "dataset_snapshot_ref": dataset_snapshot_ref,
            "manifest_sha256": None,
            "result_sha256": None,
        },
        "reproducibility": {
            "status": "incomplete",
            "verification_status": "not_verified",
            "input_sha256": None,
        },
    }
    input_projection = {
        "strategy_sha256": strategy_section["specification_sha256"],
        "canonical_bars_sha256": dataset_section["canonical_bars_sha256"],
        "engine": engine_copy,
        "runtime": runtime_copy,
        "execution": execution_copy,
        "validation_contract": {
            "strategy_validator_version": validation_copy.get("strategy_validator_version"),
            "market_data_validator_version": validation_copy.get("market_data_validator_version"),
        },
    }
    manifest["reproducibility"]["input_sha256"] = canonical_sha256(input_projection)
    manifest["reproducibility"]["status"] = classify_reproducibility(manifest)
    return manifest


def finalize_manifest(
    manifest: Mapping[str, Any], *, execution_state: str, result_digest: str | None
) -> dict[str, Any]:
    """Return a finalized copy; never mutate the original input manifest."""
    if not isinstance(manifest, Mapping):
        raise ValueError("manifest must be an object")
    if execution_state not in {"succeeded", "failed"}:
        raise ValueError("execution_state must be succeeded or failed")
    if manifest.get("execution_state") != "running":
        raise ValueError("only a running manifest can be finalized")
    if manifest.get("artifacts", {}).get("manifest_sha256") is not None:
        raise ValueError("manifest is already finalized")
    if execution_state == "succeeded" and not _is_sha256(result_digest):
        raise ValueError("a successful execution requires a lowercase SHA-256 result_digest")
    if execution_state == "failed" and result_digest is not None:
        raise ValueError("a failed execution cannot carry a result_digest")

    finalized = copy.deepcopy(dict(manifest))
    finalized["execution_state"] = execution_state
    finalized["artifacts"]["result_sha256"] = result_digest
    finalized["artifacts"]["manifest_sha256"] = None
    digest_payload = copy.deepcopy(finalized)
    del digest_payload["artifacts"]["manifest_sha256"]
    finalized["artifacts"]["manifest_sha256"] = canonical_sha256(digest_payload)
    return finalized
