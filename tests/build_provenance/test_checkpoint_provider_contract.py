"""Reference-model tests for the External Checkpoint Provider CAS contract.

This deliberately test-only model exercises atomic sequencing, idempotency,
and read-after-write recovery after ambiguous transport failures. It does not
sign checkpoints, verify transparency proofs, or model production
authentication; those remain separate acceptance gates for a real adapter.
"""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from typing import Any

from scripts.release.canonical_json import canonicalize


@dataclass(frozen=True)
class Record:
    target_key: str
    sequence: int
    payload_sha256: str
    record_digest: str


@dataclass(frozen=True)
class PublishResult:
    status: str
    record: Record | None = None


class InMemoryCASProvider:
    """Small deterministic model of one target's atomic append-only head."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._heads: dict[str, Record] = {}
        self._idempotency: dict[str, Record] = {}
        self._history: dict[str, list[Record]] = {}

    @staticmethod
    def _payload_digest(payload: dict[str, Any]) -> str:
        return hashlib.sha256(canonicalize(payload)).hexdigest()

    def publish_next(
        self,
        *,
        target_key: str,
        expected_previous_record_digest: str | None,
        payload: dict[str, Any],
        idempotency_key: str,
    ) -> PublishResult:
        payload_digest = self._payload_digest(payload)
        sequence = payload.get("sequence")
        if type(sequence) is not int or sequence < 1:
            return PublishResult("REJECTED")
        if payload.get("target_key") != target_key:
            return PublishResult("REJECTED")
        expected_idempotency = hashlib.sha256(
            b"RAVA-CHECKPOINT-IDEMPOTENCY-V1\x00"
            + target_key.encode("utf-8")
            + b"\x00"
            + str(sequence).encode("ascii")
            + b"\x00"
            + payload_digest.encode("ascii")
        ).hexdigest()
        if idempotency_key != expected_idempotency:
            return PublishResult("REJECTED")

        with self._lock:
            previous_attempt = self._idempotency.get(idempotency_key)
            if previous_attempt is not None:
                return PublishResult("ALREADY_COMMITTED", previous_attempt)

            current = self._heads.get(target_key)
            current_digest = current.record_digest if current else None
            expected_sequence = current.sequence + 1 if current else 1
            if current_digest != expected_previous_record_digest:
                return PublishResult("CONFLICT")
            if sequence != expected_sequence:
                return PublishResult("CONFLICT")

            record_digest = hashlib.sha256(
                (
                    target_key + ":" + str(sequence) + ":" + payload_digest
                ).encode("ascii")
            ).hexdigest()
            record = Record(target_key, sequence, payload_digest, record_digest)
            self._heads[target_key] = record
            self._history.setdefault(target_key, []).append(record)
            self._idempotency[idempotency_key] = record
            return PublishResult("COMMITTED", record)

    def read_latest(self, target_key: str) -> Record | None:
        with self._lock:
            return self._heads.get(target_key)


def _request(target: str, sequence: int, value: str, previous: str | None):
    payload = {"target_key": target, "sequence": sequence, "value": value}
    payload_digest = InMemoryCASProvider._payload_digest(payload)
    key = hashlib.sha256(
        b"RAVA-CHECKPOINT-IDEMPOTENCY-V1\x00"
        + target.encode("utf-8")
        + b"\x00"
        + str(sequence).encode("ascii")
        + b"\x00"
        + payload_digest.encode("ascii")
    ).hexdigest()
    return {
        "target_key": target,
        "expected_previous_record_digest": previous,
        "payload": payload,
        "idempotency_key": key,
    }


def test_identical_retry_returns_original_committed_record() -> None:
    provider = InMemoryCASProvider()
    request = _request("target-a", 1, "release-a", None)

    first = provider.publish_next(**request)
    retry = provider.publish_next(**request)

    assert first.status == "COMMITTED"
    assert retry.status == "ALREADY_COMMITTED"
    assert retry.record == first.record
    assert provider.read_latest("target-a") == first.record


def test_same_sequence_with_different_payload_cannot_replace_head() -> None:
    provider = InMemoryCASProvider()
    first_request = _request("target-a", 1, "release-a", None)
    first = provider.publish_next(**first_request)
    conflicting = provider.publish_next(
        **_request("target-a", 1, "different-release", None)
    )

    assert first.status == "COMMITTED"
    assert conflicting.status == "CONFLICT"
    assert provider.read_latest("target-a") == first.record


def test_stale_compare_and_swap_digest_is_rejected() -> None:
    provider = InMemoryCASProvider()
    first = provider.publish_next(**_request("target-a", 1, "release-a", None))
    stale = provider.publish_next(
        **_request("target-a", 2, "release-b", "0" * 64)
    )

    assert first.status == "COMMITTED"
    assert stale.status == "CONFLICT"
    assert provider.read_latest("target-a") == first.record


def test_two_concurrent_publishers_from_same_head_cannot_both_commit() -> None:
    provider = InMemoryCASProvider()
    first = provider.publish_next(**_request("target-a", 1, "release-a", None))
    assert first.status == "COMMITTED"
    previous_digest = first.record.record_digest  # type: ignore[union-attr]

    requests = [
        _request("target-a", 2, "release-b", previous_digest),
        _request("target-a", 2, "release-c", previous_digest),
    ]
    barrier = threading.Barrier(3)
    results: list[PublishResult] = []

    def publish(request: dict[str, Any]) -> None:
        barrier.wait()
        results.append(provider.publish_next(**request))

    threads = [threading.Thread(target=publish, args=(request,)) for request in requests]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join(timeout=5)
        assert not thread.is_alive()

    statuses = sorted(result.status for result in results)
    assert statuses == ["COMMITTED", "CONFLICT"]
    assert len(provider._history["target-a"]) == 2
    assert provider.read_latest("target-a") in [result.record for result in results]


def test_wrong_target_and_wrong_idempotency_key_are_rejected() -> None:
    provider = InMemoryCASProvider()
    wrong_target = _request("target-a", 1, "release-a", None)
    wrong_target["target_key"] = "target-b"
    bad_key = _request("target-a", 1, "release-a", None)
    bad_key["idempotency_key"] = "f" * 64

    assert provider.publish_next(**wrong_target).status == "REJECTED"
    assert provider.publish_next(**bad_key).status == "REJECTED"
    assert provider.read_latest("target-a") is None

def test_sequence_gap_is_rejected_without_advancing_head() -> None:
    provider = InMemoryCASProvider()
    first = provider.publish_next(**_request("target-a", 1, "release-a", None))
    assert first.status == "COMMITTED"
    gap = provider.publish_next(
        **_request("target-a", 3, "release-c", first.record.record_digest)  # type: ignore[union-attr]
    )

    assert gap.status == "CONFLICT"
    assert provider.read_latest("target-a") == first.record


def test_targets_advance_independently() -> None:
    provider = InMemoryCASProvider()
    first_a = provider.publish_next(**_request("target-a", 1, "release-a", None))
    first_b = provider.publish_next(**_request("target-b", 1, "release-b", None))

    assert first_a.status == "COMMITTED"
    assert first_b.status == "COMMITTED"
    assert first_a.record.target_key == "target-a"  # type: ignore[union-attr]
    assert first_b.record.target_key == "target-b"  # type: ignore[union-attr]


class TimeoutOnceProvider:
    """Fault injector for ambiguous publish/read transport outcomes."""

    def __init__(
        self,
        provider: InMemoryCASProvider,
        *,
        commit_before_timeout: bool,
        read_unavailable: bool = False,
        competing_request: dict[str, Any] | None = None,
        timeout_after_retry_commit: bool = False,
    ) -> None:
        self.provider = provider
        self.commit_before_timeout = commit_before_timeout
        self.read_unavailable = read_unavailable
        self.competing_request = competing_request
        self.timeout_after_retry_commit = timeout_after_retry_commit
        self.publish_calls = 0
        self.read_calls = 0

    def publish_next(self, **request: Any) -> PublishResult:
        self.publish_calls += 1
        if self.publish_calls == 1:
            if self.competing_request is not None:
                self.provider.publish_next(**self.competing_request)
            elif self.commit_before_timeout:
                self.provider.publish_next(**request)
            raise TimeoutError("simulated lost publish response")
        if self.publish_calls == 2 and self.timeout_after_retry_commit:
            self.provider.publish_next(**request)
            raise TimeoutError("simulated lost retry response")
        return self.provider.publish_next(**request)

    def read_latest(self, target_key: str) -> Record | None:
        self.read_calls += 1
        if self.read_unavailable:
            raise ConnectionError("simulated read outage")
        return self.provider.read_latest(target_key)


def publish_with_readback(provider: Any, **request: Any) -> PublishResult:
    """Resolve ambiguous timeouts without retrying against an unknown head."""
    payload_digest = InMemoryCASProvider._payload_digest(request["payload"])
    sequence = request["payload"]["sequence"]

    for attempt in range(2):
        try:
            return provider.publish_next(**request)
        except (TimeoutError, ConnectionError):
            try:
                latest = provider.read_latest(request["target_key"])
            except Exception:
                return PublishResult("AMBIGUOUS")

            if (
                latest is not None
                and latest.target_key == request["target_key"]
                and latest.sequence == sequence
                and latest.payload_sha256 == payload_digest
            ):
                return PublishResult("ALREADY_COMMITTED", latest)

            latest_digest = latest.record_digest if latest is not None else None
            if latest_digest != request["expected_previous_record_digest"]:
                return PublishResult("CONFLICT")

            # Retry only once, and only after readback confirms that the
            # expected previous head is still current. Preserve the same key.
            if attempt == 1:
                return PublishResult("AMBIGUOUS")

    return PublishResult("AMBIGUOUS")


def test_timeout_after_remote_commit_is_resolved_by_exact_readback() -> None:
    provider = InMemoryCASProvider()
    request = _request("target-a", 1, "release-a", None)
    faulting = TimeoutOnceProvider(provider, commit_before_timeout=True)

    result = publish_with_readback(faulting, **request)

    assert result.status == "ALREADY_COMMITTED"
    assert result.record == provider.read_latest("target-a")
    assert faulting.publish_calls == 1
    assert faulting.read_calls == 1


def test_timeout_before_commit_retries_only_after_unchanged_head_readback() -> None:
    provider = InMemoryCASProvider()
    request = _request("target-a", 1, "release-a", None)
    faulting = TimeoutOnceProvider(provider, commit_before_timeout=False)

    result = publish_with_readback(faulting, **request)

    assert result.status == "COMMITTED"
    assert result.record == provider.read_latest("target-a")
    assert faulting.publish_calls == 2
    assert faulting.read_calls == 1


def test_conflicting_readback_stops_without_retrying_publication() -> None:
    provider = InMemoryCASProvider()
    request = _request("target-a", 1, "release-a", None)
    competing = _request("target-a", 1, "different-release", None)
    faulting = TimeoutOnceProvider(
        provider,
        commit_before_timeout=False,
        competing_request=competing,
    )

    result = publish_with_readback(faulting, **request)

    assert result.status == "CONFLICT"
    assert faulting.publish_calls == 1
    assert faulting.read_calls == 1
    latest = provider.read_latest("target-a")
    assert latest is not None
    assert latest.payload_sha256 == InMemoryCASProvider._payload_digest(
        competing["payload"]
    )


def test_unavailable_readback_keeps_outcome_ambiguous_without_retry() -> None:
    provider = InMemoryCASProvider()
    request = _request("target-a", 1, "release-a", None)
    faulting = TimeoutOnceProvider(
        provider,
        commit_before_timeout=True,
        read_unavailable=True,
    )

    result = publish_with_readback(faulting, **request)

    assert result.status == "AMBIGUOUS"
    assert faulting.publish_calls == 1
    assert faulting.read_calls == 1


def test_timeout_after_retry_commit_is_resolved_without_third_publish() -> None:
    provider = InMemoryCASProvider()
    request = _request("target-a", 1, "release-a", None)
    faulting = TimeoutOnceProvider(
        provider,
        commit_before_timeout=False,
        timeout_after_retry_commit=True,
    )

    result = publish_with_readback(faulting, **request)

    assert result.status == "ALREADY_COMMITTED"
    assert result.record == provider.read_latest("target-a")
    assert faulting.publish_calls == 2
    assert faulting.read_calls == 2

