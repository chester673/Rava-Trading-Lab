"""End-to-end Promotion acceptance, artifact verification and safe installation."""
from __future__ import annotations

import hashlib
import os
import tempfile
import shutil
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from scripts.release.canonical_json import DEFAULT_MAX_BYTES, canonicalize, parse_json_bytes, sha256_hex
from scripts.release.checkpoint import reconcile_checkpoint, verify_checkpoint
from scripts.release.installer import install_release, safe_extract_release
from scripts.release.manifest import verify_manifest
from scripts.release.journal import PromotionJournal
from scripts.release.promotion import envelope_digest
from scripts.release.trust_policy import VerifiedTrustPolicy, verify_promotion_with_policy


@dataclass(frozen=True)
class ReleaseInstallResult:
    status: str
    promotion_id: str
    envelope_digest: str
    release_path: Path | None


def _store_verified_manifest(releases_root: Path, release_id: str, manifest_bytes: bytes) -> Path:
    manifest_root = releases_root.parent / "manifests"
    manifest_root.mkdir(parents=True, exist_ok=True, mode=0o755)
    try:
        metadata = manifest_root.lstat()
    except OSError as exc:
        raise ValueError("verified manifest store cannot be inspected safely") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("verified manifest store must be a real directory")
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        directory_fd = os.open(manifest_root, directory_flags)
    except OSError as exc:
        raise ValueError("verified manifest store cannot be opened without following links") from exc
    try:
        if not stat.S_ISDIR(os.fstat(directory_fd).st_mode):
            raise ValueError("verified manifest store must be a real directory")
        os.fchmod(directory_fd, 0o755)
    finally:
        os.close(directory_fd)
    destination = manifest_root / f"{release_id}.json"
    if destination.is_symlink():
        raise ValueError("verified manifest destination must not be a symlink")
    if destination.exists():
        if not destination.is_file() or destination.read_bytes() != manifest_bytes:
            raise ValueError("release ID is already bound to a different manifest")
        return destination
    descriptor, temporary = tempfile.mkstemp(prefix=f".{release_id}.", suffix=".tmp", dir=manifest_root)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(manifest_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o444)
        os.replace(temporary, destination)
        directory_fd = os.open(manifest_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return destination


def _read_bounded_regular_file(path: Path, description: str) -> bytes:
    """Read a bounded regular input without following a final-component symlink."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"{description} must be opened without following symlinks") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"{description} must be a regular non-symlink file")
        if metadata.st_size > DEFAULT_MAX_BYTES:
            raise ValueError(f"{description} exceeds the 1 MiB size limit")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            raw = stream.read(DEFAULT_MAX_BYTES + 1)
        if len(raw) > DEFAULT_MAX_BYTES:
            raise ValueError(f"{description} exceeds the 1 MiB size limit")
        return raw
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _file_sha256(path: Path) -> str:
    # Bind the digest to a regular non-symlink file opened without
    # following a final-component symlink, matching
    # _read_bounded_regular_file. Operator-supplied artifact paths must
    # not silently redirect hashing to a file outside the artifact dir.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"{path} must be opened without following symlinks") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError(f"{path} must be a regular non-symlink file")
        digest = hashlib.sha256()
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _object(value: Any, description: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{description} must be a JSON object")
    return value


def _utc_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError(f"{field} must be an RFC 3339 UTC timestamp")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"{field} is malformed") from exc


def promote_and_install(
    *,
    payload: dict[str, Any],
    signature: bytes,
    verified_policy: VerifiedTrustPolicy,
    manifest_path: Path,
    report_path: Path,
    bundle_path: Path,
    source_archive_path: Path,
    runtime_lock_path: Path,
    archive_path: Path,
    verifier_path: Path,
    verification_policy_path: Path,
    journal: PromotionJournal,
    staging_path: Path,
    releases_root: Path,
    runtime_validator: Callable[[Path], dict[str, Any]],
    now_utc: datetime,
    checkpoint_payload: dict[str, Any] | None = None,
    checkpoint_signature: bytes | None = None,
    checkpoint_anchor_public_key_pem: bytes | None = None,
    checkpoint_minimum_trust_epoch: int = 1,
) -> ReleaseInstallResult:
    """Validate every authorization and artifact binding before installing a release."""
    _require(journal.verify_event_chain(), "Promotion Journal event chain is invalid")
    manifest_bytes = _read_bounded_regular_file(manifest_path, "release manifest")
    manifest = _object(parse_json_bytes(manifest_bytes), "release manifest")
    _require(canonicalize(manifest) == manifest_bytes, "release manifest is not canonical RFC 8785 JSON")
    report_bytes = _read_bounded_regular_file(report_path, "verification report")
    report = _object(parse_json_bytes(report_bytes), "verification report")

    manifest_digest = sha256_hex(manifest_bytes)
    report_digest = sha256_hex(report_bytes)
    bundle_digest = _file_sha256(bundle_path)
    source_archive_digest = _file_sha256(source_archive_path)
    runtime_lock_digest = _file_sha256(runtime_lock_path)
    verifier_digest = _file_sha256(verifier_path)
    verifier_policy_digest = _file_sha256(verification_policy_path)

    _require(report.get("report_schema") == "rava.attestation-verification-report/v2", "unsupported verification report schema")
    _require(report.get("verification_status") == "verified_online", "production promotion requires online attestation verification")
    _require(report.get("verification_mode") == "online", "offline verification cannot authorize production promotion")
    _require(report.get("attestation_eligibility") == "online_current", "verification report is not eligible for promotion")
    _require(report.get("promotion_authorized") is False, "verification report must not claim Operator authorization")
    _require(isinstance(verified_policy, VerifiedTrustPolicy), "Trust Policy must be verified against an external Trust Anchor")
    attestation_policy = _object(verified_policy.document.get("attestation"), "Trust Policy attestation")
    max_attestation_age = attestation_policy.get("max_age_seconds")
    _require(type(max_attestation_age) is int and max_attestation_age > 0, "Trust Policy attestation freshness limit is invalid")
    _require(now_utc.tzinfo is not None and now_utc.utcoffset() is not None, "current time must be timezone-aware")
    current_time = now_utc.astimezone(timezone.utc)
    verified_at = _utc_timestamp(report.get("verified_at_utc"), "verification report verified_at_utc")
    issued_at = _utc_timestamp(payload.get("issued_at_utc"), "promotion issued_at_utc")
    _require(verified_at <= current_time + timedelta(seconds=60), "verification report timestamp is too far in the future")
    _require(verified_at <= issued_at + timedelta(seconds=60), "verification report was produced after promotion issuance")
    _require(current_time - verified_at <= timedelta(seconds=max_attestation_age), "verification report exceeds Trust Policy freshness limit")
    evidence = report.get("verification_evidence")
    _require(isinstance(evidence, list) and evidence, "verification report lacks certificate and timestamp evidence")
    _require(all(isinstance(item, dict) for item in evidence), "verification evidence contains malformed records")
    _require(
        {item.get("artifact") for item in evidence}
        == {"rava-backend-source.tar.gz", "requirements-py312-runtime.lock"},
        "verification evidence does not cover the exact artifact pair",
    )
    for item in evidence:
        certificate_digest = item.get("certificate_identity_sha256")
        timestamps = item.get("verified_timestamps")
        identity = item.get("certificate_identity")
        _require(isinstance(certificate_digest, str) and len(certificate_digest) == 64, "certificate identity digest is missing")
        _require(isinstance(identity, dict) and identity.get("issuer") == "https://token.actions.githubusercontent.com", "certificate identity evidence is incomplete")
        _require(isinstance(timestamps, list) and timestamps, "verified timestamp evidence is missing")
        _require(
            all(isinstance(ts, dict) and isinstance(ts.get("evidence_id"), str) and len(ts["evidence_id"]) == 64 for ts in timestamps),
            "verified timestamp evidence identifiers are malformed",
        )

    repository = _object(manifest.get("release"), "manifest.release")
    promotion_repository = _object(payload.get("repository"), "promotion.repository")
    _require(repository.get("repository_id") == "1514120608", "manifest repository ID mismatch")
    _require(repository.get("repository") == "chester673/Rava-Trading-Lab", "manifest repository name mismatch")
    _require(report.get("repository_id") == "1514120608", "verification report repository ID mismatch")
    _require(report.get("repository") == "chester673/Rava-Trading-Lab", "verification report repository name mismatch")
    _require(repository.get("source_commit") == promotion_repository.get("source_commit"), "promotion source commit differs from manifest")
    _require(report.get("source_commit") == promotion_repository.get("source_commit"), "verification report source commit mismatch")
    _require(promotion_repository.get("repository_id") == "1514120608", "promotion repository ID mismatch")
    _require(promotion_repository.get("repository") == "chester673/Rava-Trading-Lab", "promotion repository name mismatch")
    _require(repository.get("release_id") == payload.get("release_id"), "promotion release ID differs from manifest")

    target = _object(payload.get("target"), "promotion.target")
    manifest_target = _object(repository.get("target"), "manifest.release.target")
    _require(manifest_target.get("os") == target.get("os"), "promotion operating system differs from manifest")
    _require(manifest_target.get("architecture") == target.get("architecture"), "promotion architecture differs from manifest")

    provenance = _object(manifest.get("provenance"), "manifest.provenance")
    digests = _object(payload.get("digests"), "promotion.digests")
    _require(provenance.get("source_archive_sha256") == source_archive_digest, "source archive digest differs from manifest")
    _require(provenance.get("runtime_lock_sha256") == runtime_lock_digest, "runtime lock digest differs from manifest")
    _require(provenance.get("attestation_bundle_sha256") == bundle_digest, "attestation bundle digest differs from manifest")
    _require(digests["manifest_sha256"] == manifest_digest, "manifest digest differs from promotion")
    _require(digests["bundle_sha256"] == bundle_digest, "bundle digest differs from promotion")
    _require(digests["verification_report_sha256"] == report_digest, "verification report digest differs from promotion")
    _require(digests["verifier_sha256"] == verifier_digest, "verifier binary digest differs from promotion")
    _require(digests["verification_policy_sha256"] == verifier_policy_digest, "verification policy digest differs from promotion")

    verifier_record = _object(report.get("verifier"), "verification report verifier")
    policy_record = _object(report.get("policy"), "verification report policy")
    _require(verifier_record.get("binary_sha256") == verifier_digest, "verification report verifier digest mismatch")
    _require(policy_record.get("sha256") == verifier_policy_digest, "verification report policy digest mismatch")
    _require(verifier_record.get("version") == verifier_record.get("expected_version"), "verification report verifier version is not the approved version")
    _require(policy_record.get("id") == "rava-build-provenance" and policy_record.get("version") == "2.0.0", "verification report policy identity mismatch")

    artifacts = _object(report.get("artifacts"), "verification report artifacts")
    _require(set(artifacts) == {"rava-backend-source.tar.gz", "requirements-py312-runtime.lock"}, "verification report artifact set mismatch")
    source_artifact = _object(artifacts["rava-backend-source.tar.gz"], "source archive evidence")
    lock_artifact = _object(artifacts["requirements-py312-runtime.lock"], "runtime lock evidence")
    _require(source_artifact.get("sha256") == provenance.get("source_archive_sha256"), "source archive digest differs between manifest and report")
    _require(lock_artifact.get("sha256") == provenance.get("runtime_lock_sha256"), "runtime lock digest differs between manifest and report")

    verified_envelope_digest = verify_promotion_with_policy(
        payload,
        signature,
        verified_policy,
        now_utc=now_utc,
    )
    _require(verified_envelope_digest == envelope_digest(payload, signature), "promotion envelope digest calculation mismatch")
    # Verify the manifest structure and target content before accepting the monotonic sequence.
    # The extracted tree is checked again by safe_extract_release.
    _require(manifest.get("schema") == "rava.release-manifest/v1", "unsupported release manifest schema")
    _require(manifest.get("manifest_version") == 1, "unsupported release manifest version")

    target_key = journal.target_key(payload)
    local_head = journal.head(target_key)
    checkpoint_inputs = (
        checkpoint_payload,
        checkpoint_signature,
        checkpoint_anchor_public_key_pem,
    )
    if local_head is not None and local_head["active_release_id"] is not None:
        _require(
            all(value is not None for value in checkpoint_inputs),
            "an externally signed anti-rollback checkpoint is required for an existing active deployment",
        )
        verified_checkpoint = verify_checkpoint(
            checkpoint_payload,
            checkpoint_signature,
            checkpoint_anchor_public_key_pem,
            expected_target_key=target_key,
            minimum_trust_epoch=checkpoint_minimum_trust_epoch,
            now_utc=now_utc,
        )
        reconcile_checkpoint(journal, verified_checkpoint)
    elif local_head is not None:
        _require(
            local_head["last_sequence"] == 1,
            "an uncheckpointed journal without an active release cannot accept another promotion",
        )
        _require(
            not any(value is not None for value in checkpoint_inputs),
            "checkpoint supplied but no active deployment exists to anchor it",
        )
    elif any(value is not None for value in checkpoint_inputs):
        raise ValueError("checkpoint supplied but local journal has no matching deployment head")

    journal.accept(payload, verified_envelope_digest)
    operation = journal.operation(payload["promotion_id"])
    if operation is None:
        raise RuntimeError("accepted promotion is missing from the local journal")
    installed_path = releases_root / payload["release_id"]

    # Terminal states are never silently replayed. An interrupted non-terminal
    # install is resumed from its durable state with filesystem evidence checked.
    if operation["state"] in {"INSTALLATION_FAILED", "ACTIVATION_FAILED", "ROLLBACK_COMPLETED",
                              "RECOVERY_REQUIRED", "RECOVERY_COMPLETED", "REJECTED"}:
        return ReleaseInstallResult(
            status=f"terminal_{operation['state'].lower()}",
            promotion_id=payload["promotion_id"],
            envelope_digest=verified_envelope_digest,
            release_path=installed_path if installed_path.is_dir() else None,
        )
    if operation["state"] == "ACTIVE":
        return ReleaseInstallResult(
            status="already_active",
            promotion_id=payload["promotion_id"],
            envelope_digest=verified_envelope_digest,
            release_path=installed_path if installed_path.is_dir() else None,
        )
    if operation["state"] in {"ACTIVATION_REQUESTED", "ACTIVATING"}:
        return ReleaseInstallResult(
            status=f"already_{operation['state'].lower()}",
            promotion_id=payload["promotion_id"],
            envelope_digest=verified_envelope_digest,
            release_path=installed_path if installed_path.is_dir() else None,
        )

    try:
        if operation["state"] == "ACCEPTED":
            journal.transition(payload["promotion_id"], "STAGING_CREATED")
            operation = journal.operation(payload["promotion_id"])
        if operation["state"] == "STAGING_CREATED":
            # A crash during extraction may leave a partial tree. It is never
            # trusted or resumed in place; remove only this configured staging
            # directory and deterministically extract again.
            if staging_path.is_symlink():
                raise ValueError("staging path became a symlink")
            if staging_path.exists():
                if not staging_path.is_dir():
                    raise ValueError("staging path is not a directory")
                shutil.rmtree(staging_path)
            safe_extract_release(archive_path, staging_path, manifest)
            journal.transition(payload["promotion_id"], "ARTIFACTS_VERIFIED")
            operation = journal.operation(payload["promotion_id"])

        if operation["state"] == "ARTIFACTS_VERIFIED":
            if installed_path.exists() or installed_path.is_symlink():
                if installed_path.is_symlink() or not installed_path.is_dir():
                    raise ValueError("installed release path is not a real directory")
                verify_manifest(installed_path, manifest)
                if staging_path.exists():
                    if staging_path.is_symlink() or not staging_path.is_dir():
                        raise ValueError("staging path is unsafe during install recovery")
                    shutil.rmtree(staging_path)
            else:
                verify_manifest(staging_path, manifest)
                install_release(staging_path, releases_root, payload["release_id"])
            journal.transition(payload["promotion_id"], "FILES_INSTALLED")
            operation = journal.operation(payload["promotion_id"])

        if operation["state"] == "FILES_INSTALLED":
            if installed_path.is_symlink() or not installed_path.is_dir():
                raise ValueError("installed release is missing or unsafe during runtime recovery")
            verify_manifest(installed_path, manifest)
            runtime_result = runtime_validator(installed_path)
            if (
                not isinstance(runtime_result, dict)
                or runtime_result.get("valid") is not True
                or runtime_result.get("release_id") != payload["release_id"]
            ):
                raise ValueError("installed runtime validation failed")
            _store_verified_manifest(releases_root, payload["release_id"], manifest_bytes)
            journal.transition(payload["promotion_id"], "RUNTIME_VALIDATED", details={
                "runtime_validation_sha256": sha256_hex(canonicalize(runtime_result)),
            })
            return ReleaseInstallResult(
                status="runtime_validated",
                promotion_id=payload["promotion_id"],
                envelope_digest=verified_envelope_digest,
                release_path=installed_path,
            )

        if operation["state"] == "RUNTIME_VALIDATED":
            if installed_path.is_symlink() or not installed_path.is_dir():
                raise ValueError("validated release directory is missing or unsafe")
            verify_manifest(installed_path, manifest)
            _store_verified_manifest(releases_root, payload["release_id"], manifest_bytes)
            return ReleaseInstallResult(
                status="runtime_validated",
                promotion_id=payload["promotion_id"],
                envelope_digest=verified_envelope_digest,
                release_path=installed_path,
            )
        raise RuntimeError(f"unsupported recoverable promotion state: {operation['state']}")
    except Exception:
        operation = journal.operation(payload["promotion_id"])
        if operation is not None and operation["state"] in {
            "STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED"
        }:
            journal.transition(
                payload["promotion_id"],
                "INSTALLATION_FAILED",
                failure_code="RELEASE_INSTALL_OR_RUNTIME_VALIDATION_FAILED",
            )
        raise
