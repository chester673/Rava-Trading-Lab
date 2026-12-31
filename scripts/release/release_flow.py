"""End-to-end Promotion acceptance, artifact verification and safe installation."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from scripts.release.canonical_json import canonicalize, parse_json_bytes, sha256_hex
from scripts.release.installer import install_release, safe_extract_release
from scripts.release.journal import PromotionJournal
from scripts.release.promotion import envelope_digest
from scripts.release.trust_policy import VerifiedTrustPolicy, verify_promotion_with_policy


@dataclass(frozen=True)
class ReleaseInstallResult:
    status: str
    promotion_id: str
    envelope_digest: str
    release_path: Path | None


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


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
) -> ReleaseInstallResult:
    """Validate every authorization and artifact binding before installing a release."""
    manifest_bytes = manifest_path.read_bytes()
    manifest = parse_json_bytes(manifest_bytes)
    _require(canonicalize(manifest) == manifest_bytes, "release manifest is not canonical RFC 8785 JSON")
    report_bytes = report_path.read_bytes()
    report = parse_json_bytes(report_bytes)
    _require(isinstance(report, dict), "verification report must be a JSON object")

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
    evidence = report.get("verification_evidence")
    _require(isinstance(evidence, list) and evidence, "verification report lacks certificate and timestamp evidence")
    _require(
        {item.get("artifact") for item in evidence if isinstance(item, dict)}
        == {"rava-backend-source.tar.gz", "requirements-py312-runtime.lock"},
        "verification evidence does not cover the exact artifact pair",
    )

    repository = manifest.get("release", {})
    promotion_repository = payload.get("repository", {})
    _require(repository.get("repository_id") == "1514120608", "manifest repository ID mismatch")
    _require(repository.get("repository") == "chester673/Rava-Trading-Lab", "manifest repository name mismatch")
    _require(report.get("repository_id") == "1514120608", "verification report repository ID mismatch")
    _require(report.get("repository") == "chester673/Rava-Trading-Lab", "verification report repository name mismatch")
    _require(repository.get("source_commit") == promotion_repository.get("source_commit"), "promotion source commit differs from manifest")
    _require(report.get("source_commit") == promotion_repository.get("source_commit"), "verification report source commit mismatch")
    _require(promotion_repository.get("repository_id") == "1514120608", "promotion repository ID mismatch")
    _require(promotion_repository.get("repository") == "chester673/Rava-Trading-Lab", "promotion repository name mismatch")
    _require(repository.get("release_id") == payload.get("release_id"), "promotion release ID differs from manifest")

    target = payload.get("target", {})
    manifest_target = repository.get("target", {})
    _require(manifest_target.get("os") == target.get("os"), "promotion operating system differs from manifest")
    _require(manifest_target.get("architecture") == target.get("architecture"), "promotion architecture differs from manifest")

    provenance = manifest.get("provenance", {})
    _require(provenance.get("source_archive_sha256") == source_archive_digest, "source archive digest differs from manifest")
    _require(provenance.get("runtime_lock_sha256") == runtime_lock_digest, "runtime lock digest differs from manifest")
    _require(provenance.get("attestation_bundle_sha256") == bundle_digest, "attestation bundle digest differs from manifest")
    _require(payload["digests"]["manifest_sha256"] == manifest_digest, "manifest digest differs from promotion")
    _require(payload["digests"]["bundle_sha256"] == bundle_digest, "bundle digest differs from promotion")
    _require(payload["digests"]["verification_report_sha256"] == report_digest, "verification report digest differs from promotion")
    _require(payload["digests"]["verifier_sha256"] == verifier_digest, "verifier binary digest differs from promotion")
    _require(payload["digests"]["verification_policy_sha256"] == verifier_policy_digest, "verification policy digest differs from promotion")

    _require(report.get("verifier", {}).get("binary_sha256") == verifier_digest, "verification report verifier digest mismatch")
    _require(report.get("policy", {}).get("sha256") == verifier_policy_digest, "verification report policy digest mismatch")
    _require(report.get("verifier", {}).get("version") == report.get("verifier", {}).get("expected_version"), "verification report verifier version is not the approved version")

    artifacts = report.get("artifacts")
    _require(isinstance(artifacts, dict), "verification report artifact evidence is missing")
    _require(set(artifacts) == {"rava-backend-source.tar.gz", "requirements-py312-runtime.lock"}, "verification report artifact set mismatch")
    _require(artifacts["rava-backend-source.tar.gz"].get("sha256") == provenance.get("source_archive_sha256"), "source archive digest differs between manifest and report")
    _require(artifacts["requirements-py312-runtime.lock"].get("sha256") == provenance.get("runtime_lock_sha256"), "runtime lock digest differs between manifest and report")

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

    acceptance = journal.accept(payload, verified_envelope_digest)
    if acceptance == "idempotent":
        existing = journal.operation(payload["promotion_id"])
        installed = releases_root / payload["release_id"]
        return ReleaseInstallResult(
            status=f"already_{existing['state'].lower()}",
            promotion_id=payload["promotion_id"],
            envelope_digest=verified_envelope_digest,
            release_path=installed if installed.is_dir() else None,
        )

    journal.transition(payload["promotion_id"], "STAGING_CREATED")
    try:
        safe_extract_release(archive_path, staging_path, manifest)
        journal.transition(payload["promotion_id"], "ARTIFACTS_VERIFIED")
        installed_path = install_release(staging_path, releases_root, payload["release_id"])
        journal.transition(payload["promotion_id"], "FILES_INSTALLED")
        runtime_result = runtime_validator(installed_path)
        if (
            not isinstance(runtime_result, dict)
            or runtime_result.get("valid") is not True
            or runtime_result.get("release_id") != payload["release_id"]
        ):
            raise ValueError("installed runtime validation failed")
        journal.transition(payload["promotion_id"], "RUNTIME_VALIDATED", details={
            "runtime_validation_sha256": sha256_hex(canonicalize(runtime_result)),
        })
        return ReleaseInstallResult(
            status="runtime_validated",
            promotion_id=payload["promotion_id"],
            envelope_digest=verified_envelope_digest,
            release_path=installed_path,
        )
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
