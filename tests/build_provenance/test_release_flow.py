from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import tarfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.canonical_json import canonicalize, sha256_hex  # noqa: E402
from scripts.release.checkpoint import DOMAIN as CHECKPOINT_DOMAIN, create_checkpoint  # noqa: E402
from scripts.release.transparency import (
    checkpoint_record_leaf_hash,
    transparency_log_key_fingerprint,
    verify_signed_tree_head,
)  # noqa: E402
from scripts.release.transparency_envelope import verify_transparency_envelope  # noqa: E402
from scripts.release.transparency_pin import TransparencyPinStore  # noqa: E402
from scripts.release.journal import PromotionJournal  # noqa: E402
from scripts.release.promotion import envelope_digest, sign_payload  # noqa: E402
from scripts.release.release_flow import _store_verified_manifest, promote_and_install  # noqa: E402
from scripts.release.trust_policy import verify_signed_policy  # noqa: E402


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture(root: Path, status: str = "verified_online"):
    root.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    source_archive = root / "rava-backend-source.tar.gz"
    runtime_lock = root / "requirements-py312-runtime.lock"
    bundle = root / "attestation.bundle.json"
    verifier = root / "gh"
    verifier_policy = root / "verify_attestation_policy.py"
    source_archive.write_bytes(b"attested source archive bytes")
    runtime_lock.write_bytes(b"attested runtime lock bytes")
    bundle.write_bytes(b"verified Sigstore bundle")
    verifier.write_bytes(b"pinned verifier executable")
    verifier_policy.write_bytes(b"pinned verification policy source")

    operator = Ed25519PrivateKey.generate()
    operator_private = operator.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    operator_public = operator.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    anchor = Ed25519PrivateKey.generate()
    anchor_public_pem = anchor.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    import base64
    policy = {
        "schema": "rava.trust-policy/v1",
        "policy_id": "rava-production-trust",
        "version": 1,
        "trust_epoch": 1,
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
        },
        "operator_keys": [{
            "key_id": "operator-key-1",
            "algorithm": "Ed25519",
            "public_key": base64.urlsafe_b64encode(operator_public).decode("ascii").rstrip("="),
            "status": "active",
            "valid_from_utc": "2026-01-01T00:00:00Z",
            "valid_until_utc": "2028-01-01T00:00:00Z",
            "allowed_environments": ["production"],
            "allowed_targets": [{"os": "linux", "architecture": "x86_64"}],
        }],
        "attestation": {
            "required_status": "verified_online",
            "required_predicate_type": "https://slsa.dev/provenance/v1",
            "require_repository_identity_match": True,
            "require_commit_match": True,
            "require_subject_digest_match": True,
            "max_age_seconds": 86_400,
        },
        "promotion": {
            "require_monotonic_sequence": True,
            "require_previous_envelope_digest": True,
            "allow_sequence_gaps": False,
            "allow_expired_envelopes": False,
        },
        "verifier": {
            "allowed_binary_sha256": [_sha(verifier)],
            "allowed_policy_sha256": [_sha(verifier_policy)],
        },
    }
    policy_bytes = canonicalize(policy)
    policy_signature = anchor.sign(b"RAVA-TRUST-POLICY-V1\x00" + policy_bytes)
    verified_policy = verify_signed_policy(
        policy_bytes,
        policy_signature,
        anchor_public_pem,
        expected_policy_id="rava-production-trust",
        minimum_trust_epoch=1,
    )

    package = root / "package"
    package.mkdir()
    (package / "app.py").write_text("print('rava')\n", encoding="utf-8")
    source_commit = "0123456789abcdef0123456789abcdef01234567"
    manifest = {
        "schema": "rava.release-manifest/v1",
        "release": {
            "release_id": "release-flow-test",
            "repository": "chester673/Rava-Trading-Lab",
            "repository_id": "1514120608",
            "source_commit": source_commit,
            "target": {"os": "linux", "architecture": "x86_64", "python": "3.12"},
        },
        "provenance": {
            "source_archive_sha256": _sha(source_archive),
            "runtime_lock_sha256": _sha(runtime_lock),
            "attestation_bundle_sha256": _sha(bundle),
        },
        "content": {
            "file_count": 1,
            "total_size": len((package / "app.py").read_bytes()),
            "files": [{
                "path": "app.py",
                "type": "regular",
                "size": len((package / "app.py").read_bytes()),
                "sha256": _sha(package / "app.py"),
                "mode": 0o644,
                "role": "runtime",
            }],
        },
        "manifest_version": 1,
    }
    manifest_path = root / "manifest.json"
    manifest_path.write_bytes(canonicalize(manifest))

    report = {
        "report_schema": "rava.attestation-verification-report/v2",
        "verification_status": status,
        "verification_mode": "online" if status == "verified_online" else "offline",
        "attestation_eligibility": "online_current" if status == "verified_online" else "historical_offline_only",
        "promotion_authorized": False,
        "repository": "chester673/Rava-Trading-Lab",
        "repository_id": "1514120608",
        "source_commit": source_commit,
        "verified_at_utc": now.isoformat().replace("+00:00", "Z"),
        "policy": {"id": "rava-build-provenance", "version": "2.0.0", "sha256": _sha(verifier_policy)},
        "verifier": {
            "name": "GitHub CLI gh attestation verify",
            "version": "2.108.0",
            "expected_version": "2.108.0",
            "binary_sha256": _sha(verifier),
        },
        "artifacts": {
            "rava-backend-source.tar.gz": {"sha256": _sha(source_archive)},
            "requirements-py312-runtime.lock": {"sha256": _sha(runtime_lock)},
        },
        "verification_evidence": [
            {"artifact": "rava-backend-source.tar.gz", "certificate_identity_sha256": "a" * 64, "certificate_identity": {"issuer": "https://token.actions.githubusercontent.com"}, "verified_timestamps": [{"evidence_id": "b" * 64}]},
            {"artifact": "requirements-py312-runtime.lock", "certificate_identity_sha256": "c" * 64, "certificate_identity": {"issuer": "https://token.actions.githubusercontent.com"}, "verified_timestamps": [{"evidence_id": "d" * 64}]},
        ],
    }
    report_path = root / "verification-report.json"
    report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")

    archive_path = root / "release.tar"
    with tarfile.open(archive_path, "w") as archive:
        data = (package / "app.py").read_bytes()
        info = tarfile.TarInfo("app.py")
        info.size = len(data)
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(data))

    payload = {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": 1,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": source_commit,
        },
        "release_id": "release-flow-test",
        "digests": {
            "manifest_sha256": _sha(manifest_path),
            "bundle_sha256": _sha(bundle),
            "verification_report_sha256": _sha(report_path),
            "verifier_sha256": _sha(verifier),
            "verification_policy_sha256": _sha(verifier_policy),
            "trust_policy_sha256": verified_policy.sha256,
        },
        "trust_epoch": 1,
        "issued_at_utc": (now - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": None,
        "key_id": "operator-key-1",
        "algorithm": "Ed25519",
    }
    signature = sign_payload(payload, operator_private)
    return {
        "payload": payload,
        "signature": signature,
        "operator_private": operator_private,
        "verified_policy": verified_policy,
        "manifest_path": manifest_path,
        "report_path": report_path,
        "bundle_path": bundle,
        "source_archive_path": source_archive,
        "runtime_lock_path": runtime_lock,
        "archive_path": archive_path,
        "verifier_path": verifier,
        "verification_policy_path": verifier_policy,
        "now_utc": now,
    }


def test_end_to_end_promotion_verifies_and_installs_before_runtime_validation(tmp_path: Path) -> None:
    data = _fixture(tmp_path / "release")
    data.pop("operator_private")
    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        result = promote_and_install(
            **data,
            journal=journal,
            staging_path=tmp_path / "staging" / "candidate",
            releases_root=tmp_path / "releases",
            runtime_validator=lambda path: {"valid": True, "release_id": path.name},
        )
        assert result.status == "runtime_validated"
        assert result.release_path is not None
        assert (result.release_path / "app.py").is_file()
        stored_manifest = tmp_path / "manifests" / "release-flow-test.json"
        assert stored_manifest.is_file()
        assert stored_manifest.read_bytes() == data["manifest_path"].read_bytes()
        assert stored_manifest.stat().st_mode & 0o777 == 0o444
        assert journal.operation(data["payload"]["promotion_id"])["state"] == "RUNTIME_VALIDATED"


def test_end_to_end_promotion_rejects_historical_offline_report_before_journaling(tmp_path: Path) -> None:
    data = _fixture(tmp_path / "offline", status="verified_offline_historical")
    data.pop("operator_private")
    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        with pytest.raises(ValueError, match="online attestation verification"):
            promote_and_install(
                **data,
                journal=journal,
                staging_path=tmp_path / "staging" / "candidate",
                releases_root=tmp_path / "releases",
                runtime_validator=lambda path: {"valid": True, "release_id": path.name},
            )
        assert journal.operation(data["payload"]["promotion_id"]) is None


def test_end_to_end_promotion_rejects_stale_online_report(tmp_path: Path) -> None:
    data = _fixture(tmp_path / "stale")
    operator_private = data.pop("operator_private")
    report = json.loads(data["report_path"].read_text(encoding="utf-8"))
    report["verified_at_utc"] = (data["now_utc"] - timedelta(days=2)).isoformat().replace("+00:00", "Z")
    data["report_path"].write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    data["payload"]["digests"]["verification_report_sha256"] = _sha(data["report_path"])
    data["signature"] = sign_payload(data["payload"], operator_private)

    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        with pytest.raises(ValueError, match="freshness limit"):
            promote_and_install(
                **data,
                journal=journal,
                staging_path=tmp_path / "staging" / "candidate",
                releases_root=tmp_path / "releases",
                runtime_validator=lambda path: {"valid": True, "release_id": path.name},
            )
        assert journal.operation(data["payload"]["promotion_id"]) is None


@pytest.mark.parametrize("crash_state", ["STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED"])
def test_interrupted_install_resumes_from_verified_filesystem_state(tmp_path: Path, crash_state: str) -> None:
    data = _fixture(tmp_path / crash_state.lower())
    data.pop("operator_private")
    staging = tmp_path / "staging" / "candidate"
    releases = tmp_path / "releases"
    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        digest = envelope_digest(data["payload"], data["signature"])
        journal.accept(data["payload"], digest)
        journal.transition(data["payload"]["promotion_id"], "STAGING_CREATED")
        if crash_state in {"ARTIFACTS_VERIFIED", "FILES_INSTALLED"}:
            from scripts.release.installer import safe_extract_release
            manifest = json.loads(data["manifest_path"].read_text(encoding="utf-8"))
            safe_extract_release(data["archive_path"], staging, manifest)
            journal.transition(data["payload"]["promotion_id"], "ARTIFACTS_VERIFIED")
        if crash_state == "FILES_INSTALLED":
            from scripts.release.installer import install_release
            install_release(staging, releases, data["payload"]["release_id"])
            journal.transition(data["payload"]["promotion_id"], "FILES_INSTALLED")
        elif crash_state == "STAGING_CREATED":
            staging.mkdir(parents=True)
            (staging / "partial").write_text("untrusted partial extraction", encoding="utf-8")

        result = promote_and_install(
            **data,
            journal=journal,
            staging_path=staging,
            releases_root=releases,
            runtime_validator=lambda path: {"valid": True, "release_id": path.name},
        )
        assert result.status == "runtime_validated"
        assert journal.operation(data["payload"]["promotion_id"])["state"] == "RUNTIME_VALIDATED"
        assert (releases / data["payload"]["release_id"] / "app.py").is_file()


def test_existing_deployment_requires_external_anti_rollback_checkpoint(tmp_path: Path) -> None:
    data = _fixture(tmp_path / "existing")
    data.pop("operator_private")
    digest = envelope_digest(data["payload"], data["signature"])
    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        journal.accept(data["payload"], digest)
        promotion_id = data["payload"]["promotion_id"]
        for state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED",
                      "RUNTIME_VALIDATED", "ACTIVATION_REQUESTED", "ACTIVATING", "ACTIVE"):
            journal.transition(promotion_id, state)
        with pytest.raises(ValueError, match="verified transparency envelope is required"):
            promote_and_install(
                **data,
                journal=journal,
                staging_path=tmp_path / "staging" / "candidate",
                releases_root=tmp_path / "releases",
                runtime_validator=lambda path: {"valid": True, "release_id": path.name},
            )
        assert journal.operation(data["payload"]["promotion_id"])["state"] == "ACTIVE"



def test_verified_manifest_store_rejects_symlink_before_changing_target_permissions(tmp_path: Path) -> None:
    releases_parent = tmp_path / "state"
    releases_parent.mkdir()
    releases_root = releases_parent / "releases"
    releases_root.mkdir()
    target = tmp_path / "attacker-controlled"
    target.mkdir(mode=0o700)
    target.chmod(0o700)
    manifest_store = releases_parent / "manifests"
    manifest_store.symlink_to(target, target_is_directory=True)

    with pytest.raises(ValueError, match="must be a real directory"):
        _store_verified_manifest(releases_root, "release-safe-check", b"{}")

    assert target.stat().st_mode & 0o777 == 0o700
    assert list(target.iterdir()) == []


def test_promotion_rejects_symlinked_manifest_input_before_journaling(tmp_path: Path) -> None:
    data = _fixture(tmp_path / "symlink-manifest")
    data.pop("operator_private")
    original = data["manifest_path"]
    linked = original.with_name("manifest-link.json")
    linked.symlink_to(original)
    data["manifest_path"] = linked

    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        with pytest.raises(ValueError, match="without following symlinks"):
            promote_and_install(
                **data,
                journal=journal,
                staging_path=tmp_path / "staging" / "candidate",
                releases_root=tmp_path / "releases",
                runtime_validator=lambda path: {"valid": True, "release_id": path.name},
            )
        assert journal.operation(data["payload"]["promotion_id"]) is None


def test_promotion_rejects_oversized_verification_report_before_journaling(tmp_path: Path) -> None:
    data = _fixture(tmp_path / "oversized-report")
    data.pop("operator_private")
    data["report_path"].write_bytes(b"x" * (1024 * 1024 + 1))

    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        with pytest.raises(ValueError, match="1 MiB size limit"):
            promote_and_install(
                **data,
                journal=journal,
                staging_path=tmp_path / "staging" / "candidate",
                releases_root=tmp_path / "releases",
                runtime_validator=lambda path: {"valid": True, "release_id": path.name},
            )
        assert journal.operation(data["payload"]["promotion_id"]) is None

def test_existing_deployment_rejects_legacy_checkpoint_without_verified_transparency_envelope(tmp_path: Path) -> None:
    data = _fixture(tmp_path / "legacy-checkpoint")
    data.pop("operator_private")
    digest = envelope_digest(data["payload"], data["signature"])
    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        journal.accept(data["payload"], digest)
        promotion_id = data["payload"]["promotion_id"]
        for state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED",
                      "RUNTIME_VALIDATED", "ACTIVATION_REQUESTED", "ACTIVATING", "ACTIVE"):
            journal.transition(promotion_id, state)

        with pytest.raises(ValueError, match="verified transparency envelope is required"):
            promote_and_install(
                **data,
                checkpoint_payload={"legacy": True},
                checkpoint_signature=b"x" * 64,
                checkpoint_anchor_public_key_pem=b"not-a-valid-key",
                journal=journal,
                staging_path=tmp_path / "staging" / "candidate",
                releases_root=tmp_path / "releases",
                runtime_validator=lambda path: {"valid": True, "release_id": path.name},
            )

def test_active_release_flow_accepts_real_verified_transparency_envelope(tmp_path: Path) -> None:
    data = _fixture(tmp_path / "verified-transparency")
    data.pop("operator_private")
    digest = envelope_digest(data["payload"], data["signature"])
    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        journal.accept(data["payload"], digest)
        promotion_id = data["payload"]["promotion_id"]
        for state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED",
                      "RUNTIME_VALIDATED", "ACTIVATION_REQUESTED", "ACTIVATING", "ACTIVE"):
            journal.transition(promotion_id, state)

        checkpoint_private = Ed25519PrivateKey.generate()
        checkpoint_private_pem = checkpoint_private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        checkpoint_public_pem = checkpoint_private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        target_key = journal.target_key(data["payload"])
        issued_at = data["now_utc"].isoformat().replace("+00:00", "Z")
        checkpoint_payload, checkpoint_signature = create_checkpoint(
            journal,
            target_key,
            trust_epoch=2,
            issued_at_utc=issued_at,
            private_key_pem=checkpoint_private_pem,
        )
        leaf = checkpoint_record_leaf_hash(
            payload=checkpoint_payload,
            signature=checkpoint_signature,
            target_key=target_key,
            record_digest=sha256_hex(
                CHECKPOINT_DOMAIN + canonicalize(checkpoint_payload) + checkpoint_signature
            ),
        )

        log_private = Ed25519PrivateKey.generate()
        log_public_pem = log_private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        tree_document = {
            "schema": "rava.transparency-tree-head/v1",
            "log_id": "rava-release-flow-test-log",
            "tree_size": 1,
            "root_hash": leaf.hex(),
            "sth_timestamp_utc": issued_at,
        }
        tree_signature = log_private.sign(
            b"RAVA-TRANSPARENCY-TREE-HEAD-V1\x00" + canonicalize(tree_document)
        )
        verified_head = verify_signed_tree_head(
            tree_document,
            tree_signature,
            log_public_pem,
            expected_log_id="rava-release-flow-test-log",
            now_utc=data["now_utc"],
        )
        pin_store = TransparencyPinStore(
            tmp_path / "state" / "transparency-pin.sqlite3",
            expected_log_id="rava-release-flow-test-log",
            expected_log_key_sha256=transparency_log_key_fingerprint(log_public_pem),
        )
        pin_store.bootstrap(verified_head)
        proof_envelope = json.dumps({
            "schema": "rava.transparency-proof-envelope/v1",
            "checkpoint": {
                "payload": checkpoint_payload,
                "signature_base64": base64.b64encode(checkpoint_signature).decode("ascii"),
            },
            "tree_head": {
                "document": tree_document,
                "signature_base64": base64.b64encode(tree_signature).decode("ascii"),
            },
            "leaf_index": 0,
            "inclusion_proof": [],
            "consistency_proof": [],
        }).encode("utf-8")
        verified_transparency = verify_transparency_envelope(
            proof_envelope,
            checkpoint_anchor_public_key_pem=checkpoint_public_pem,
            expected_target_key=target_key,
            minimum_trust_epoch=2,
            log_public_key_pem=log_public_pem,
            expected_log_id="rava-release-flow-test-log",
            pin_store=pin_store,
            now_utc=data["now_utc"],
        )

        result = promote_and_install(
            **data,
            verified_transparency_envelope=verified_transparency,
            journal=journal,
            staging_path=tmp_path / "staging" / "candidate",
            releases_root=tmp_path / "releases",
            runtime_validator=lambda path: {"valid": True, "release_id": path.name},
        )

        assert result.status == "already_active"
        assert journal.operation(promotion_id)["state"] == "ACTIVE"

        with pytest.raises(ValueError, match="legacy checkpoint inputs cannot be combined"):
            promote_and_install(
                **data,
                checkpoint_payload={"ambiguous": True},
                checkpoint_signature=b"x" * 64,
                checkpoint_anchor_public_key_pem=b"legacy-key-must-not-be-used",
                verified_transparency_envelope=verified_transparency,
                journal=journal,
                staging_path=tmp_path / "staging" / "candidate",
                releases_root=tmp_path / "releases",
                runtime_validator=lambda path: {"valid": True, "release_id": path.name},
            )
