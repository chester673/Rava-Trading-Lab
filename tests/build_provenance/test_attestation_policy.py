from __future__ import annotations

import copy
import hashlib
from pathlib import Path

import pytest
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.verify_attestation_policy import validate_verification_json, verify_artifacts

SOURCE_COMMIT = "0123456789abcdef0123456789abcdef01234567"
SOURCE_NAME = "rava-backend-source.tar.gz"
LOCK_NAME = "requirements-py312-runtime.lock"
REPOSITORY_URI = "https://github.com/chester673/Rava-Trading-Lab"
WORKFLOW_PATH = ".github/workflows/build-provenance.yml"
BUILDER_ID = "https://github.com/chester673/Rava-Trading-Lab/.github/workflows/build-provenance.yml@refs/heads/main"
BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"


def _verification(tmp_path: Path) -> tuple[list[dict], dict[str, Path]]:
    source = tmp_path / SOURCE_NAME
    lock = tmp_path / LOCK_NAME
    source.write_bytes(b"source archive bytes")
    lock.write_bytes(b"runtime lock bytes")
    artifacts = {SOURCE_NAME: source, LOCK_NAME: lock}
    subjects = [
        {"name": name, "digest": {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}}
        for name, path in artifacts.items()
    ]
    certificate = {
        "issuer": "https://token.actions.githubusercontent.com",
        "sourceRepositoryURI": REPOSITORY_URI,
        "sourceRepositoryIdentifier": "1514120608",
        "sourceRepositoryOwnerIdentifier": "105516750",
        "sourceRepositoryOwnerURI": "https://github.com/chester673",
        "sourceRepositoryRef": "refs/heads/main",
        "sourceRepositoryDigest": SOURCE_COMMIT,
        "githubWorkflowSHA": SOURCE_COMMIT,
        "githubWorkflowRepository": "chester673/Rava-Trading-Lab",
        "githubWorkflowRef": "refs/heads/main",
        "githubWorkflowName": "Build Provenance",
        "buildSignerURI": "https://github.com/chester673/Rava-Trading-Lab/.github/workflows/build-provenance.yml@refs/heads/main",
        "buildSignerDigest": SOURCE_COMMIT,
        "githubWorkflowTrigger": "workflow_dispatch",
        "runnerEnvironment": "github-hosted",
    }
    predicate = {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {
                "workflow": {
                    "repository": REPOSITORY_URI,
                    "ref": "refs/heads/main",
                    "path": WORKFLOW_PATH,
                }
            },
            "internalParameters": {
                "github": {
                    "repository_id": "1514120608",
                    "repository_owner_id": "105516750",
                    "event_name": "workflow_dispatch",
                    "runner_environment": "github-hosted",
                }
            },
            "resolvedDependencies": [{
                "uri": f"git+{REPOSITORY_URI}@refs/heads/main",
                "digest": {"gitCommit": SOURCE_COMMIT},
            }],
        },
        "runDetails": {
            "builder": {"id": BUILDER_ID},
            "metadata": {
                "invocationId": "https://github.com/chester673/Rava-Trading-Lab/actions/runs/123/attempts/1"
            },
        },
    }
    result = [{
        "verificationResult": {
            "signature": {"certificate": certificate},
            "verifiedTimestamps": [{"timestamp": "2026-12-30T00:00:00Z"}],
            "statement": {
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": predicate,
                "subject": subjects,
            },
        }
    }]
    return result, artifacts


def test_attestation_policy_accepts_the_exact_repo_workflow_and_two_artifact_digests(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    validate_verification_json(result, artifacts, SOURCE_COMMIT)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sourceRepositoryIdentifier", "999999999"),
        ("sourceRepositoryOwnerIdentifier", "999999999"),
        ("sourceRepositoryOwnerURI", "https://github.com/other"),
        ("sourceRepositoryRef", "refs/heads/feature"),
        ("sourceRepositoryDigest", "f" * 40),
        ("githubWorkflowSHA", "e" * 40),
        ("githubWorkflowRepository", "other/repo"),
        ("githubWorkflowRef", "refs/heads/feature"),
        ("githubWorkflowName", "Other"),
        ("buildSignerDigest", "d" * 40),
        ("githubWorkflowTrigger", "pull_request"),
        ("runnerEnvironment", "self-hosted"),
        ("issuer", "https://example.invalid"),
        ("buildSignerURI", "https://github.com/other/repo/.github/workflows/build-provenance.yml@refs/heads/main"),
    ],
)
def test_attestation_policy_rejects_untrusted_certificate_identity(
    tmp_path: Path, field: str, value: str
) -> None:
    result, artifacts = _verification(tmp_path)
    result[0]["verificationResult"]["signature"]["certificate"][field] = value
    with pytest.raises(ValueError):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("runDetails", "builder", "id"), "https://example.invalid/untrusted-builder"),
        (("buildDefinition", "buildType"), "https://example.invalid/build-type"),
        (("buildDefinition", "externalParameters", "workflow", "repository"), "https://github.com/other/repo"),
        (("buildDefinition", "externalParameters", "workflow", "ref"), "refs/heads/feature"),
        (("buildDefinition", "externalParameters", "workflow", "path"), ".github/workflows/other.yml"),
        (("buildDefinition", "internalParameters", "github", "repository_id"), "999999999"),
        (("buildDefinition", "internalParameters", "github", "repository_owner_id"), "999999999"),
        (("buildDefinition", "internalParameters", "github", "event_name"), "pull_request"),
        (("buildDefinition", "internalParameters", "github", "runner_environment"), "self-hosted"),
        (("buildDefinition", "resolvedDependencies", 0, "digest", "gitCommit"), "f" * 40),
    ],
)
def test_attestation_policy_rejects_untrusted_predicate_claims(
    tmp_path: Path, path: tuple[str | int, ...], value: str
) -> None:
    result, artifacts = _verification(tmp_path)
    node = result[0]["verificationResult"]["statement"]["predicate"]
    for part in path[:-1]:
        node = node[part]
    node[path[-1]] = value
    with pytest.raises(ValueError):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_unrecognized_predicate_top_level_fields(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    predicate = result[0]["verificationResult"]["statement"]["predicate"]
    predicate["unreviewed"] = {"claim": "not part of the approved SLSA predicate"}
    with pytest.raises(ValueError, match="top-level fields"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_unrecognized_external_parameters(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    predicate = result[0]["verificationResult"]["statement"]["predicate"]
    predicate["buildDefinition"]["externalParameters"]["unreviewed"] = {"unsafe": True}
    with pytest.raises(ValueError, match="external parameters"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_unbound_invocation_id(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    predicate = result[0]["verificationResult"]["statement"]["predicate"]
    predicate["runDetails"]["metadata"]["invocationId"] = "https://github.com/other/repo/actions/runs/123/attempts/1"
    with pytest.raises(ValueError, match="invocationId"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_missing_or_incomplete_slsa_predicate(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    del result[0]["verificationResult"]["statement"]["predicate"]["runDetails"]["builder"]
    with pytest.raises(ValueError, match="builder"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)

    result, artifacts = _verification(tmp_path)
    del result[0]["verificationResult"]["statement"]["predicate"]["runDetails"]["metadata"]
    with pytest.raises(ValueError, match="metadata"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)

    result, artifacts = _verification(tmp_path)
    del result[0]["verificationResult"]["statement"]["predicate"]
    with pytest.raises(ValueError, match="predicate"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_subject_digest_tampering(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    result[0]["verificationResult"]["statement"]["subject"][0]["digest"]["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="digest"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_missing_or_extra_subjects(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    result[0]["verificationResult"]["statement"]["subject"].pop()
    with pytest.raises(ValueError, match="subject"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)

    result, artifacts = _verification(tmp_path)
    result[0]["verificationResult"]["statement"]["subject"].append(
        {"name": "unapproved.bin", "digest": {"sha256": "a" * 64}}
    )
    with pytest.raises(ValueError, match="subject"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_missing_timestamp_or_untrusted_extra_attestation(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    result[0]["verificationResult"]["verifiedTimestamps"] = []
    with pytest.raises(ValueError, match="timestamp"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)

    result, artifacts = _verification(tmp_path)
    result.append(copy.deepcopy(result[0]))
    validate_verification_json(result, artifacts, SOURCE_COMMIT)
    result[1]["verificationResult"]["signature"]["certificate"]["sourceRepositoryIdentifier"] = "999999999"
    with pytest.raises(ValueError, match="sourceRepositoryIdentifier"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_trusted_root_report_records_actual_sigstore_payload_and_snapshot_limit(tmp_path: Path) -> None:
    from scripts.verify_attestation_policy import _trusted_root_metadata

    root = tmp_path / "trusted-root.jsonl"
    root.write_text(
        '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",'
        '"tlogs":[{"logId":{"keyId":"log-key-id"},"publicKey":{"validFor":{"start":"2025-01-01T00:00:00Z"}}}],'
        '"certificateAuthorities":[{"uri":"https://fulcio.sigstore.dev","validFor":{"start":"2025-01-01T00:00:00Z","end":"2027-01-01T00:00:00Z"}}],'
        '"ctlogs":[],"timestampAuthorities":[]}\n',
        encoding="utf-8",
    )
    metadata = _trusted_root_metadata(root)
    assert metadata["records"][0]["media_type"].endswith("version=0.1")
    assert metadata["records"][0]["component_counts"]["tlogs"] == 1
    assert metadata["records"][0]["component_key_ids"]["tlogs"] == ["log-key-id"]
    assert metadata["sha256"] == hashlib.sha256(root.read_bytes()).hexdigest()
    assert metadata["freshness_status"] == "not_verifiable_offline"


def test_offline_verification_report_discloses_stale_root_limit(tmp_path: Path, monkeypatch) -> None:
    import json
    import scripts.verify_attestation_policy as policy

    result, artifacts = _verification(tmp_path)
    trusted_root = tmp_path / "trusted-root.jsonl"
    trusted_root.write_text(
        '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",'
        '"tlogs":[{"logId":{"keyId":"offline-log-key"},"publicKey":{"validFor":{"start":"2025-01-01T00:00:00Z"}}}],'
        '"certificateAuthorities":[{"uri":"https://fulcio.sigstore.dev"}],'
        '"ctlogs":[],"timestampAuthorities":[]}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(policy, "_run_verification", lambda *args: result)
    monkeypatch.setattr(policy, "_gh_cli_version", lambda: "2.108.0")
    monkeypatch.setattr(policy.shutil, "which", lambda _: sys.executable)
    report = tmp_path / "report.json"
    verify_artifacts(
        artifacts[SOURCE_NAME],
        artifacts[LOCK_NAME],
        SOURCE_COMMIT,
        "offline",
        report,
        tmp_path / "bundle.json",
        trusted_root,
    )
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["verification_status"] == "verified_offline_historical"
    assert data["attestation_eligibility"] == "historical_offline_only"
    assert data["promotion_authorized"] is False
    assert data["report_schema"] == "rava.attestation-verification-report/v2"
    assert data["trusted_root"]["sha256"] == hashlib.sha256(trusted_root.read_bytes()).hexdigest()
    assert data["trusted_root"]["freshness_status"] == "not_verifiable_offline"
    assert "cannot prove the snapshot is current" in data["offline_trust_limitation"]
    assert "not an independently attested subject" in data["report_trust"]


def test_attestation_policy_ignores_historical_lock_digest_when_current_pair_is_attested(
    tmp_path: Path,
) -> None:
    result, artifacts = _verification(tmp_path)
    historical = copy.deepcopy(result[0])
    historical_subjects = historical["verificationResult"]["statement"]["subject"]
    lock_subject = next(subject for subject in historical_subjects if subject["name"] == LOCK_NAME)
    lock_subject["digest"]["sha256"] = "f" * 64

    # GitHub may return the historical source-archive attestation first. It
    # must not veto the later statement that covers the current source+lock pair.
    validate_verification_json([historical, result[0]], artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_only_historical_artifact_pair(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    historical = copy.deepcopy(result[0])
    lock_subject = next(
        subject
        for subject in historical["verificationResult"]["statement"]["subject"]
        if subject["name"] == LOCK_NAME
    )
    lock_subject["digest"]["sha256"] = "f" * 64

    with pytest.raises(ValueError, match="current artifact digests"):
        validate_verification_json([historical], artifacts, SOURCE_COMMIT)



def test_attestation_policy_rejects_unrecognized_source_dependency_fields(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    predicate = result[0]["verificationResult"]["statement"]["predicate"]
    dependency = predicate["buildDefinition"]["resolvedDependencies"][0]
    dependency["unreviewed"] = {"claim": "not part of the approved source identity"}

    with pytest.raises(ValueError, match="resolvedDependencies entry"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_attestation_policy_rejects_unrecognized_source_dependency_digest_fields(tmp_path: Path) -> None:
    result, artifacts = _verification(tmp_path)
    predicate = result[0]["verificationResult"]["statement"]["predicate"]
    dependency_digest = predicate["buildDefinition"]["resolvedDependencies"][0]["digest"]
    dependency_digest["sha1"] = SOURCE_COMMIT

    with pytest.raises(ValueError, match="source dependency digest"):
        validate_verification_json(result, artifacts, SOURCE_COMMIT)


def test_trusted_root_snapshot_never_claims_freshness_from_key_validity_windows(tmp_path: Path) -> None:
    from scripts.verify_attestation_policy import _trusted_root_metadata

    root = tmp_path / "historical-root.jsonl"
    root.write_text(
        '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",'
        '"tlogs":[{"logId":{"keyId":"old-log"},"publicKey":{"validFor":{"start":"2021-01-01T00:00:00Z","end":"2022-01-01T00:00:00Z"}}}],'
        '"certificateAuthorities":[],"ctlogs":[],"timestampAuthorities":[]}\n',
        encoding="utf-8",
    )
    metadata = _trusted_root_metadata(root)
    assert metadata["freshness_status"] == "not_verifiable_offline"
    assert "cannot prove this snapshot is the latest root" in metadata["freshness_policy"]


def test_verification_report_records_verifier_policy_and_evidence(tmp_path: Path, monkeypatch) -> None:
    import json
    import scripts.verify_attestation_policy as policy

    result, artifacts = _verification(tmp_path)
    monkeypatch.setattr(policy, "_run_verification", lambda *args: result)
    monkeypatch.setattr(policy, "_gh_cli_version", lambda: "2.108.0")
    monkeypatch.setattr(policy.shutil, "which", lambda _: sys.executable)
    report = tmp_path / "online-report.json"
    verify_artifacts(
        artifacts[SOURCE_NAME],
        artifacts[LOCK_NAME],
        SOURCE_COMMIT,
        "online",
        report,
    )
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["verification_status"] == "verified_online"
    assert data["report_schema"] == "rava.attestation-verification-report/v2"
    assert data["attestation_eligibility"] == "online_current"
    assert data["promotion_authorized"] is False
    assert data["policy"]["id"] == "rava-build-provenance"
    assert data["policy"]["version"] == "2.0.0"
    assert len(data["policy"]["sha256"]) == 64
    assert data["verifier"]["version"] == "2.108.0"
    assert data["verifier"]["expected_version"] == "2.108.0"
    assert len(data["verifier"]["binary_sha256"]) == 64
    evidence = data["verification_evidence"]
    assert {item["artifact"] for item in evidence} == {SOURCE_NAME, LOCK_NAME}
    for item in evidence:
        assert len(item["certificate_identity_sha256"]) == 64
        assert item["certificate_identity"]["issuer"] == "https://token.actions.githubusercontent.com"
        assert item["certificate_identity"]["sourceRepositoryIdentifier"] == "1514120608"
        assert item["certificate_identity"]["githubWorkflowName"] == "Build Provenance"
        assert item["verified_timestamps"]
        assert all(len(ts["evidence_sha256"]) == 64 for ts in item["verified_timestamps"])
        assert all(ts["evidence_id"] == ts["evidence_sha256"] for ts in item["verified_timestamps"])


def test_gh_cli_version_must_match_policy_pin(monkeypatch) -> None:
    import subprocess
    import scripts.verify_attestation_policy as policy

    monkeypatch.setattr(
        policy.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "gh version 2.107.0\n", ""),
    )
    with pytest.raises(ValueError, match="version mismatch"):
        policy._gh_cli_version()
