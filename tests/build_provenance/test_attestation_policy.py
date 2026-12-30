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
        "sourceRepositoryURI": "https://github.com/chester673/Rava-Trading-Lab",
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
    result = [{
        "verificationResult": {
            "signature": {"certificate": certificate},
            "verifiedTimestamps": [{"timestamp": "2026-12-30T00:00:00Z"}],
            "statement": {
                "predicateType": "https://slsa.dev/provenance/v1",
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


def test_trusted_root_report_records_version_and_digest(tmp_path: Path) -> None:
    from scripts.verify_attestation_policy import _trusted_root_metadata

    root = tmp_path / "trusted-root.jsonl"
    root.write_text(
        '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",'
        '"tufRoot":{"signed":{"version":42}}}\n'
        '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",'
        '"tufRoot":{"signed":{"version":43}}}\n',
        encoding="utf-8",
    )
    metadata = _trusted_root_metadata(root)
    assert [item["version"] for item in metadata["versions"]] == [42, 43]
    assert metadata["sha256"] == hashlib.sha256(root.read_bytes()).hexdigest()


def test_offline_verification_report_discloses_stale_root_limit(tmp_path: Path, monkeypatch) -> None:
    import json
    import scripts.verify_attestation_policy as policy

    result, artifacts = _verification(tmp_path)
    trusted_root = tmp_path / "trusted-root.jsonl"
    trusted_root.write_text(
        '{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",'
        '"tufRoot":{"signed":{"version":7}}}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(policy, "_run_verification", lambda *args: result)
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
    assert data["trusted_root"]["sha256"] == hashlib.sha256(trusted_root.read_bytes()).hexdigest()
    assert "cannot detect revocations" in data["offline_trust_limitation"]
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
