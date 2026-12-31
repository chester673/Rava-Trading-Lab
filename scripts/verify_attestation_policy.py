#!/usr/bin/env python3
"""Verify GitHub artifact attestations against Rava's application-owned policy."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

REPOSITORY = "chester673/Rava-Trading-Lab"
REPOSITORY_ID = "1514120608"
OWNER_ID = "105516750"
REPOSITORY_URI = "https://github.com/chester673/Rava-Trading-Lab"
WORKFLOW_PATH = ".github/workflows/build-provenance.yml"
WORKFLOW_URI = (
    "https://github.com/chester673/Rava-Trading-Lab/"
    ".github/workflows/build-provenance.yml@refs/heads/main"
)
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
SOURCE_REF = "refs/heads/main"
TRIGGER = "workflow_dispatch"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
SLSA_BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
EXPECTED_BUILDER_ID = WORKFLOW_URI
EXPECTED_ARTIFACTS = {
    "rava-backend-source.tar.gz",
    "requirements-py312-runtime.lock",
}

POLICY_ID = "rava-build-provenance"
POLICY_VERSION = "2.0.0"
EXPECTED_GH_CLI_VERSION = "2.108.0"


def _canonical_sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _gh_cli_version() -> str:
    completed = subprocess.run(["gh", "version"], check=True, capture_output=True, text=True)
    match = re.match(r"^gh version ([0-9]+\.[0-9]+\.[0-9]+)(?:\s|$)", completed.stdout)
    if match is None:
        raise ValueError("could not determine the GitHub CLI version")
    version = match.group(1)
    if version != EXPECTED_GH_CLI_VERSION:
        raise ValueError(f"GitHub CLI version mismatch: expected {EXPECTED_GH_CLI_VERSION}, got {version}")
    return version


def _verification_evidence(verification: list[dict[str, Any]], artifact_name: str) -> list[dict[str, Any]]:
    evidence: dict[str, dict[str, Any]] = {}
    for entry in verification:
        result = entry.get("verificationResult") if isinstance(entry, dict) else None
        if not isinstance(result, dict):
            raise ValueError("verification evidence result is missing")
        signature = result.get("signature")
        certificate = signature.get("certificate") if isinstance(signature, dict) else None
        timestamps = result.get("verifiedTimestamps")
        if not isinstance(certificate, dict) or not isinstance(timestamps, list) or not timestamps:
            raise ValueError("certificate or transparency timestamp evidence is missing")
        certificate_digest = _canonical_sha256(certificate)
        timestamp_records = []
        for timestamp in timestamps:
            if not isinstance(timestamp, dict):
                raise ValueError("verified timestamp evidence record is malformed")
            timestamp_records.append({
                "evidence_sha256": _canonical_sha256(timestamp),
                "evidence_id": _canonical_sha256(timestamp),
                "record": timestamp,
            })
        identity_fields = (
            "issuer",
            "sourceRepositoryURI",
            "sourceRepositoryIdentifier",
            "sourceRepositoryOwnerIdentifier",
            "sourceRepositoryOwnerURI",
            "sourceRepositoryRef",
            "sourceRepositoryDigest",
            "githubWorkflowSHA",
            "githubWorkflowRepository",
            "githubWorkflowRef",
            "githubWorkflowName",
            "buildSignerURI",
            "buildSignerDigest",
            "githubWorkflowTrigger",
            "runnerEnvironment",
        )
        evidence[certificate_digest] = {
            "certificate_identity_sha256": certificate_digest,
            "certificate_identity": {field: certificate.get(field) for field in identity_fields},
            "verified_timestamps": sorted(timestamp_records, key=lambda item: item["evidence_sha256"]),
        }
    return [{"artifact": artifact_name, **evidence[key]} for key in sorted(evidence)]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _mapping(value: Any, description: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"SLSA predicate {description} is missing or malformed")
    return value


def _validate_slsa_predicate(predicate: Any, source_commit: str) -> None:
    predicate = _mapping(predicate, "predicate")
    if set(predicate) != {"buildDefinition", "runDetails"}:
        raise ValueError("SLSA predicate has missing or unrecognized top-level fields")
    build_definition = _mapping(predicate.get("buildDefinition"), "buildDefinition")
    if set(build_definition) != {"buildType", "externalParameters", "internalParameters", "resolvedDependencies"}:
        raise ValueError("SLSA predicate buildDefinition has missing or unrecognized fields")
    if build_definition.get("buildType") != SLSA_BUILD_TYPE:
        raise ValueError("SLSA predicate buildType mismatch")

    external = _mapping(build_definition.get("externalParameters"), "externalParameters")
    if set(external) != {"workflow"}:
        raise ValueError("SLSA predicate contains missing or unrecognized external parameters")
    workflow = _mapping(external.get("workflow"), "externalParameters.workflow")
    expected_workflow = {
        "repository": REPOSITORY_URI,
        "ref": SOURCE_REF,
        "path": WORKFLOW_PATH,
    }
    if set(workflow) != set(expected_workflow):
        raise ValueError("SLSA predicate workflow has missing or unrecognized fields")
    for field, expected in expected_workflow.items():
        if workflow.get(field) != expected:
            raise ValueError(f"SLSA predicate workflow {field} mismatch")

    internal = _mapping(build_definition.get("internalParameters"), "internalParameters")
    if set(internal) != {"github"}:
        raise ValueError("SLSA predicate internalParameters are not the approved GitHub context")
    github = _mapping(internal.get("github"), "internalParameters.github")
    expected_github = {
        "repository_id": REPOSITORY_ID,
        "repository_owner_id": OWNER_ID,
        "event_name": TRIGGER,
        "runner_environment": "github-hosted",
    }
    if set(github) != set(expected_github):
        raise ValueError("SLSA predicate GitHub context has missing or unrecognized fields")
    for field, expected in expected_github.items():
        if github.get(field) != expected:
            raise ValueError(f"SLSA predicate GitHub {field} mismatch")

    dependencies = build_definition.get("resolvedDependencies")
    if not isinstance(dependencies, list) or len(dependencies) != 1:
        raise ValueError("SLSA predicate must contain exactly the expected source dependency")
    expected_source_uri = f"git+{REPOSITORY_URI}@{SOURCE_REF}"
    dependency = _mapping(dependencies[0], "resolvedDependencies[0]")
    if set(dependency) != {"uri", "digest"}:
        raise ValueError("SLSA predicate resolvedDependencies entry has missing or unrecognized fields")
    dependency_digest = _mapping(dependency.get("digest"), "resolvedDependencies[0].digest")
    if set(dependency_digest) != {"gitCommit"}:
        raise ValueError("SLSA predicate source dependency digest has missing or unrecognized fields")
    if dependency.get("uri") != expected_source_uri or dependency_digest.get("gitCommit") != source_commit:
        raise ValueError("SLSA predicate does not bind the expected source commit")

    run_details = _mapping(predicate.get("runDetails"), "runDetails")
    builder = _mapping(run_details.get("builder"), "runDetails.builder")
    if set(builder) != {"id"} or builder.get("id") != EXPECTED_BUILDER_ID:
        raise ValueError("SLSA predicate builder identity mismatch")
    metadata = _mapping(run_details.get("metadata"), "runDetails.metadata")
    if set(run_details) != {"builder", "metadata"}:
        raise ValueError("SLSA predicate runDetails has unrecognized fields")
    invocation_id = metadata.get("invocationId")
    expected_invocation = re.escape(REPOSITORY_URI) + r"/actions/runs/[0-9]+/attempts/[0-9]+"
    if set(metadata) != {"invocationId"} or not isinstance(invocation_id, str) or not re.fullmatch(expected_invocation, invocation_id):
        raise ValueError("SLSA predicate invocationId is missing or outside the approved repository")


def _validate_single_attestation(
    entry: Any, artifacts: dict[str, Path], source_commit: str
) -> bool:
    result = entry.get("verificationResult") if isinstance(entry, dict) else None
    if not isinstance(result, dict):
        raise ValueError("verification result is missing")
    signature = result.get("signature")
    certificate = signature.get("certificate") if isinstance(signature, dict) else None
    expected_certificate = {
        "issuer": OIDC_ISSUER,
        "sourceRepositoryURI": REPOSITORY_URI,
        "sourceRepositoryIdentifier": REPOSITORY_ID,
        "sourceRepositoryOwnerIdentifier": OWNER_ID,
        "sourceRepositoryOwnerURI": "https://github.com/chester673",
        "sourceRepositoryRef": SOURCE_REF,
        "sourceRepositoryDigest": source_commit,
        "githubWorkflowSHA": source_commit,
        "githubWorkflowRepository": REPOSITORY,
        "githubWorkflowRef": SOURCE_REF,
        "githubWorkflowName": "Build Provenance",
        "buildSignerURI": WORKFLOW_URI,
        "buildSignerDigest": source_commit,
        "githubWorkflowTrigger": TRIGGER,
        "runnerEnvironment": "github-hosted",
    }
    if not isinstance(certificate, dict):
        raise ValueError("verified signing certificate is missing")
    for field, expected in expected_certificate.items():
        actual = certificate.get(field)
        if actual != expected:
            raise ValueError(f"certificate {field} mismatch: got {actual!r}")

    timestamps = result.get("verifiedTimestamps")
    if not isinstance(timestamps, list) or not timestamps:
        raise ValueError("verified transparency or timestamp evidence is missing")

    statement = result.get("statement")
    if not isinstance(statement, dict) or statement.get("predicateType") != PREDICATE_TYPE:
        raise ValueError("unexpected or missing SLSA provenance predicate type")
    _validate_slsa_predicate(statement.get("predicate"), source_commit)
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != len(EXPECTED_ARTIFACTS):
        raise ValueError("attestation subject set is missing or contains extra subjects")

    observed: dict[str, str] = {}
    for subject in subjects:
        if not isinstance(subject, dict):
            raise ValueError("malformed attestation subject")
        name = subject.get("name")
        if (
            not isinstance(name, str)
            or name in {".", ".."}
            or PurePosixPath(name).name != name
            or "/" in name
            or "\\" in name
        ):
            raise ValueError("attestation subject name is not a plain artifact filename")
        digest = subject.get("digest")
        if not isinstance(digest, dict) or set(digest) != {"sha256"}:
            raise ValueError(f"subject {name!r} must carry exactly one SHA-256 digest")
        if name in observed:
            raise ValueError(f"duplicate attestation subject: {name}")
        observed[name] = digest["sha256"]

    if set(observed) != EXPECTED_ARTIFACTS:
        raise ValueError("attestation subjects do not exactly match the approved artifact set")
    # A previous workflow run may have attested the same deterministic source
    # archive alongside an older, time-resolved runtime lock. Such a statement
    # is valid history, but it is not evidence for the current artifact pair.
    # Return False for a well-formed statement whose subject digests differ.
    return all(observed[name] == _sha256(path) for name, path in artifacts.items())


def validate_verification_json(
    verification: Any, artifacts: dict[str, Path], source_commit: str
) -> None:
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", source_commit):
        raise ValueError("source commit must be a full lowercase Git object ID")
    if set(artifacts) != EXPECTED_ARTIFACTS:
        raise ValueError("policy requires exactly the two approved artifact subjects")
    if any(not path.is_file() for path in artifacts.values()):
        raise ValueError("one or more attested artifact files are missing")
    if not isinstance(verification, list) or not verification:
        raise ValueError("verification contains no verified attestations")
    # A reproducible source archive can have several valid attestations from
    # different runs, each paired with a time-specific runtime lock. Require at
    # least one single signed statement to cover the exact current artifact pair.
    # Historical statements remain valid evidence for their own subjects and
    # must not veto a newer matching statement.
    matching_attestation_found = False
    for entry in verification:
        # Validate every returned certificate before deciding whether at least
        # one statement matches. Do not let an early match hide a later
        # attestation with an untrusted signer identity.
        if _validate_single_attestation(entry, artifacts, source_commit):
            matching_attestation_found = True
    if not matching_attestation_found:
        raise ValueError("no verified attestation matches the current artifact digests")


def _run_verification(
    artifact: Path,
    bundle: Path | None,
    trusted_root: Path | None,
    source_commit: str,
) -> list[dict[str, Any]]:
    command = [
        "gh", "attestation", "verify", str(artifact),
        "--repo", REPOSITORY,
        "--signer-workflow", f"github.com/{REPOSITORY}/{WORKFLOW_PATH}",
        "--source-ref", SOURCE_REF,
        "--source-digest", source_commit,
        "--cert-oidc-issuer", OIDC_ISSUER,
        "--deny-self-hosted-runners",
        "--format", "json",
    ]
    if bundle is not None:
        command.extend(["--bundle", str(bundle)])
    if trusted_root is not None:
        command.extend(["--custom-trusted-root", str(trusted_root)])
    completed = subprocess.run(command, check=True, capture_output=True, text=True)
    return json.loads(completed.stdout)


def _trusted_root_metadata(path: Path) -> dict[str, Any]:
    """Describe the actual Sigstore TrustedRoot payload without inventing TUF freshness."""
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        raise ValueError("trusted root file is empty")

    records: list[dict[str, Any]] = []
    for line in lines:
        document = json.loads(line)
        if not isinstance(document, dict):
            raise ValueError("trusted root record must be a JSON object")
        media_type = document.get("mediaType")
        if not isinstance(media_type, str) or not media_type.startswith(
            "application/vnd.dev.sigstore.trustedroot+json;version="
        ):
            raise ValueError("unsupported or missing Sigstore TrustedRoot media type")

        component_counts: dict[str, int] = {}
        component_ids: dict[str, list[str]] = {}
        for collection in ("tlogs", "certificateAuthorities", "ctlogs", "timestampAuthorities"):
            values = document.get(collection, [])
            if not isinstance(values, list):
                raise ValueError(f"trusted root {collection} must be an array")
            component_counts[collection] = len(values)
            identifiers: list[str] = []
            for item in values:
                if not isinstance(item, dict):
                    raise ValueError(f"trusted root {collection} contains a malformed entry")
                log_id = item.get("logId")
                if isinstance(log_id, dict) and isinstance(log_id.get("keyId"), str):
                    identifiers.append(log_id["keyId"])
                public_key = item.get("publicKey")
                if isinstance(public_key, dict):
                    valid_for = public_key.get("validFor")
                    if valid_for is not None:
                        _validate_validity_window(valid_for, f"{collection}.publicKey.validFor")
                valid_for = item.get("validFor")
                if valid_for is not None:
                    _validate_validity_window(valid_for, f"{collection}.validFor")
            component_ids[collection] = sorted(identifiers)

        records.append({
            "media_type": media_type,
            "component_counts": component_counts,
            "component_key_ids": component_ids,
        })

    return {
        "records": records,
        "sha256": _sha256(path),
        "freshness_status": "not_verifiable_offline",
        "freshness_policy": (
            "gh attestation trusted-root emits the Sigstore TrustedRoot target, not its "
            "TUF repository metadata or an authenticated fetch timestamp. Offline mode "
            "cannot prove this snapshot is the latest root; it is historical evidence only."
        ),
    }


def _validate_validity_window(value: Any, description: str) -> None:
    if not isinstance(value, dict) or not isinstance(value.get("start"), str):
        raise ValueError(f"trusted root {description} is missing a valid start time")
    for field in ("start", "end"):
        raw = value.get(field)
        if raw is None and field == "end":
            continue
        if not isinstance(raw, str):
            raise ValueError(f"trusted root {description}.{field} is malformed")
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"trusted root {description}.{field} is malformed") from exc
        if parsed.tzinfo is None:
            raise ValueError(f"trusted root {description}.{field} must include a timezone")

def verify_artifacts(
    source_archive: Path,
    runtime_lock: Path,
    source_commit: str,
    mode: str,
    report_path: Path,
    bundle: Path | None = None,
    trusted_root: Path | None = None,
) -> None:
    artifacts = {
        source_archive.name: source_archive,
        runtime_lock.name: runtime_lock,
    }
    if mode not in {"online", "offline"}:
        raise ValueError("mode must be online or offline")
    if mode == "offline" and (bundle is None or trusted_root is None):
        raise ValueError("offline verification requires both an attestation bundle and trusted root")
    if mode == "online" and (bundle is not None or trusted_root is not None):
        raise ValueError("online verification must obtain attestations and roots from GitHub/Sigstore")

    gh_version = _gh_cli_version()
    gh_path = shutil.which("gh")
    if gh_path is None:
        raise ValueError("GitHub CLI executable cannot be resolved for evidence hashing")
    gh_binary = Path(gh_path).resolve(strict=True)
    gh_binary_sha256 = _sha256(gh_binary)
    policy_sha256 = _sha256(Path(__file__).resolve(strict=True))
    verification_outputs: dict[str, list[dict[str, Any]]] = {}
    for name, artifact in artifacts.items():
        verification = _run_verification(artifact, bundle, trusted_root, source_commit)
        validate_verification_json(verification, artifacts, source_commit)
        verification_outputs[name] = verification

    verified_at = datetime.now(timezone.utc).isoformat()
    report: dict[str, Any] = {
        "verification_status": "verified_online" if mode == "online" else "verified_offline_historical",
        "verification_mode": mode,
        "report_schema": "rava.attestation-verification-report/v2",
        "policy": {"id": POLICY_ID, "version": POLICY_VERSION, "sha256": policy_sha256},
        "verifier": {
            "name": "GitHub CLI gh attestation verify",
            "version": gh_version,
            "expected_version": EXPECTED_GH_CLI_VERSION,
            "binary_sha256": gh_binary_sha256,
        },
        "repository": REPOSITORY,
        "repository_id": REPOSITORY_ID,
        "source_commit": source_commit,
        "source_ref": SOURCE_REF,
        "workflow": WORKFLOW_PATH,
        "workflow_trigger": TRIGGER,
        "verified_at_utc": verified_at,
        "verification_evidence": [
            item
            for name, output in verification_outputs.items()
            for item in _verification_evidence(output, name)
        ],
        "attestation_eligibility": "online_current" if mode == "online" else "historical_offline_only",
        "promotion_authorized": False,
        "artifacts": {name: {"sha256": _sha256(path)} for name, path in artifacts.items()},
    }
    if trusted_root is not None:
        report["trusted_root"] = _trusted_root_metadata(trusted_root)
        report["offline_trust_limitation"] = (
            "This is cryptographic verification against the recorded Trusted Root "
            "snapshot only. The TrustedRoot payload does not contain authenticated TUF "
            "repository freshness metadata or a fetch timestamp, so offline mode cannot "
            "prove the snapshot is current, detect later revocations, or detect repository "
            "rename/reassignment. This historical snapshot status is never equivalent to "
            "online verified."
        )
    report["report_trust"] = (
        "This report is a CI verification record, not an independently attested subject "
        "and not a manifest promotion authorization."
    )
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-archive", required=True, type=Path)
    parser.add_argument("--runtime-lock", required=True, type=Path)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--mode", choices=("online", "offline"), required=True)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--trusted-root", type=Path)
    args = parser.parse_args()
    try:
        verify_artifacts(
            args.source_archive, args.runtime_lock, args.source_commit,
            args.mode, args.report, args.bundle, args.trusted_root,
        )
    except (OSError, ValueError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print(f"attestation policy verification failed: {exc}", file=sys.stderr)
        return 1
    print(f"attestation policy verified ({args.mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
