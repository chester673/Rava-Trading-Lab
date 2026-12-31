from __future__ import annotations

import hashlib
import os
import subprocess

import pytest

from backend.app.engine_artifact_resolver import (
    EngineArtifactResolverError,
    LocalBareGitArtifactResolver,
)
from reproducibility_verification import engine_tree_sha256, verify_manifest_artifacts


REPOSITORY_IDENTITY = "https://github.com/chester673/Rava-Trading-Lab"


def _git(repo, *args, input_bytes=None, env=None):
    command = ["git", f"--git-dir={repo}", *args]
    merged_env = os.environ.copy()
    merged_env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    })
    if env:
        merged_env.update(env)
    result = subprocess.run(
        command,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=merged_env,
        check=True,
        timeout=10,
    )
    return result.stdout.decode("ascii").strip()


def _bare_repository(tmp_path, object_format="sha1"):
    repo = tmp_path / "trusted-engine.git"
    subprocess.run(
        ["git", "init", "--bare", f"--object-format={object_format}", str(repo)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=10,
    )
    blob_oid = _git(repo, "hash-object", "-w", "--stdin", input_bytes=b"safe engine source\n")
    tree_input = f"100644 blob {blob_oid}\tREADME.md\n".encode("ascii")
    tree_oid = _git(repo, "mktree", input_bytes=tree_input)
    commit_oid = _git(
        repo,
        "commit-tree",
        tree_oid,
        "-m",
        "test engine commit",
        env={
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "GIT_AUTHOR_DATE": "2026-12-30T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-12-30T00:00:00Z",
        },
    )
    return repo, commit_oid, tree_oid


def test_resolver_returns_raw_verifiable_commit_tree_and_blob_evidence(tmp_path):
    repo, commit_oid, tree_oid = _bare_repository(tmp_path)
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)

    evidence = resolver.resolve_engine_artifact(commit_oid)

    assert evidence.source_commit == commit_oid
    assert evidence.repository_identity == REPOSITORY_IDENTITY
    assert evidence.object_format == "sha1"
    assert dict(evidence.tree_files) == {"README.md": b"safe engine source\n"}
    assert tree_oid in evidence.git_objects
    assert commit_oid in evidence.git_objects



def test_resolver_supports_sha256_git_object_format(tmp_path):
    repo, commit_oid, tree_oid = _bare_repository(tmp_path, object_format="sha256")
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)

    evidence = resolver.resolve_engine_artifact(commit_oid)

    assert len(commit_oid) == 64
    assert evidence.object_format == "sha256"
    assert dict(evidence.tree_files) == {"README.md": b"safe engine source\n"}
    assert tree_oid in evidence.git_objects

def test_engine_resolver_evidence_passes_manifest_engine_identity_check(tmp_path):
    repo, commit_oid, tree_oid = _bare_repository(tmp_path)
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)
    evidence = resolver.resolve_engine_artifact(commit_oid)

    class CompositeResolver:
        def resolve_strategy_snapshot(self, reference):
            return None

        def resolve_dataset_snapshot(self, reference):
            return None

        def resolve_dependency_lock(self, reference):
            return None

        def resolve_engine_artifact(self, source_commit):
            return resolver.resolve_engine_artifact(source_commit)

    manifest = {
        "strategy": {"snapshot_ref": "unused", "specification_sha256": "0" * 64},
        "dataset": {"snapshot_ref": "unused", "canonical_bars_sha256": "0" * 64},
        "runtime": {"dependency_lock_ref": "unused", "dependency_lock_sha256": "0" * 64},
        "engine": {
            "engine_source_commit": commit_oid,
            "engine_tree_sha256": engine_tree_sha256(dict(evidence.tree_files)),
            "engine_repository_identity": REPOSITORY_IDENTITY,
            "engine_git_tree_oid": tree_oid,
            "application_build_digest": None,
        },
        "execution": {},
        "validation": {},
    }

    result = verify_manifest_artifacts(
        manifest,
        CompositeResolver(),
        trusted_engine_repositories={REPOSITORY_IDENTITY},
    )

    assert dict(result.checks)["engine_identity"] == "verified"
    assert result.classification == "incomplete"


def test_resolver_rejects_malformed_or_noncanonical_commit_ids(tmp_path):
    repo, _, _ = _bare_repository(tmp_path)
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)

    for value in ("", "A" * 40, "0" * 39, "0" * 41, "../HEAD", "0" * 64 + "/x"):
        with pytest.raises(EngineArtifactResolverError):
            resolver.resolve_engine_artifact(value)


def test_resolver_rejects_missing_commit_object(tmp_path):
    repo, _, _ = _bare_repository(tmp_path)
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)

    with pytest.raises(EngineArtifactResolverError, match="missing"):
        resolver.resolve_engine_artifact("0" * 40)


def test_resolver_rejects_object_alternates(tmp_path):
    repo, commit_oid, _ = _bare_repository(tmp_path)
    alternates = repo / "objects" / "info" / "alternates"
    alternates.write_text("/tmp/untrusted-object-store\n", encoding="utf-8")
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)

    with pytest.raises(EngineArtifactResolverError, match="alternates"):
        resolver.resolve_engine_artifact(commit_oid)


def test_resolver_rejects_symlinked_repository_root(tmp_path):
    repo, commit_oid, _ = _bare_repository(tmp_path)
    linked = tmp_path / "linked-engine.git"
    linked.symlink_to(repo, target_is_directory=True)
    resolver = LocalBareGitArtifactResolver(linked, repository_identity=REPOSITORY_IDENTITY)

    with pytest.raises(EngineArtifactResolverError, match="real directory"):
        resolver.resolve_engine_artifact(commit_oid)


def test_resolver_rejects_symlinks_inside_git_object_store(tmp_path):
    repo, commit_oid, _ = _bare_repository(tmp_path)
    outside = tmp_path / "outside-object"
    outside.write_bytes(b"not an object")
    link = repo / "objects" / "info" / "outside"
    link.symlink_to(outside)
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)

    with pytest.raises(EngineArtifactResolverError, match="symlinks"):
        resolver.resolve_engine_artifact(commit_oid)



def test_resolver_rejects_symlinked_reachable_loose_object(tmp_path):
    repo, commit_oid, _ = _bare_repository(tmp_path)
    loose_object = repo / "objects" / commit_oid[:2] / commit_oid[2:]
    outside = tmp_path / "outside-commit-object"
    outside.write_bytes(loose_object.read_bytes())
    loose_object.unlink()
    loose_object.symlink_to(outside)
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)

    with pytest.raises(EngineArtifactResolverError, match="symlinked loose Git object"):
        resolver.resolve_engine_artifact(commit_oid)

def test_resolver_rejects_symlinked_objects_directory(tmp_path):
    repo, commit_oid, _ = _bare_repository(tmp_path)
    real_objects = tmp_path / "real-objects"
    (repo / "objects").rename(real_objects)
    (repo / "objects").symlink_to(real_objects, target_is_directory=True)
    resolver = LocalBareGitArtifactResolver(repo, repository_identity=REPOSITORY_IDENTITY)

    with pytest.raises(EngineArtifactResolverError, match="safe bare Git object store"):
        resolver.resolve_engine_artifact(commit_oid)
