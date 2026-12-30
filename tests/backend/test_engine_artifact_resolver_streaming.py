from __future__ import annotations

import os
import shlex
import subprocess

import pytest

from backend.app.engine_artifact_resolver import (
    EngineArtifactResolverError,
    LocalBareGitArtifactResolver,
)

REPOSITORY_IDENTITY = "https://github.com/chester673/Rava-Trading-Lab"


def _git(repo, *args, input_bytes=None, env=None):
    merged_env = os.environ.copy()
    merged_env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-30T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-30T00:00:00Z",
    })
    if env:
        merged_env.update(env)
    result = subprocess.run(
        ["git", f"--git-dir={repo}", *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=merged_env,
        check=True,
        timeout=10,
    )
    return result.stdout


def _fixture(tmp_path, output_override=None):
    repo = tmp_path / "stream-fixture.git"
    subprocess.run(
        ["git", "init", "--bare", "--object-format=sha1", str(repo)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=10,
    )
    blob_oid = _git(repo, "hash-object", "-w", "--stdin", input_bytes=b"streamed source\n").decode().strip()
    tree_oid = _git(
        repo, "mktree",
        input_bytes=f"100644 blob {blob_oid}\tengine.py\n".encode("ascii"),
    ).decode().strip()
    commit_oid = _git(
        repo, "commit-tree", tree_oid, "-m", "stream fixture",
    ).decode().strip()

    if output_override is None:
        output = _git(repo, "cat-file", "--batch-all-objects", "--batch")
    else:
        output = output_override

    output_path = tmp_path / "git-batch-output.bin"
    output_path.write_bytes(output)
    fake_git = tmp_path / "fake-git"
    fake_git.write_text(
        "#!/bin/sh\nexec /bin/cat " + shlex.quote(str(output_path)) + "\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    resolver = LocalBareGitArtifactResolver(
        repo,
        repository_identity=REPOSITORY_IDENTITY,
        git_executable=fake_git,
    )
    return resolver, commit_oid, output


def _first_record_end(output: bytes) -> int:
    header_end = output.index(b"\n")
    _, _, size_text = output[:header_end].split(b" ")
    size = int(size_text)
    return header_end + 1 + size + 1


def test_stream_parser_accepts_complete_git_batch_output(tmp_path):
    resolver, commit_oid, _ = _fixture(tmp_path)

    evidence = resolver.resolve_engine_artifact(commit_oid)

    assert evidence.source_commit == commit_oid
    assert dict(evidence.tree_files) == {"engine.py": b"streamed source\n"}


def test_stream_parser_rejects_malformed_header(tmp_path):
    resolver, commit_oid, _ = _fixture(tmp_path, b"not a git batch header\n")

    with pytest.raises(EngineArtifactResolverError, match="malformed Git batch response header"):
        resolver.resolve_engine_artifact(commit_oid)


def test_stream_parser_rejects_truncated_object_content(tmp_path):
    _, _, valid_output = _fixture(tmp_path)
    truncated_path = tmp_path / "truncated.git-batch"
    truncated_path.write_bytes(valid_output[:-1])
    fake_git = tmp_path / "fake-git-truncated"
    fake_git.write_text(
        "#!/bin/sh\nexec /bin/cat " + shlex.quote(str(truncated_path)) + "\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    resolver = LocalBareGitArtifactResolver(
        tmp_path / "stream-fixture.git",
        repository_identity=REPOSITORY_IDENTITY,
        git_executable=fake_git,
    )
    with pytest.raises(EngineArtifactResolverError, match="truncated Git object content"):
        resolver.resolve_engine_artifact("0" * 40)


def test_stream_parser_rejects_invalid_object_delimiter(tmp_path):
    _, commit_oid, output = _fixture(tmp_path)
    header_end = output.index(b"\n")
    _, _, size_text = output[:header_end].split(b" ")
    delimiter = header_end + 1 + int(size_text)
    malformed = output[:delimiter] + b"X" + output[delimiter + 1:]
    resolver, _, _ = _fixture(tmp_path, malformed)

    with pytest.raises(EngineArtifactResolverError, match="malformed Git batch object delimiter"):
        resolver.resolve_engine_artifact(commit_oid)


def test_stream_parser_rejects_oversized_object_before_reading_body(tmp_path):
    resolver, commit_oid, _ = _fixture(tmp_path, b"a" * 40 + b" blob 134217729\n")

    with pytest.raises(EngineArtifactResolverError, match="exceeds byte limits"):
        resolver.resolve_engine_artifact(commit_oid)


def test_stream_parser_rejects_duplicate_object_identifiers(tmp_path):
    _, commit_oid, output = _fixture(tmp_path)
    first_end = _first_record_end(output)
    first_record = output[:first_end]
    resolver, _, _ = _fixture(tmp_path, first_record + first_record)

    with pytest.raises(EngineArtifactResolverError, match="duplicate Git object"):
        resolver.resolve_engine_artifact(commit_oid)
