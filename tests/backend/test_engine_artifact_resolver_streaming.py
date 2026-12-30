from __future__ import annotations

import base64
import json
import os
import subprocess
import sys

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


def _fixture(tmp_path, response_override=None, shared_blob=False):
    tmp_path.mkdir(parents=True, exist_ok=True)
    repo = tmp_path / "stream-fixture.git"
    subprocess.run(
        ["git", "init", "--bare", "--object-format=sha1", str(repo)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=10,
    )
    blob_data = b"streamed source\n"
    blob_oid = _git(repo, "hash-object", "-w", "--stdin", input_bytes=blob_data).decode().strip()
    if shared_blob:
        tree_input = (
            f"100644 blob {blob_oid}\tengine.py\n"
            f"100644 blob {blob_oid}\tcopy.py\n"
        ).encode("ascii")
    else:
        tree_input = f"100644 blob {blob_oid}\tengine.py\n".encode("ascii")
    tree_oid = _git(repo, "mktree", input_bytes=tree_input).decode().strip()
    commit_oid = _git(repo, "commit-tree", tree_oid, "-m", "stream fixture").decode().strip()

    # An unreachable object must not be enumerated or returned as evidence.
    unrelated_oid = _git(
        repo, "hash-object", "-w", "--stdin", input_bytes=b"unreachable unrelated object\n"
    ).decode().strip()
    records = {}
    for oid in (commit_oid, tree_oid, blob_oid):
        object_type = _git(repo, "cat-file", "-t", oid).decode().strip()
        object_data = _git(repo, "cat-file", object_type, oid)
        records[oid] = {
            "type": object_type,
            "data": base64.b64encode(object_data).decode("ascii"),
        }

    records_path = tmp_path / "git-object-records.json"
    records_path.write_text(json.dumps(records), encoding="utf-8")
    override_path = tmp_path / "git-response-override.bin"
    if response_override is not None:
        override_path.write_bytes(response_override)

    fake_git = tmp_path / "fake-git"
    fake_git.write_text(
        f"#!{sys.executable}\n"
        "import base64, json, sys\n"
        "from pathlib import Path\n"
        f"records = json.loads(Path({str(records_path)!r}).read_text(encoding='utf-8'))\n"
        f"override_path = Path({str(override_path)!r})\n"
        f"has_override = {response_override is not None!r}\n"
        "first = True\n"
        "for request in sys.stdin.buffer:\n"
        "    oid = request.strip().decode('ascii')\n"
        "    if first and has_override:\n"
        "        sys.stdout.buffer.write(override_path.read_bytes())\n"
        "        sys.stdout.buffer.flush()\n"
        "        break\n"
        "    first = False\n"
        "    record = records.get(oid)\n"
        "    if record is None:\n"
        "        response = f'{oid} missing\\n'.encode('ascii')\n"
        "    else:\n"
        "        data = base64.b64decode(record['data'])\n"
        "        response = f\"{oid} {record.get('type')} {len(data)}\\n\".encode('ascii') + data + b'\\n'\n"
        "    sys.stdout.buffer.write(response)\n"
        "    sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    resolver = LocalBareGitArtifactResolver(
        repo,
        repository_identity=REPOSITORY_IDENTITY,
        git_executable=fake_git,
    )
    return resolver, commit_oid, tree_oid, blob_oid, unrelated_oid


def test_stream_parser_accepts_complete_reachable_git_object_closure(tmp_path):
    resolver, commit_oid, tree_oid, blob_oid, unrelated_oid = _fixture(tmp_path)

    evidence = resolver.resolve_engine_artifact(commit_oid)

    assert evidence.source_commit == commit_oid
    assert dict(evidence.tree_files) == {"engine.py": b"streamed source\n"}
    assert set(evidence.git_objects) == {commit_oid, tree_oid, blob_oid}
    assert unrelated_oid not in evidence.git_objects


def test_stream_parser_deduplicates_shared_blob_references(tmp_path):
    resolver, commit_oid, tree_oid, blob_oid, _ = _fixture(tmp_path, shared_blob=True)

    evidence = resolver.resolve_engine_artifact(commit_oid)

    assert set(evidence.git_objects) == {commit_oid, tree_oid, blob_oid}
    assert dict(evidence.tree_files) == {
        "engine.py": b"streamed source\n",
        "copy.py": b"streamed source\n",
    }


def test_stream_parser_rejects_malformed_header(tmp_path):
    resolver, commit_oid, *_ = _fixture(tmp_path, b"not a git batch header\n")

    with pytest.raises(EngineArtifactResolverError, match="malformed or mismatched Git batch response header|malformed Git batch response header"):
        resolver.resolve_engine_artifact(commit_oid)


def test_stream_parser_rejects_truncated_object_content(tmp_path):
    _, commit_oid, *_ = _fixture(tmp_path)
    repo = tmp_path / "stream-fixture.git"
    commit_data = _git(repo, "cat-file", "commit", commit_oid)
    truncated = f"{commit_oid} commit {len(commit_data)}\n".encode("ascii") + commit_data[:-1]
    resolver, _, *_ = _fixture(tmp_path / "truncated", truncated)

    with pytest.raises(EngineArtifactResolverError, match="truncated Git object content"):
        resolver.resolve_engine_artifact(commit_oid)


def test_stream_parser_rejects_invalid_object_delimiter(tmp_path):
    _, commit_oid, *_ = _fixture(tmp_path)
    repo = tmp_path / "stream-fixture.git"
    commit_data = _git(repo, "cat-file", "commit", commit_oid)
    malformed = f"{commit_oid} commit {len(commit_data)}\n".encode("ascii") + commit_data + b"X"
    resolver, _, *_ = _fixture(tmp_path / "delimiter", malformed)

    with pytest.raises(EngineArtifactResolverError, match="malformed Git batch object delimiter"):
        resolver.resolve_engine_artifact(commit_oid)


def test_stream_parser_rejects_oversized_object_before_reading_body(tmp_path):
    _, commit_oid, *_ = _fixture(tmp_path)
    resolver, _, *_ = _fixture(
        tmp_path / "oversized",
        f"{commit_oid} commit 134217729\n".encode("ascii"),
    )

    with pytest.raises(EngineArtifactResolverError, match="exceeds byte limits"):
        resolver.resolve_engine_artifact(commit_oid)


def test_stream_parser_rejects_unrequested_object_identifier(tmp_path):
    resolver, commit_oid, *_ = _fixture(tmp_path)
    repo = tmp_path / "stream-fixture.git"
    commit_data = _git(repo, "cat-file", "commit", commit_oid)
    wrong_oid = "0" * 40
    malformed = f"{wrong_oid} commit {len(commit_data)}\n".encode("ascii") + commit_data + b"\n"
    resolver, _, *_ = _fixture(tmp_path / "wrong-oid", malformed)

    with pytest.raises(EngineArtifactResolverError, match="mismatched Git batch response header"):
        resolver.resolve_engine_artifact(commit_oid)
