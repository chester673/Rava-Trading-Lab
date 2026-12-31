from __future__ import annotations

import json

import pytest

from backend.app.repository import Repository
from tests.backend.test_api import bars, client, costs, strategy_payload


def test_embedded_manifest_digest_must_match_database_digest(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post(
        "/api/v1/backtests",
        json={
            "strategy_id": strategy["id"],
            "bars": bars(),
            "cost_model": costs(),
            "initial_balance": 10000,
        },
    )
    assert response.status_code == 201
    backtest_id = response.json()["id"]

    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        row = connection.execute(
            "SELECT manifest_json, manifest_sha256 FROM backtests WHERE id = ?",
            (backtest_id,),
        ).fetchone()
        manifest = json.loads(row["manifest_json"])
        stored_digest = row["manifest_sha256"]
        assert manifest["artifacts"]["manifest_sha256"] == stored_digest

        # Tamper only with the digest embedded in the JSON manifest. The
        # canonical payload (which excludes this self-referential field) and
        # the independently stored database digest remain unchanged.
        manifest["artifacts"]["manifest_sha256"] = "0" * 64
        connection.execute(
            "UPDATE backtests SET manifest_json = ? WHERE id = ?",
            (json.dumps(manifest, separators=(",", ":")), backtest_id),
        )

    with pytest.raises(ValueError, match="stored backtest provenance is malformed"):
        repository.get_backtest(backtest_id)
