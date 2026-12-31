from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SECURITY_CRITICAL_WORKFLOWS = (
    ".github/workflows/strategy-spec.yml",
    ".github/workflows/dependency-lock.yml",
    ".github/workflows/build-provenance.yml",
)


def test_security_critical_workflows_pin_every_action_to_a_full_commit_sha() -> None:
    for relative_path in SECURITY_CRITICAL_WORKFLOWS:
        path = ROOT / relative_path
        references = [
            line.split("uses:", 1)[1].split("#", 1)[0].strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if "uses:" in line
        ]
        assert references, f"{relative_path} must declare its external actions"
        for reference in references:
            assert re.fullmatch(
                r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}",
                reference,
            ), f"{relative_path} uses a mutable or malformed action reference: {reference}"
