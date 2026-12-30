"""Validation helpers for Rava Trading Lab Strategy Specification v1."""
from __future__ import annotations

STRATEGY_VALIDATOR_VERSION = "1.0.0"

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parent
SCHEMA_PATH = ROOT / "schema" / "strategy.schema.json"


def _walk(value: Any):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def validate_strategy(strategy: dict[str, Any]) -> list[str]:
    """Return all schema and cross-field semantic errors; empty means valid."""
    with SCHEMA_PATH.open(encoding="utf-8") as schema_file:
        schema = json.load(schema_file)

    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [
        f"{'/'.join(map(str, error.absolute_path)) or '$'}: {error.message}"
        for error in validator.iter_errors(strategy)
    ]
    if errors:
        return sorted(errors)

    indicators = strategy.get("indicators", [])
    indicator_ids = [item["id"] for item in indicators]
    if len(indicator_ids) != len(set(indicator_ids)):
        errors.append("indicator ids must be unique")

    for indicator in indicators:
        if indicator["type"] == "macd":
            params = indicator["parameters"]
            if params["fast_period"] >= params["slow_period"]:
                errors.append(
                    f"indicator {indicator['id']} requires fast_period < slow_period"
                )

    known_ids = set(indicator_ids)
    for node in _walk(strategy):
        if node.get("type") == "indicator":
            indicator_id = node.get("indicator_id")
            if indicator_id not in known_ids:
                errors.append(f"unknown indicator reference: {indicator_id}")
        if node.get("method") == "atr_multiple" and node.get("indicator_id") not in known_ids:
            errors.append(f"unknown indicator reference in stop_loss: {node.get('indicator_id')}")

    stages = strategy.get("partial_exits", [])
    if len(stages) == 4:
        stage_numbers = [item["stage"] for item in stages]
        if stage_numbers != [1, 2, 3, 4]:
            errors.append("partial exit stages must be ordered exactly 1, 2, 3, 4")

        total = sum(item["close_percent"] for item in stages)
        if abs(total - 100.0) > 1e-9:
            errors.append(f"partial exit close_percent values must sum to 100 (got {total:g})")

        units = {item["target"]["unit"] for item in stages}
        if len(units) != 1:
            errors.append("all partial exit targets must use the same unit")
        else:
            targets = [item["target"]["value"] for item in stages]
            if any(right <= left for left, right in zip(targets, targets[1:])):
                errors.append("partial exit targets must be strictly increasing")

    risk = strategy.get("risk", {})
    if risk.get("sizing_method") == "fixed_lot" and "fixed_lot" not in risk:
        errors.append("fixed_lot is required when sizing_method is fixed_lot")

    return sorted(errors)


def load_strategy(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as source:
        return json.load(source)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Validate a Rava Trading Lab strategy JSON file.")
    parser.add_argument("strategy", help="Path to strategy JSON")
    args = parser.parse_args()
    validation_errors = validate_strategy(load_strategy(args.strategy))
    if validation_errors:
        print("INVALID")
        for error in validation_errors:
            print(f"- {error}")
        raise SystemExit(1)
    print("VALID: Strategy Specification 1.0.0")
