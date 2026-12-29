"""Command-line runner for reproducible Strategy Specification v1 backtests."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from backtest_costs import BacktestCostModel
from backtest_engine import BacktestEngineError, run_backtest
from validate import load_strategy, validate_strategy
from validation import run_out_of_sample_validation

CSV_FIELDS = {
    "symbol", "timeframe", "timestamp", "open", "high", "low",
    "close", "volume", "is_closed",
}
COST_FIELDS = {
    "spread_price", "slippage_price_per_side", "commission_per_lot_per_side",
    "price_value_per_unit_per_lot", "minimum_lot", "lot_step", "maximum_lot",
    "buy_slippage_price_per_side", "sell_slippage_price_per_side",
}


def load_bars_csv(path: str | Path) -> list[dict[str, Any]]:
    """Load strict completed OHLCV rows without inferring missing metadata."""
    bars: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        missing = sorted(CSV_FIELDS - set(reader.fieldnames or []))
        if missing:
            raise ValueError("historical CSV is missing required columns: " + ", ".join(missing))
        for line_number, row in enumerate(reader, start=2):
            try:
                closed_text = (row["is_closed"] or "").strip().lower()
                if closed_text not in {"true", "false"}:
                    raise ValueError("is_closed must be true or false")
                bars.append({
                    "symbol": (row["symbol"] or "").strip(),
                    "timeframe": (row["timeframe"] or "").strip(),
                    "timestamp": (row["timestamp"] or "").strip(),
                    "open": float(row["open"]),
                    "high": float(row["high"]),
                    "low": float(row["low"]),
                    "close": float(row["close"]),
                    "volume": float(row["volume"]),
                    "is_closed": closed_text == "true",
                })
            except (TypeError, ValueError) as exc:
                raise ValueError(f"invalid CSV row {line_number}: {exc}") from exc
    return bars


def load_cost_model(path: str | Path) -> BacktestCostModel:
    """Load explicit broker costs; reject unknown keys to catch configuration typos."""
    with Path(path).open("r", encoding="utf-8") as source:
        payload = json.load(source)
    if not isinstance(payload, dict):
        raise ValueError("cost configuration must be a JSON object")
    unknown = sorted(set(payload) - COST_FIELDS)
    if unknown:
        raise ValueError("unknown cost configuration fields: " + ", ".join(unknown))
    required = COST_FIELDS - {"buy_slippage_price_per_side", "sell_slippage_price_per_side"}
    missing = sorted(required - set(payload))
    if missing:
        raise ValueError("cost configuration is missing required fields: " + ", ".join(missing))
    return BacktestCostModel(**payload)


def build_report(strategy, bars, cost_model, *, initial_balance, point_size=None, split_timestamp=None):
    errors = validate_strategy(strategy)
    if errors:
        raise BacktestEngineError("invalid strategy: " + "; ".join(errors))
    if split_timestamp:
        result = run_out_of_sample_validation(
            strategy, bars, split_timestamp=split_timestamp,
            initial_balance=initial_balance, cost_model=cost_model, point_size=point_size,
        )
    else:
        result = asdict(run_backtest(
            strategy, bars, initial_balance=initial_balance,
            cost_model=cost_model, point_size=point_size,
        ))
    return {
        "report_version": "1.0.0",
        "strategy": {
            "id": strategy["identity"]["id"],
            "name": strategy["identity"]["name"],
            "version": strategy["identity"]["version"],
        },
        "market": {
            "symbol": strategy["market"]["symbol"],
            "timeframe": strategy["market"]["timeframe"],
        },
        "dataset": {
            "bar_count": len(bars),
            "first_timestamp": bars[0]["timestamp"] if bars else None,
            "last_timestamp": bars[-1]["timestamp"] if bars else None,
        },
        "assumptions": {
            "initial_balance": initial_balance,
            "point_size": point_size,
            "cost_model": asdict(cost_model),
        },
        "result": result,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a deterministic Rava Trading Lab historical backtest.")
    parser.add_argument("--strategy", required=True, type=Path)
    parser.add_argument("--bars", required=True, type=Path)
    parser.add_argument("--costs", required=True, type=Path)
    parser.add_argument("--initial-balance", required=True, type=float)
    parser.add_argument("--point-size", type=float)
    parser.add_argument("--split-timestamp")
    parser.add_argument("--report", type=Path, help="Write JSON report here; stdout when omitted")
    args = parser.parse_args(argv)
    try:
        strategy = load_strategy(args.strategy)
        bars = load_bars_csv(args.bars)
        costs = load_cost_model(args.costs)
        report = build_report(
            strategy, bars, costs,
            initial_balance=args.initial_balance,
            point_size=args.point_size,
            split_timestamp=args.split_timestamp,
        )
        rendered = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        if args.report:
            with args.report.open("w", encoding="utf-8", newline="\n") as destination:
                destination.write(rendered)
            print(f"Backtest report written: {args.report}")
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        print(f"backtest failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
