# Backend Reproducibility Integration v1

## Scope and release gate

This integration binds each API backtest to server-owned strategy and normalized-dataset snapshots. It does not add broker connectivity, live trading, KMS/HSM, production artifact storage, or a fake engine resolver. A run remains `incomplete` unless the existing verifier later receives independently sourced engine and dependency evidence.

## Architecture plan

The API remains the orchestration boundary. It resolves and validates the current strategy once, copies the exact validated specification, normalizes completed bars once, and builds a running manifest before execution. The repository stores the request for compatibility, plus the strategy snapshot, normalized dataset snapshot, run UUID, and running manifest in one SQLite insert transaction.

The engine is invoked only with strategy, dataset, and effective execution snapshots reloaded from SQLite after insertion. The source strategy row and caller-owned request objects are not execution inputs after the snapshot boundary. The report is canonicalized server-side to calculate `result_sha256`; the manifest is finalized exactly once with either `succeeded` and a result digest or `failed` and a null result digest. Finalization is conditional on `status='running'`, preventing retries from overwriting terminal state. GET returns the persisted manifest and digest without rebuilding or performing external verification, while recomputing stored snapshot/manifest bindings and failing closed on corruption.

The schema change is additive and idempotent. Existing legacy rows remain readable with null provenance and are never upgraded by fabricating snapshots. Snapshot references are opaque logical identifiers, not paths or URLs. The manifest adapter records explicit MVP defaults for fields not exposed by the current request model, while engine source/tree and dependency-lock identity remain unknown rather than guessed. SQLite remains a trusted storage boundary; read-time canonical checks detect accidental or unsynchronized snapshot/manifest edits, but do not replace filesystem permissions and deployment access control.

## Manifest lifecycle

1. Validate the request and resolve the strategy record.
2. Enforce the existing request and bar limits.
3. Normalize UTC timestamps and completed OHLCV bars.
4. Build a server-owned running manifest with `incomplete` reproducibility status.
5. Persist request, snapshots, and running manifest atomically.
6. Reload snapshots from SQLite and execute only those values.
7. Persist the report and canonical result digest, or a sanitized failure category.
8. Finalize the manifest once and expose the exact stored manifest through POST/GET.

`replayable` is never claimed by first-run success. The current backend has no trusted engine artifact or fully resolved dependency-lock resolver, so integrated runs intentionally remain `incomplete`.

## Threat model

| Boundary | Threat | Control |
|---|---|---|
| HTTP client → Pydantic | Client submits provenance or digest assertions | Unknown fields are rejected; all manifest digests are server-computed |
| Source strategy row → execution | Later row mutation changes a historical run | Exact strategy JSON is copied before execution and engine reads the persisted snapshot |
| Request bars → execution | Timestamp aliases or mutation alter provenance | Bars are validated, UTC-normalized, canonicalized, persisted, then reloaded |
| SQLite → finalization | Retry or concurrent completion overwrites result | Finalization updates only `status='running'` and checks affected rows |
| Resolver → verifier | Echo-only/fake engine identity | Existing typed raw-artifact verifier rejects metadata-only evidence; no backend fake resolver is installed |
| Exception → API/log/database | Secrets, paths, or attacker text leak | Stable public errors and bounded categories; unexpected errors use generic response and no raw persistence |
| Oversized request → parser/engine | Memory or engine abuse | Existing streaming request-size middleware and bar-count limit remain in place |
| Legacy database → API | Fabricated provenance | Legacy rows expose null manifest provenance rather than claiming reproducibility |

## Deferred capabilities and risks

A future release must provide an allow-listed trusted engine artifact source, complete tree evidence, a committed fully resolved dependency lock, access control for sensitive snapshots, database backup/integrity operations, request timeouts/concurrency limits, and replay verification events. SQLite is retained for the MVP; large snapshots may later move behind an immutable storage adapter without changing manifest semantics.
