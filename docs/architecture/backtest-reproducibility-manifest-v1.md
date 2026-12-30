# Backtest Reproducibility Manifest v1 — Design Contract

**Status:** Proposed design; not an implementation or production guarantee.  
**Applies to:** Strategy Specification v1, Backtest Engine v1, Backtest CLI v1, and Backend MVP.  
**Parent baseline:** PR #18 head `a2419ed9996c3bedeea73c0bbe586df61abbb772`.

## 1. Purpose

Every backtest must carry an immutable record of the exact strategy, historical data, engine artifact, runtime dependencies, and execution assumptions that produced its report. A strategy ID, dataset name, or report timestamp alone is not sufficient to reproduce a run.

The manifest is evidence about the run inputs and execution environment. It is not a profitability certificate and must never claim reproducibility when required artifacts are missing.

## 2. Design principles

1. **Snapshot, do not reference mutable state.** Persist the exact validated Strategy Specification document used by the run and the exact normalized historical-bar snapshot (or a durable immutable artifact reference). A foreign key to a strategy row or a mutable dataset name is not enough.
2. **Separate identity from provenance.** Content digests identify bytes or canonical content; source/provider labels describe where the data came from and are not substitutes for digests.
3. **Keep raw and canonical hashes distinct.** Preserve the source-file/request-body SHA-256 when available, and separately hash normalized bars using a versioned canonicalization contract.
4. **Pin executable code and dependencies.** Record the source commit and engine tree/build digest, plus the dependency-lock digest and runtime identity. A branch name or floating package requirement is not a pin.
5. **Record every behavior-affecting input.** No broker contract, cost, timezone, session, split, warm-up, or point-size assumption may be silently inferred.
6. **Fail closed on incomplete evidence.** Missing input snapshots or engine identity must lower replayability status; never fabricate values.
7. **Keep manifests append-only.** A completed run's manifest and snapshots are immutable. Corrections create a new run linked to the prior run; they do not rewrite its history.
8. **Do not store secrets.** Exclude credentials, API keys, account passwords, private tokens, and raw authorization headers.

## 3. Manifest envelope

The proposed top-level shape is:

```json
{
  "manifest_version": "1.0.0",
  "run_id": "server-generated-uuid",
  "created_at": "2026-12-29T00:00:00Z",
  "execution_state": "running",
  "strategy": {},
  "dataset": {},
  "engine": {},
  "runtime": {},
  "execution": {},
  "validation": {},
  "artifacts": {},
  "reproducibility": {
    "status": "incomplete",
    "verification_status": "not_verified",
    "input_sha256": "..."
  }
}
```

The manifest is created before engine execution, then finalized once the engine outcome and result digest are known. `execution_state` transitions once from `running` to `succeeded` or `failed`. The input identity sections never change. `reproducibility.input_sha256` fingerprints the behavior-affecting strategy, normalized bars, engine, runtime, effective execution inputs, and validator versions; it excludes run ID, creation time, and source-file formatting. The final manifest digest includes the finalized lifecycle/result data but omits its own digest field.

### 3.1 Strategy snapshot

Required fields:

- `strategy_record_id`: nullable backend record identifier, for traceability only.
- `strategy_id`, `strategy_name`, `strategy_version`: copied from the validated specification.
- `schema_version`: Strategy Specification schema version.
- `validator_version`: exact validator contract/version.
- `canonicalization_version`: canonical JSON rules used for the digest.
- `specification_sha256`: SHA-256 of the canonical validated specification.
- `snapshot_ref`: immutable stored snapshot identifier.

The exact specification snapshot must be retained with the run. The identity tuple and digest do not replace the snapshot.

### 3.2 Dataset snapshot and provenance

Required fields:

- `dataset_id`: immutable identifier generated for this exact snapshot.
- `source_kind`: one of `uploaded_file`, `api_payload`, `connector_capture`, or `unknown`.
- `provider`, `source_name`, `source_revision`: nullable source metadata; do not infer.
- `source_artifact_sha256`: hash of original file/request bytes when those bytes are available.
- `canonical_bars_sha256`: hash of normalized bars using the declared canonicalization version.
- `snapshot_ref`: immutable retained data snapshot identifier.
- `symbol`, `timeframe`, `bar_count`.
- `first_timestamp_utc`, `last_timestamp_utc`.
- `timestamp_policy`: timezone-aware UTC normalization contract.
- `bar_order_policy`: chronological oldest-to-newest.
- `closed_bar_policy`: completed bars only; record the exact validator policy/version.
- `price_basis`: explicit strategy/data price basis; never infer bid/ask from OHLC.
- `calendar_timezone` and `session_calendar_id`: nullable when not configured.

The canonical bars digest must cover, in stable order, every behavior-relevant field: symbol, timeframe, UTC timestamp, open, high, low, close, volume, and closed status. It must not cover incidental CSV formatting, line endings, or column order. The raw source hash, when available, covers the exact original bytes and therefore changes with formatting.

### 3.3 Engine identity

Required fields:

- `engine_name`: `rava-backtest-engine`.
- `engine_version`: explicit semantic engine contract version, initially `1.0.0`.
- `engine_source_commit`: full immutable Git commit SHA.
- `engine_tree_sha256`: digest of the exact engine source tree used to build/run.
- `application_build_digest`: immutable build/artifact digest when available; otherwise null.
- `adapter_version`: Backend/CLI adapter version that assembled inputs and invoked the engine.

A Git branch, tag without resolved SHA, or PR number is not an engine identity.

Verification must not accept a dictionary that merely repeats these manifest
fields, nor accept a resolver-supplied commit string as proof. Engine evidence
must include the canonical repository identity, Git object format, raw commit
object, complete reachable tree and blob objects, and a raw path-to-bytes map.
The verifier independently computes Git object IDs using Git's object framing,
parses the commit's root tree, walks every reachable tree, and checks each blob
against its object ID. File modes are retained; symlink blobs are verified as
raw link-target bytes without following them. Unresolved gitlinks/submodules,
Git LFS pointer objects without their payloads, incomplete trees, and
unsupported object formats remain unverifiable.

The legacy `engine_tree_sha256` remains a separate path/content digest; it is
not a Git Tree Object ID. An optional `engine_git_tree_oid` records the root
Git tree object ID independently. Raw build bytes remain mandatory whenever
`application_build_digest` is pinned. Evidence mappings are defensively
snapshotted and bounded before verification; no engine code is executed.

Content-addressed Git integrity is not publisher authenticity. The caller must
supply an explicit trusted-repository allowlist to the verification boundary;
the resolver that retrieves artifacts cannot approve its own source. A valid
commit/tree hash alone does not prove who published it. SHA-1 repositories are
accepted for compatibility with existing GitHub repositories, but SHA-1 has
weaker collision resistance than SHA-256; high-assurance deployments should
add authenticated source attestations and plan an object-format migration
where supported. Until that external allowlist and every other required
artifact (including a fully resolved dependency lock) are verified, the
manifest remains `incomplete`, never `replayable`.

### 3.4 Runtime identity

Required fields:

- `python_version`.
- `implementation` (for example CPython).
- `platform_system`, `platform_release`, `machine_architecture`.
- `dependency_lock_sha256`: digest of a committed, fully resolved dependency lock artifact.
- `dependency_lock_ref`: immutable lock artifact reference.
- `container_image_digest`: nullable until execution uses a pinned container image.
- `locale` and `timezone`: explicit runtime values where they can affect parsing or behavior.
- `randomness_policy`: `not_used` for the current deterministic engine; if a future engine uses randomness, record algorithm and seed.

The repository currently declares a development dependency range in `requirements-dev.txt`, not a fully resolved lock. Until a lock artifact exists, record the digest as null and classify the environment as unpinned.

### 3.5 Execution assumptions

Persist the exact effective values consumed by the engine:

- `initial_balance`.
- `account_currency`: nullable unless explicitly supplied; never assume USD.
- `point_size`.
- Complete cost model: spread, symmetric and/or directional slippage, commission per side, price-value conversion per unit per lot, minimum lot, lot step, maximum lot.
- Effective strategy risk sizing configuration and effective maximum lot.
- `price_basis`.
- `trade_start_time` when present.
- `split_timestamp` and exact IS/OOS split policy when present.
- `warmup_policy` and the number/range of bars used as pre-trade context.
- `session_timezone`, session calendar and session filters when supported; otherwise record that none were configured.
- Engine behavior contract identifiers for next-bar execution, stop-first OHLC ambiguity, partial-exit rounding, and end-of-data liquidation.

Store the full normalized cost model, not only a display summary. The effective values must be captured after adapter defaults and overrides have been resolved.

### 3.6 Validation evidence

Record:

- Strategy validator outcome and validator version.
- Historical data validator outcome and validator version.
- Bar count and timestamp boundaries after validation.
- Whether all bars were closed.
- Warnings as structured, non-sensitive codes.
- Validation timestamp and validator build/source identity when available.

Do not place arbitrary exception text, secrets, raw request bodies, or credentials in validation evidence.

### 3.7 Artifacts and result identity

Record immutable references and digests for:

- Strategy snapshot.
- Historical data snapshot.
- Manifest itself (computed with its digest field omitted).
- Final report/result payload.
- Optional diagnostic logs, only after sensitive-data scrubbing.

The final result digest is calculated over the canonical serialized report payload. A changed report digest means the outputs are not byte-identical under the declared canonicalization contract.

## 4. Canonicalization and digest contract

Use SHA-256 for all content digests. Define and version one canonical JSON serialization contract before implementing hashes. The recommended contract is RFC 8785 JSON Canonicalization Scheme (JCS), UTF-8 encoded, with non-finite numbers rejected before serialization.

Requirements:

- Object key order must not affect the digest.
- Whitespace and JSON object formatting must not affect canonical-content digests.
- Array order must be preserved.
- Numeric values must be finite; NaN and Infinity are invalid.
- UTC timestamp normalization must be explicit and versioned.
- Hash field names must identify the content being hashed; never use an ambiguous generic `hash`.
- The manifest's own digest is calculated with `artifacts.manifest_sha256` omitted.
- Add published test vectors for equivalent JSON objects, reordered keys, changed bar values, changed timestamps, changed cost values, and non-finite number rejection.

Do not silently use Python's default `json.dumps` output as a cross-language canonicalization standard. The current implementation pins `rfc8785==0.1.4` and identifies its contract as `rfc8785-jcs-v1`. PyPI describes this as a pure-Python, no-dependency RFC 8785 implementation under Apache-2.0; the published 0.1.4 release has no PyPI provenance attestation, so the exact source/release still requires independent review before production reliance. Test it against published vectors and keep the version pinned.

## 5. Reproducibility classification

Use an explicit status, not a boolean:

- `incomplete`: one or more required snapshots, engine identity, effective assumptions, or dependency identity are missing or unverified.
- `replayable`: structural checks pass and an explicit artifact-verification boundary has verified every required snapshot, dependency lock, and engine identity against retained content.
- `repeatability_verified`: a second isolated run using the same manifest inputs and pinned artifacts produced the same canonical result digest.

A manifest is not `replayable` merely because its reference fields are non-empty or its digests are syntactically valid. Structural validation checks effective inputs and digest shape without I/O. A separate resolver must then retrieve the strategy snapshot, normalized dataset, dependency lock, and immutable engine identity; each retrieved value must match the manifest digest or identity. For the engine, identity must be independently derived from raw artifact evidence, not echoed from the manifest. Missing, malformed, mismatched, or unavailable evidence remains `incomplete`.

The verification boundary returns one safe outcome per artifact: `verified`, `missing`, `digest_mismatch`, or `unverifiable`. Resolver exceptions and malformed outputs fail closed and must not expose storage paths, credentials, or raw exception text. Only `verified` for every required artifact may be passed back to the pure classifier as evidence for `replayable`.

Do not use `repeatability_verified` merely because the first run succeeded. Record each replay attempt as a separate immutable verification event with its own timestamp, runtime identity, and result digest. If the second run differs, record `mismatch` and preserve both results.

For the current Backend MVP, a run must remain `incomplete` until the exact engine artifact and fully resolved dependency lock can be identified, even if its input snapshots are retained.

## 6. Lifecycle and persistence

Recommended lifecycle:

1. Validate the request and resolve the exact strategy snapshot.
2. Normalize and validate the completed bars.
3. Persist immutable strategy and dataset snapshots.
4. Build and persist the initial manifest with status `incomplete` / execution state `running`.
5. Execute the engine using only the persisted snapshots and recorded effective assumptions.
6. Persist the report/result and its digest; set execution state to `succeeded` or `failed`.
7. Finalize the manifest digest and replayability classification.
8. Never mutate the completed run's input sections or snapshots.

A failed execution still retains its input manifest and failure classification. Public error responses must remain generic; internal diagnostics must not be embedded in the manifest unless scrubbed and access-controlled.

### Backend MVP integration

The current Backend stores submitted bars in `backtests.request_json`, but the exact strategy document is resolved from a strategy record and is not copied into the backtest request snapshot. The next implementation must persist the exact validated strategy document alongside the bars before engine execution. This avoids relying on later strategy-row behavior.

Recommended additive persistence fields (names are proposals):

- `manifest_json` — immutable manifest envelope.
- `strategy_snapshot_json` — exact validated Strategy Specification used.
- `dataset_snapshot_json` or `dataset_snapshot_ref` — exact normalized bars or immutable blob reference.
- `result_sha256` — canonical report digest.

For SQLite MVP, storing the normalized bars and strategy snapshot in the existing request record may be an acceptable transitional approach if the storage format is explicit, size-bounded, and immutable. A later migration can split snapshots into dedicated tables without changing manifest semantics.

### CLI integration

The CLI should hash original CSV bytes before parsing, then compute a separate canonical digest of normalized bars. It should record the exact strategy file content digest, normalized strategy digest, costs file content digest, normalized cost-model values, and resolved engine/runtime identity. It must not claim replayability if the required engine artifact or dependency lock cannot be pinned.

## 7. Proposed interfaces

The first implementation should keep manifest construction pure and independently testable.

Proposed module: `strategy-spec/reproducibility_manifest.py`

- `build_manifest(...)` — accepts immutable strategy snapshot, normalized bars metadata, effective execution inputs, engine identity, runtime identity, and artifact references; returns a validated manifest dictionary.
- `canonical_json_bytes(value, *, version)` — returns canonical UTF-8 bytes or raises a specific canonicalization error.
- `sha256_digest(data: bytes) -> str` — returns lowercase hex SHA-256.
- `classify_reproducibility(manifest, *, artifact_verification_status=None) -> str` — remains deterministic and I/O-free; without explicit `verified` evidence it returns `incomplete`, even for non-empty references. Repeatability verification is a separate later operation.
- `finalize_manifest(manifest, *, execution_state, result_digest)` — returns a new finalized manifest; it must not mutate the input object.

Proposed verification module: `strategy-spec/reproducibility_verification.py`.

- `ArtifactResolver` — explicit adapter boundary for retrieving retained strategy, dataset, lock, and engine evidence; implementations own external I/O.
- `verify_manifest_artifacts(manifest, resolver) -> ArtifactVerificationResult` — verifies content and digests, returns safe deterministic statuses, and never mutates the manifest.

The Backend/CLI integration should construct the manifest from exact snapshots and effective engine arguments, then invoke the resolver boundary before claiming `replayable`. The pure manifest module and the engine itself must not gain database, filesystem, API, or environment-discovery responsibilities.

## 8. Test matrix

Focused unit tests must cover:

- Same canonical object with different key order produces the same digest.
- Whitespace-only source changes preserve canonical digest but change raw-source digest.
- Any changed strategy field changes the strategy digest.
- Any changed OHLCV value, closed flag, symbol, timeframe, or timestamp changes the dataset digest.
- Reordered bars change the dataset digest and are rejected by existing data validation.
- Non-finite numeric values are rejected before hashing.
- Missing dataset snapshot, strategy snapshot, engine commit, or dependency lock yields `incomplete`.
- Placeholder references without a resolver remain `incomplete`.
- Missing, malformed, mismatched, or resolver-error evidence remains `incomplete` with a safe verification outcome.
- Echo-only engine metadata is rejected; independently derived raw engine-tree evidence is required, with raw build bytes required when a build digest is pinned.
- Complete retained snapshots plus verified matching artifact content and engine identity yield `replayable`.
- A result digest is stable for identical canonical report content.
- A changed result creates a mismatch verification event; the original manifest remains unchanged.
- Split timestamp, warm-up policy, point size, and every cost-model field affect the execution-input digest.
- A failed engine run retains the original input manifest and records a failed execution state without exposing sensitive exception text.
- Strategy symbol/timeframe or price-basis mismatches are rejected before manifest creation.
- Missing any required effective cost-model field keeps the manifest classified as `incomplete`.

Integration tests must prove that the Backend executes from the exact persisted strategy and dataset snapshots, not from mutable external references, and that a GET response returns the same manifest digest as the stored record.

## 9. Security and operational boundaries

- No secrets, authorization headers, account passwords, or broker credentials in manifests or snapshots.
- Dataset and strategy snapshots must be access-controlled if the API later becomes multi-user.
- Do not expose filesystem paths or internal storage URIs in public API responses; use opaque artifact IDs.
- Hashes provide integrity identifiers, not authenticity. Signing and trusted timestamping are separate future controls.
- Do not introduce KMS/HSM, production object storage, provider ingestion, MT5 connectivity, or order execution in this v1 contract.
- Preserve current broker-independent, no-order-execution behavior.

## 10. Out of scope

- Market-data acquisition and provider selection.
- Broker account discovery or contract-specification inference.
- Strategy optimization or parameter search.
- Distributed job execution.
- Signed attestations, immutable external audit export, and long-term retention policy.
- Bitwise determinism across different CPU architectures or Python implementations.

## 11. Implementation sequence

1. Implement canonicalization and digest primitives with fixed test vectors.
2. Implement pure manifest construction and classification.
3. Add exact strategy/data snapshots and manifest persistence to the Backend.
4. Add CLI provenance capture for source bytes and normalized inputs.
5. Add replay-verification events and compare canonical result digests.
6. Add runtime/dependency lock generation and CI validation of the lock digest.

Each step is independently testable. No step may claim `repeatability_verified` before the replay comparison exists.
