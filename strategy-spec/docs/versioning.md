# Strategy Specification Versioning

- `schema_version` identifies the format contract and follows semantic versioning.
- A patch release fixes clarifications or validation defects without changing meaning.
- A minor release adds backward-compatible optional capabilities.
- A major release may change semantics or remove fields and requires migration.
- `identity.version` is the user's strategy revision, independent of the schema version.
- Every backtest and signal must record the exact schema version and strategy revision.
- Migrations must be deterministic, testable and preserve the original source document.
- Unknown fields are rejected in v1; extensions require a versioned schema change.
