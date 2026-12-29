-- RNI immutable rights decision facts, current-state projection and audit events.
-- No article or translated text is stored in this ledger.

CREATE TABLE IF NOT EXISTS rni_rights_decisions (
    decision_id TEXT PRIMARY KEY CHECK (btrim(decision_id) <> ''),
    decision_series_id TEXT NOT NULL CHECK (btrim(decision_series_id) <> ''),
    decision_version INTEGER NOT NULL CHECK (decision_version > 0),
    provider_id TEXT NOT NULL CHECK (btrim(provider_id) <> ''),
    provider_item_id TEXT NOT NULL CHECK (btrim(provider_item_id) <> ''),
    source_revision TEXT NOT NULL CHECK (btrim(source_revision) <> ''),
    source_contract_version TEXT NOT NULL
        CHECK (source_contract_version = 'rni-canonical-source-v1'),
    source_title_hash CHAR(64) NOT NULL CHECK (source_title_hash ~ '^[0-9a-f]{64}$'),
    source_body_hash CHAR(64) NOT NULL CHECK (source_body_hash ~ '^[0-9a-f]{64}$'),
    rights_classification JSONB NOT NULL CHECK (jsonb_typeof(rights_classification) = 'object'),
    scope JSONB NOT NULL CHECK (jsonb_typeof(scope) = 'object'),
    authorization_document_ref TEXT NOT NULL CHECK (btrim(authorization_document_ref) <> ''),
    approver_id TEXT NOT NULL CHECK (btrim(approver_id) <> ''),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > issued_at),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    recorded_by TEXT NOT NULL CHECK (btrim(recorded_by) <> ''),
    correlation_id TEXT NOT NULL CHECK (btrim(correlation_id) <> ''),
    UNIQUE (decision_series_id, decision_version),
    UNIQUE (decision_id, decision_version),
    CHECK (
        rights_classification ?& ARRAY[
            'collection','storage','internal_research','translation','display','redistribution'
        ]
        AND rights_classification - ARRAY[
            'collection','storage','internal_research','translation','display','redistribution'
        ] = '{}'::jsonb
    ),
    CHECK (
        rights_classification->>'collection' IN ('permitted','prohibited','limited','unknown','unverified')
        AND rights_classification->>'storage' IN ('permitted','prohibited','limited','unknown','unverified')
        AND rights_classification->>'internal_research' IN ('permitted','prohibited','limited','unknown','unverified')
        AND rights_classification->>'translation' IN ('permitted','prohibited','limited','unknown','unverified')
        AND rights_classification->>'display' IN ('permitted','prohibited','limited','unknown','unverified')
        AND rights_classification->>'redistribution' IN ('permitted','prohibited','limited','unknown','unverified')
    ),
    CHECK (
        scope ?& ARRAY['action','target_language']
        AND scope - ARRAY['action','target_language'] = '{}'::jsonb
        AND scope->>'action' = 'translate'
        AND jsonb_typeof(scope->'target_language') = 'string'
        AND btrim(scope->>'target_language') <> ''
    )
);

-- Mutable projection only; historical decision facts and events remain immutable.
CREATE TABLE IF NOT EXISTS rni_rights_decision_current (
    decision_series_id TEXT PRIMARY KEY,
    decision_id TEXT NOT NULL UNIQUE REFERENCES rni_rights_decisions(decision_id),
    state TEXT NOT NULL CHECK (state IN ('approved','revoked','superseded')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS rni_rights_decision_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    decision_id TEXT NOT NULL,
    decision_version INTEGER NOT NULL,
    event_type TEXT NOT NULL CHECK (
        event_type IN ('approved','revised','revoked','permit_issued',
                       'permit_consumed','permit_finalized','permit_rejected')
    ),
    actor_id TEXT NOT NULL CHECK (btrim(actor_id) <> ''),
    reason_code TEXT NOT NULL CHECK (btrim(reason_code) <> ''),
    correlation_id TEXT NOT NULL CHECK (btrim(correlation_id) <> ''),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(metadata) = 'object'),
    event_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (decision_id, decision_version)
        REFERENCES rni_rights_decisions(decision_id, decision_version)
);

CREATE INDEX IF NOT EXISTS rni_rights_decisions_source_idx
    ON rni_rights_decisions(provider_id, provider_item_id, source_revision);
CREATE INDEX IF NOT EXISTS rni_rights_decision_events_history_idx
    ON rni_rights_decision_events(decision_id, decision_version, event_id DESC);

CREATE OR REPLACE FUNCTION rni_reject_rights_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'RNI rights decision history is append-only'
        USING ERRCODE = '55000';
END;
$$;

DROP TRIGGER IF EXISTS rni_rights_decisions_immutable_trg ON rni_rights_decisions;
CREATE TRIGGER rni_rights_decisions_immutable_trg
BEFORE UPDATE OR DELETE ON rni_rights_decisions
FOR EACH ROW EXECUTE FUNCTION rni_reject_rights_history_mutation();

DROP TRIGGER IF EXISTS rni_rights_decision_events_immutable_trg ON rni_rights_decision_events;
CREATE TRIGGER rni_rights_decision_events_immutable_trg
BEFORE UPDATE OR DELETE ON rni_rights_decision_events
FOR EACH ROW EXECUTE FUNCTION rni_reject_rights_history_mutation();

-- Row-level UPDATE/DELETE triggers do not protect against TRUNCATE.
-- Reject statement-level truncation as part of the append-only history contract.
DROP TRIGGER IF EXISTS rni_rights_decisions_no_truncate_trg ON rni_rights_decisions;
CREATE TRIGGER rni_rights_decisions_no_truncate_trg
BEFORE TRUNCATE ON rni_rights_decisions
FOR EACH STATEMENT EXECUTE FUNCTION rni_reject_rights_history_mutation();

DROP TRIGGER IF EXISTS rni_rights_decision_events_no_truncate_trg ON rni_rights_decision_events;
CREATE TRIGGER rni_rights_decision_events_no_truncate_trg
BEFORE TRUNCATE ON rni_rights_decision_events
FOR EACH STATEMENT EXECUTE FUNCTION rni_reject_rights_history_mutation();
