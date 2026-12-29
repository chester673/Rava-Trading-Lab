-- One-time, operation-bound translation permits. No policy row is seeded:
-- issuance remains disabled until a DBA explicitly configures the maximum TTL.

CREATE TABLE IF NOT EXISTS public.rni_rights_authority_policy (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    max_permit_lifetime_seconds INTEGER NOT NULL
        CHECK (max_permit_lifetime_seconds BETWEEN 1 AND 3600),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_by TEXT NOT NULL CHECK (btrim(updated_by) <> '')
);

CREATE TABLE IF NOT EXISTS public.rni_translation_permits (
    permit_id UUID PRIMARY KEY,
    decision_id TEXT NOT NULL,
    decision_version INTEGER NOT NULL CHECK (decision_version > 0),
    operation_id CHAR(64) NOT NULL CHECK (operation_id ~ '^[0-9a-f]{64}$'),
    provider_id TEXT NOT NULL CHECK (btrim(provider_id) <> ''),
    provider_item_id TEXT NOT NULL CHECK (btrim(provider_item_id) <> ''),
    source_revision TEXT NOT NULL CHECK (btrim(source_revision) <> ''),
    source_contract_version TEXT NOT NULL CHECK (source_contract_version = 'rni-canonical-source-v1'),
    source_title_hash CHAR(64) NOT NULL CHECK (source_title_hash ~ '^[0-9a-f]{64}$'),
    source_body_hash CHAR(64) NOT NULL CHECK (source_body_hash ~ '^[0-9a-f]{64}$'),
    target_language TEXT NOT NULL CHECK (btrim(target_language) <> ''),
    attestation_sha256 CHAR(64) NOT NULL CHECK (attestation_sha256 ~ '^[0-9a-f]{64}$'),
    signer_key_id TEXT NOT NULL CHECK (btrim(signer_key_id) <> ''),
    attestation_envelope JSONB NOT NULL CHECK (jsonb_typeof(attestation_envelope) = 'object'),
    state TEXT NOT NULL CHECK (state IN ('issued','consumed','finalized')),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > issued_at),
    consumed_at TIMESTAMPTZ NULL,
    finalized_at TIMESTAMPTZ NULL,
    translation_id UUID NULL UNIQUE REFERENCES public.rni_news_translations(translation_id),
    CONSTRAINT rni_translation_permits_operation_uq UNIQUE (decision_id, decision_version, operation_id),
    FOREIGN KEY (decision_id, decision_version)
        REFERENCES public.rni_rights_decisions(decision_id, decision_version),
    CHECK (
        (state = 'issued' AND consumed_at IS NULL AND finalized_at IS NULL AND translation_id IS NULL)
        OR (state = 'consumed' AND consumed_at IS NOT NULL AND finalized_at IS NULL AND translation_id IS NULL)
        OR (state = 'finalized' AND consumed_at IS NOT NULL AND finalized_at IS NOT NULL AND translation_id IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS rni_translation_permits_decision_state_idx
    ON public.rni_translation_permits(decision_id, decision_version, state);
CREATE INDEX IF NOT EXISTS rni_translation_permits_expiry_idx
    ON public.rni_translation_permits(expires_at) WHERE state IN ('issued','consumed');

CREATE OR REPLACE FUNCTION public.rni_guard_translation_permit_update()
RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    IF ROW(
        NEW.permit_id, NEW.decision_id, NEW.decision_version, NEW.operation_id,
        NEW.provider_id, NEW.provider_item_id, NEW.source_revision,
        NEW.source_contract_version, NEW.source_title_hash, NEW.source_body_hash,
        NEW.target_language, NEW.attestation_sha256, NEW.signer_key_id,
        NEW.attestation_envelope, NEW.issued_at, NEW.expires_at
    ) IS DISTINCT FROM ROW(
        OLD.permit_id, OLD.decision_id, OLD.decision_version, OLD.operation_id,
        OLD.provider_id, OLD.provider_item_id, OLD.source_revision,
        OLD.source_contract_version, OLD.source_title_hash, OLD.source_body_hash,
        OLD.target_language, OLD.attestation_sha256, OLD.signer_key_id,
        OLD.attestation_envelope, OLD.issued_at, OLD.expires_at
    ) THEN
        RAISE EXCEPTION 'translation permit identity and evidence are immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NOT (
        (OLD.state = 'issued' AND NEW.state = 'consumed'
         AND NEW.consumed_at IS NOT NULL AND NEW.finalized_at IS NULL AND NEW.translation_id IS NULL)
        OR
        (OLD.state = 'consumed' AND NEW.state = 'finalized'
         AND NEW.consumed_at = OLD.consumed_at AND NEW.finalized_at IS NOT NULL
         AND NEW.translation_id IS NOT NULL)
    ) THEN
        RAISE EXCEPTION 'invalid translation permit state transition'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_reject_translation_permit_delete()
RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    RAISE EXCEPTION 'translation permit history is append-only'
        USING ERRCODE = '55000';
END;
$fn$;

DROP TRIGGER IF EXISTS rni_translation_permits_transition_trg ON public.rni_translation_permits;
CREATE TRIGGER rni_translation_permits_transition_trg
BEFORE UPDATE ON public.rni_translation_permits
FOR EACH ROW EXECUTE FUNCTION public.rni_guard_translation_permit_update();

DROP TRIGGER IF EXISTS rni_translation_permits_no_delete_trg ON public.rni_translation_permits;
CREATE TRIGGER rni_translation_permits_no_delete_trg
BEFORE DELETE ON public.rni_translation_permits
FOR EACH ROW EXECUTE FUNCTION public.rni_reject_translation_permit_delete();

DROP TRIGGER IF EXISTS rni_translation_permits_no_truncate_trg ON public.rni_translation_permits;
CREATE TRIGGER rni_translation_permits_no_truncate_trg
BEFORE TRUNCATE ON public.rni_translation_permits
FOR EACH STATEMENT EXECUTE FUNCTION public.rni_reject_translation_permit_delete();

CREATE OR REPLACE FUNCTION public.rni_issue_translation_permit(
    p_permit_id UUID, p_decision_id TEXT, p_operation_id TEXT,
    p_provider_id TEXT, p_provider_item_id TEXT, p_source_revision TEXT,
    p_source_title_hash TEXT, p_source_body_hash TEXT, p_target_language TEXT,
    p_attestation_sha256 TEXT, p_signer_key_id TEXT, p_attestation_envelope JSONB,
    p_ttl_seconds INTEGER, p_actor_id TEXT, p_correlation_id TEXT
)
RETURNS TABLE(permit_id UUID, decision_version INTEGER, expires_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $fn$
DECLARE
    v_decision RECORD;
    v_existing public.rni_translation_permits%ROWTYPE;
    v_inserted UUID;
    v_max_lifetime INTEGER;
    v_expiry TIMESTAMPTZ;
BEGIN
    IF p_permit_id IS NULL
       OR p_decision_id IS NULL OR btrim(p_decision_id) = ''
       OR p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$'
       OR p_provider_id IS NULL OR btrim(p_provider_id) = ''
       OR p_provider_item_id IS NULL OR btrim(p_provider_item_id) = ''
       OR p_source_revision IS NULL OR btrim(p_source_revision) = ''
       OR p_source_title_hash IS NULL OR p_source_title_hash !~ '^[0-9a-f]{64}$'
       OR p_source_body_hash IS NULL OR p_source_body_hash !~ '^[0-9a-f]{64}$'
       OR p_target_language IS NULL OR btrim(p_target_language) = ''
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_signer_key_id IS NULL OR btrim(p_signer_key_id) = ''
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_attestation_envelope->'signatures'->0->>'keyid' IS DISTINCT FROM p_signer_key_id
       OR p_ttl_seconds IS NULL OR p_ttl_seconds < 1
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = '' THEN
        RAISE EXCEPTION 'invalid translation permit issuance request' USING ERRCODE = '22023';
    END IF;

    SELECT max_permit_lifetime_seconds INTO v_max_lifetime
      FROM public.rni_rights_authority_policy WHERE singleton = TRUE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'rights authority permit policy is not configured' USING ERRCODE = '55000';
    END IF;

    SELECT d.*, c.state AS current_state INTO v_decision
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE d.decision_id = p_decision_id
     FOR UPDATE OF c;
    IF NOT FOUND OR v_decision.current_state <> 'approved'
       OR v_decision.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision is not currently approved' USING ERRCODE = '42501';
    END IF;

    IF v_decision.provider_id <> p_provider_id
       OR v_decision.provider_item_id <> p_provider_item_id
       OR v_decision.source_revision <> p_source_revision
       OR v_decision.source_title_hash <> p_source_title_hash
       OR v_decision.source_body_hash <> p_source_body_hash
       OR v_decision.source_contract_version <> 'rni-canonical-source-v1'
       OR v_decision.scope->>'action' <> 'translate'
       OR v_decision.scope->>'target_language' <> p_target_language
       OR v_decision.rights_classification->>'collection' <> 'permitted'
       OR v_decision.rights_classification->>'storage' <> 'permitted'
       OR v_decision.rights_classification->>'internal_research' <> 'permitted'
       OR v_decision.rights_classification->>'translation' <> 'permitted' THEN
        RAISE EXCEPTION 'permit request does not match current rights decision' USING ERRCODE = '42501';
    END IF;

    v_expiry := LEAST(
        clock_timestamp() + make_interval(secs => LEAST(p_ttl_seconds, v_max_lifetime)),
        v_decision.expires_at
    );
    IF v_expiry <= clock_timestamp() THEN
        RAISE EXCEPTION 'no valid permit lifetime remains' USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.rni_translation_permits (
        permit_id, decision_id, decision_version, operation_id,
        provider_id, provider_item_id, source_revision, source_contract_version,
        source_title_hash, source_body_hash, target_language,
        attestation_sha256, signer_key_id, attestation_envelope, state, expires_at
    ) VALUES (
        p_permit_id, p_decision_id, v_decision.decision_version, p_operation_id,
        p_provider_id, p_provider_item_id, p_source_revision, 'rni-canonical-source-v1',
        p_source_title_hash, p_source_body_hash, p_target_language,
        p_attestation_sha256, p_signer_key_id, p_attestation_envelope, 'issued', v_expiry
    )
    ON CONFLICT ON CONSTRAINT rni_translation_permits_operation_uq DO NOTHING
    RETURNING public.rni_translation_permits.permit_id INTO v_inserted;

    IF v_inserted IS NULL THEN
        SELECT * INTO v_existing FROM public.rni_translation_permits AS existing_permit
         WHERE existing_permit.decision_id = p_decision_id
           AND existing_permit.decision_version = v_decision.decision_version
           AND existing_permit.operation_id = p_operation_id FOR UPDATE;
        IF v_existing.expires_at <= clock_timestamp()
           OR v_existing.provider_id <> p_provider_id
           OR v_existing.provider_item_id <> p_provider_item_id
           OR v_existing.source_revision <> p_source_revision
           OR v_existing.source_title_hash <> p_source_title_hash
           OR v_existing.source_body_hash <> p_source_body_hash
           OR v_existing.target_language <> p_target_language
           OR v_existing.attestation_sha256 <> p_attestation_sha256
           OR v_existing.signer_key_id <> p_signer_key_id
           OR v_existing.attestation_envelope <> p_attestation_envelope THEN
            RAISE EXCEPTION 'permit operation id reused with conflicting evidence' USING ERRCODE = '23505';
        END IF;
        RETURN QUERY SELECT v_existing.permit_id, v_existing.decision_version, v_existing.expires_at;
        RETURN;
    END IF;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        p_decision_id, v_decision.decision_version, 'permit_issued', p_actor_id,
        'translation_permit_issued', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'operation_id', p_operation_id,
                           'attestation_sha256', p_attestation_sha256)
    );
    RETURN QUERY SELECT p_permit_id, v_decision.decision_version, v_expiry;
END;
$fn$;

CREATE OR REPLACE FUNCTION public.rni_consume_translation_permit(
    p_permit_id UUID, p_operation_id TEXT, p_provider_id TEXT, p_provider_item_id TEXT,
    p_source_revision TEXT, p_source_title_hash TEXT, p_source_body_hash TEXT,
    p_target_language TEXT, p_attestation_sha256 TEXT, p_attestation_envelope JSONB,
    p_actor_id TEXT, p_correlation_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $fn$
DECLARE
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
BEGIN
    SELECT * INTO v_permit FROM public.rni_translation_permits WHERE permit_id = p_permit_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit not found' USING ERRCODE = '42501';
    END IF;

    SELECT c.state AS current_state, d.expires_at, d.decision_version INTO v_current
      FROM public.rni_rights_decision_current AS c
      JOIN public.rni_rights_decisions AS d ON d.decision_id = c.decision_id
     WHERE c.decision_id = v_permit.decision_id
     FOR UPDATE OF c;
    IF NOT FOUND OR v_current.current_state <> 'approved'
       OR v_current.decision_version <> v_permit.decision_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision was revoked, superseded or expired' USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit FROM public.rni_translation_permits
     WHERE permit_id = p_permit_id FOR UPDATE;

    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$'
       OR p_provider_id IS NULL OR btrim(p_provider_id) = ''
       OR p_provider_item_id IS NULL OR btrim(p_provider_item_id) = ''
       OR p_source_revision IS NULL OR btrim(p_source_revision) = ''
       OR p_source_title_hash IS NULL OR p_source_title_hash !~ '^[0-9a-f]{64}$'
       OR p_source_body_hash IS NULL OR p_source_body_hash !~ '^[0-9a-f]{64}$'
       OR p_target_language IS NULL OR btrim(p_target_language) = ''
       OR p_attestation_sha256 IS NULL OR p_attestation_sha256 !~ '^[0-9a-f]{64}$'
       OR p_attestation_envelope IS NULL OR jsonb_typeof(p_attestation_envelope) <> 'object'
       OR p_actor_id IS NULL OR btrim(p_actor_id) = ''
       OR p_correlation_id IS NULL OR btrim(p_correlation_id) = ''
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.provider_id <> p_provider_id
       OR v_permit.provider_item_id <> p_provider_item_id
       OR v_permit.source_revision <> p_source_revision
       OR v_permit.source_title_hash <> p_source_title_hash
       OR v_permit.source_body_hash <> p_source_body_hash
       OR v_permit.target_language <> p_target_language
       OR v_permit.attestation_sha256 <> p_attestation_sha256
       OR v_permit.attestation_envelope <> p_attestation_envelope THEN
        RAISE EXCEPTION 'permit does not match exact translation operation' USING ERRCODE = '42501';
    END IF;

    IF v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'translation permit expired' USING ERRCODE = '42501';
    END IF;
    -- TRUE means this call performed the one-time transition. A replay must
    -- never be interpreted by the caller as fresh permission to invoke a provider.
    IF v_permit.state IN ('consumed','finalized') THEN
        RETURN FALSE;
    END IF;
    IF v_permit.state <> 'issued' THEN
        RAISE EXCEPTION 'translation permit is not consumable' USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_permits
       SET state = 'consumed', consumed_at = clock_timestamp()
     WHERE permit_id = p_permit_id;

    INSERT INTO public.rni_rights_decision_events (
        decision_id, decision_version, event_type, actor_id, reason_code, correlation_id, metadata
    ) VALUES (
        v_permit.decision_id, v_permit.decision_version, 'permit_consumed',
        p_actor_id, 'translation_permit_consumed', p_correlation_id,
        jsonb_build_object('permit_id', p_permit_id, 'operation_id', p_operation_id)
    );
    RETURN TRUE;
END;
$fn$;

REVOKE ALL PRIVILEGES ON TABLE public.rni_rights_authority_policy FROM PUBLIC;
REVOKE ALL PRIVILEGES ON TABLE public.rni_translation_permits FROM PUBLIC;


REVOKE ALL ON FUNCTION public.rni_issue_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,INTEGER,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_consume_translation_permit(UUID,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,JSONB,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_guard_translation_permit_update() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_reject_translation_permit_delete() FROM PUBLIC;
