-- Durable, metadata-only translation operation ledger.
-- Permit consumption creates a claimed operation. Provider dispatch is a
-- separate one-time transition. Finalization closes the operation atomically
-- with artifact persistence. A dispatching row after timeout/crash is
-- ambiguous and MUST be reconciled upstream by operation_id, never replayed.

CREATE TABLE IF NOT EXISTS public.rni_translation_provider_operations (
    operation_id TEXT PRIMARY KEY
        CHECK (operation_id ~ '^[0-9a-f]{64}$'),
    permit_id UUID NOT NULL UNIQUE
        REFERENCES public.rni_translation_permits(permit_id),
    provider_id TEXT NOT NULL CHECK (btrim(provider_id) <> ''),
    provider_item_id TEXT NOT NULL CHECK (btrim(provider_item_id) <> ''),
    source_revision TEXT NOT NULL CHECK (btrim(source_revision) <> ''),
    source_title_hash TEXT NOT NULL CHECK (source_title_hash ~ '^[0-9a-f]{64}$'),
    source_body_hash TEXT NOT NULL CHECK (source_body_hash ~ '^[0-9a-f]{64}$'),
    target_language TEXT NOT NULL CHECK (btrim(target_language) <> ''),
    state TEXT NOT NULL CHECK (state IN ('claimed', 'dispatching', 'finalized')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    finalized_translation_id UUID UNIQUE,
    CHECK (
        (state IN ('claimed', 'dispatching') AND finalized_translation_id IS NULL)
        OR (state = 'finalized' AND finalized_translation_id IS NOT NULL)
    )
);

CREATE OR REPLACE FUNCTION public.rni_track_translation_provider_operation_v1()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF OLD.state = 'issued' AND NEW.state = 'consumed' THEN
        INSERT INTO public.rni_translation_provider_operations (
            operation_id, permit_id, provider_id, provider_item_id, source_revision,
            source_title_hash, source_body_hash, target_language, state
        ) VALUES (
            NEW.operation_id, NEW.permit_id, NEW.provider_id, NEW.provider_item_id,
            NEW.source_revision, NEW.source_title_hash, NEW.source_body_hash,
            NEW.target_language, 'claimed'
        );
    ELSIF OLD.state = 'consumed' AND NEW.state = 'finalized' THEN
        UPDATE public.rni_translation_provider_operations
           SET state = 'finalized',
               finalized_translation_id = NEW.translation_id,
               updated_at = clock_timestamp()
         WHERE permit_id = NEW.permit_id
           AND operation_id = NEW.operation_id
           AND state IN ('claimed', 'dispatching');
        IF NOT FOUND THEN
            RAISE EXCEPTION 'provider operation ledger entry missing during finalization'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS rni_translation_provider_operation_state ON public.rni_translation_permits;
CREATE TRIGGER rni_translation_provider_operation_state
AFTER UPDATE OF state ON public.rni_translation_permits
FOR EACH ROW
WHEN (OLD.state IS DISTINCT FROM NEW.state)
EXECUTE FUNCTION public.rni_track_translation_provider_operation_v1();

CREATE OR REPLACE FUNCTION public.rni_mark_translation_provider_dispatch_v1(
    p_operation_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
    v_permit_id UUID;
    v_permit public.rni_translation_permits%ROWTYPE;
    v_current RECORD;
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;

    SELECT o.permit_id INTO v_permit_id
      FROM public.rni_translation_provider_operations AS o
     WHERE o.operation_id = p_operation_id;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- Keep the global lock order: current decision, then permit, then operation.
    SELECT c.state AS current_state, d.expires_at,
           d.decision_version AS current_version,
           p.decision_version AS permit_version
      INTO v_current
      FROM public.rni_translation_permits AS p
      JOIN public.rni_rights_decision_current AS c
        ON c.decision_id = p.decision_id
      JOIN public.rni_rights_decisions AS d
        ON d.decision_id = c.decision_id
     WHERE p.permit_id = v_permit_id
     FOR UPDATE OF c;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'current rights decision is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_current.current_state <> 'approved'
       OR v_current.current_version IS DISTINCT FROM v_current.permit_version
       OR v_current.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'rights decision revoked, superseded or expired before provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_permit
      FROM public.rni_translation_permits
     WHERE permit_id = v_permit_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'translation permit disappeared before provider dispatch'
            USING ERRCODE = '42501';
    END IF;
    IF v_permit.state <> 'consumed'
       OR v_permit.operation_id <> p_operation_id
       OR v_permit.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'consumed translation permit is unavailable for provider dispatch'
            USING ERRCODE = '42501';
    END IF;

    UPDATE public.rni_translation_provider_operations
       SET state = 'dispatching', updated_at = clock_timestamp()
     WHERE operation_id = p_operation_id
       AND permit_id = v_permit_id
       AND state = 'claimed';
    RETURN FOUND;
END;
$fn$;

REVOKE ALL ON FUNCTION public.rni_mark_translation_provider_dispatch_v1(TEXT) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.rni_get_translation_provider_operation_v1(
    p_operation_id TEXT
)
RETURNS TABLE (
    operation_id TEXT,
    permit_id UUID,
    provider_id TEXT,
    provider_item_id TEXT,
    source_revision TEXT,
    source_title_hash TEXT,
    source_body_hash TEXT,
    target_language TEXT,
    state TEXT,
    created_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ,
    finalized_translation_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
    IF p_operation_id IS NULL OR p_operation_id !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid provider operation identity' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
        SELECT o.operation_id, o.permit_id, o.provider_id, o.provider_item_id,
               o.source_revision, o.source_title_hash, o.source_body_hash,
               o.target_language, o.state, o.created_at, o.updated_at,
               o.finalized_translation_id
          FROM public.rni_translation_provider_operations AS o
         WHERE o.operation_id = p_operation_id;
END;
$fn$;

REVOKE ALL ON TABLE public.rni_translation_provider_operations FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_track_translation_provider_operation_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_mark_translation_provider_dispatch_v1(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rni_get_translation_provider_operation_v1(TEXT) FROM PUBLIC;
