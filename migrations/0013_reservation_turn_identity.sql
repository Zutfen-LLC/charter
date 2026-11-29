-- PP03 (#26): budget reservation identity is the immutable admitted turn.
--
-- Evidence admission scopes a caller idempotency key to
-- (tenant, project, custodian, key) and resolves it to one turn_id. The budget
-- ledger scoped the same key to (tenant, project) only, so two authorized
-- custodians sharing a project and a key were admitted as two turns but could
-- not both reserve: the second reservation was refused as a conflict and its
-- admitted turn was stranded without a reservation.
--
-- The reservation is now keyed by (tenant_id, turn_id), which is already
-- UNIQUE and is the identity every later stage (dispatch marker, settlement,
-- startup reconciliation) already uses. The caller key stays recorded as an
-- attribute and must agree on replay; it is no longer an identity.
--
-- Additive and non-destructive: only a uniqueness that was narrower than the
-- admission identity is relaxed. No reservation row, amount, status, owner,
-- marker or total is read-modified, deleted or reassigned. Re-running is a no-op.
DO $$
DECLARE c record;
BEGIN
  FOR c IN SELECT con.conname FROM pg_constraint con
    WHERE con.conrelid='evidence_budget_reservations'::regclass AND con.contype='u'
      AND (SELECT array_agg(a.attname::text ORDER BY a.attname) FROM pg_attribute a WHERE a.attrelid=con.conrelid AND a.attnum=ANY(con.conkey))
          = ARRAY['idempotency_key','project_id','tenant_id']
  LOOP
    EXECUTE format('ALTER TABLE evidence_budget_reservations DROP CONSTRAINT %I',c.conname);
  END LOOP;
END $$;
-- Lookup-only index (not an identity) for operators and legacy-key diagnostics.
CREATE INDEX IF NOT EXISTS evidence_budget_caller_key_idx ON evidence_budget_reservations(tenant_id,project_id,idempotency_key);

CREATE OR REPLACE FUNCTION evidence_budget_reserve(t uuid,p uuid,tr uuid,k text,m text,pr text,ep text,dm text,amt bigint,safe_max bigint)
RETURNS TABLE(reservation_id uuid,period_start timestamptz,replayed boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $$
DECLARE pol evidence_budget_policy%ROWTYPE; old evidence_budget_reservations%ROWTYPE; day_start timestamptz; used numeric; tenant_limit bigint;
BEGIN
 IF amt<0 OR amt>safe_max OR safe_max<>9007199254740991 THEN RAISE EXCEPTION 'invalid safe budget amount'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t::text,0));
 PERFORM pg_advisory_xact_lock(hashtextextended(t::text||':'||p::text,0));
 SELECT * INTO pol FROM evidence_budget_policy WHERE tenant_id=t AND project_id=p FOR UPDATE;
 IF NOT FOUND OR NOT pol.enabled OR pol.frozen OR NOT (m=ANY(pol.allowed_models)) THEN RAISE EXCEPTION 'budget policy denied' USING ERRCODE='42501'; END IF;
 -- Identity: the admitted turn. A replay must agree on every bound attribute,
 -- including project and caller key; anything else is a conflict, never a rebind.
 SELECT * INTO old FROM evidence_budget_reservations WHERE tenant_id=t AND turn_id=tr FOR UPDATE;
 IF FOUND THEN
   IF old.project_id<>p OR old.idempotency_key<>k OR old.model_id<>m OR old.provider<>pr OR old.endpoint_id<>ep OR old.destination_model_id<>dm OR old.reserved_amount<>amt THEN RAISE EXCEPTION 'budget idempotency conflict' USING ERRCODE='23505'; END IF;
   reservation_id:=old.reservation_id;period_start:=old.period_start;replayed:=true;RETURN NEXT;RETURN;
 END IF;
 day_start:=date_trunc('day',clock_timestamp() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
 SELECT COALESCE(sum(CASE WHEN status='open' THEN GREATEST(reserved_amount,overrun_floor) WHEN status='settled' THEN COALESCE(actual_amount,0) ELSE 0 END),0) INTO used FROM evidence_budget_reservations WHERE tenant_id=t AND project_id=p AND (evidence_budget_reservations.period_start=day_start OR status='open');
 IF used+amt>pol.project_cap THEN RAISE EXCEPTION 'project budget exceeded' USING ERRCODE='54000'; END IF;
 SELECT min(q.tenant_cap) INTO tenant_limit FROM evidence_budget_policy q WHERE q.tenant_id=t;
 IF tenant_limit IS NOT NULL THEN
   SELECT COALESCE(sum(CASE WHEN status='open' THEN GREATEST(reserved_amount,overrun_floor) WHEN status='settled' THEN COALESCE(actual_amount,0) ELSE 0 END),0) INTO used FROM evidence_budget_reservations WHERE tenant_id=t AND (evidence_budget_reservations.period_start=day_start OR status='open');
   IF used+amt>tenant_limit THEN RAISE EXCEPTION 'tenant budget exceeded' USING ERRCODE='54000'; END IF;
 END IF;
 INSERT INTO evidence_budget_reservations(tenant_id,project_id,turn_id,idempotency_key,model_id,provider,endpoint_id,destination_model_id,reserved_amount,period_start)
 VALUES(t,p,tr,k,m,pr,ep,dm,amt,day_start) RETURNING evidence_budget_reservations.reservation_id,evidence_budget_reservations.period_start INTO reservation_id,period_start;
 replayed:=false;RETURN NEXT;
END $$;
DO $$ BEGIN
  EXECUTE format('ALTER FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) SET search_path TO pg_catalog,%I,pg_temp',current_schema());
END $$;
