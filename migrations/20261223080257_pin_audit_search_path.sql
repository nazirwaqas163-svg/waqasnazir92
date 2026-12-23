-- Fix the search path for audit and session functions.
alter function public.reject_audit_ledger_mutation()
    set search_path = pg_catalog, public, pg_temp;
alter function public.pulse_append_authorization(text, uuid, text)
    set search_path = pg_catalog, public, pg_temp;
alter function public.pulse_write_agent_session(text,text,text,bigint,integer,double precision,jsonb,timestamptz,timestamptz)
    set search_path = pg_catalog, public, pg_temp;
