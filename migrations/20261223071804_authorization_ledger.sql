-- Transactional, tenant-scoped authorization ledger. Existing event history is untouched.
create table public.authorization_ledger (
    org_id text not null,
    ledger_sequence bigint not null check (ledger_sequence > 0),
    event_id uuid not null unique,
    payload text not null,
    previous_hash text not null,
    row_hash text not null,
    created_at timestamptz not null default now(),
    primary key (org_id, ledger_sequence)
);

alter table public.authorization_ledger enable row level security;
revoke all on public.authorization_ledger from public, anon, authenticated, service_role;
grant select, insert on public.authorization_ledger to service_role;

create trigger authorization_ledger_append_only
    before update or delete on public.authorization_ledger
    for each row execute function public.reject_audit_ledger_mutation();

create function public.pulse_append_authorization(
    p_org_id text, p_event_id uuid, p_payload text
) returns table (ledger_sequence bigint, previous_hash text, row_hash text)
language plpgsql
security invoker
set search_path = pg_catalog, public
as $$
declare
    existing public.authorization_ledger%rowtype;
    last_sequence bigint;
    last_hash text;
    next_hash text;
begin
    if p_org_id is null or p_org_id = '' or p_event_id is null or p_payload is null
       or octet_length(p_payload) > 65536
       or (p_payload::jsonb ->> 'org_id') is distinct from p_org_id
       or (p_payload::jsonb ->> 'event_id') is distinct from p_event_id::text then
        raise exception 'invalid authorization ledger payload';
    end if;
    perform pg_advisory_xact_lock(hashtextextended('pulse-auth-ledger:' || p_org_id, 0));
    select * into existing from public.authorization_ledger l where l.event_id = p_event_id;
    if found then
        if existing.org_id <> p_org_id or existing.payload <> p_payload then
            raise exception 'conflicting authorization event';
        end if;
        return query select existing.ledger_sequence, existing.previous_hash, existing.row_hash;
        return;
    end if;
    select l.ledger_sequence, l.row_hash into last_sequence, last_hash
      from public.authorization_ledger l where l.org_id = p_org_id
      order by l.ledger_sequence desc limit 1;
    last_sequence := coalesce(last_sequence, 0) + 1;
    last_hash := coalesce(last_hash, encode(sha256(convert_to('', 'UTF8')), 'hex'));
    next_hash := encode(sha256(convert_to(last_hash || E'\n' || p_payload, 'UTF8')), 'hex');
    insert into public.authorization_ledger(org_id, ledger_sequence, event_id, payload, previous_hash, row_hash)
      values (p_org_id, last_sequence, p_event_id, p_payload, last_hash, next_hash);
    return query select last_sequence, last_hash, next_hash;
end;
$$;

revoke all on function public.pulse_append_authorization(text, uuid, text) from public, anon, authenticated;
grant execute on function public.pulse_append_authorization(text, uuid, text) to service_role;

-- Existing callers retain the same RPC signature. A session cannot change owners.
create or replace function public.pulse_write_agent_session(
    p_org_id text, p_session_id text, p_agent_id text, p_expected_version bigint,
    p_turn_count integer, p_bdi_score double precision, p_seen_risk jsonb,
    p_created_at timestamptz, p_last_seen_at timestamptz
) returns boolean
language plpgsql
security invoker
set search_path = pg_catalog, public
as $$
declare changed integer;
begin
    if p_expected_version = 0 then
        insert into public.agent_sessions (
            org_id, session_id, agent_id, turn_count, bdi_score, seen_risk,
            created_at, last_seen_at, version
        ) values (p_org_id, p_session_id, p_agent_id, p_turn_count, p_bdi_score,
                  p_seen_risk, p_created_at, p_last_seen_at, 1)
        on conflict (org_id, session_id) do nothing;
    else
        update public.agent_sessions
           set turn_count = p_turn_count, bdi_score = p_bdi_score,
               seen_risk = p_seen_risk, last_seen_at = p_last_seen_at, version = version + 1
         where org_id = p_org_id and session_id = p_session_id
           and agent_id = p_agent_id and version = p_expected_version;
    end if;
    get diagnostics changed = row_count;
    return changed = 1;
end;
$$;
revoke all on function public.pulse_write_agent_session(
    text,text,text,bigint,integer,double precision,jsonb,timestamptz,timestamptz
) from public, anon, authenticated;
grant execute on function public.pulse_write_agent_session(
    text,text,text,bigint,integer,double precision,jsonb,timestamptz,timestamptz
) to service_role;
