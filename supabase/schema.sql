-- Money tracker: one ledger (JSON document) per account.
-- Run once in the Supabase SQL editor. Safe to re-run.

create table if not exists public.ledgers (
  user_id    uuid primary key default auth.uid() references auth.users (id) on delete cascade,
  data       jsonb not null check (jsonb_typeof(data) = 'object' and pg_column_size(data) < 5000000),
  rev        integer not null default 1 check (rev > 0),
  updated_at timestamptz not null default now()
);

-- Row Level Security: nobody can read or write a row unless it is their own.
alter table public.ledgers enable row level security;
alter table public.ledgers force row level security;

-- Signed-out visitors get no access at all; signed-in users get only these verbs.
revoke all on public.ledgers from anon, authenticated;
grant select, insert, update, delete on public.ledgers to authenticated;

drop policy if exists "read own ledger"   on public.ledgers;
drop policy if exists "create own ledger" on public.ledgers;
drop policy if exists "update own ledger" on public.ledgers;
drop policy if exists "delete own ledger" on public.ledgers;
drop policy if exists "require 2-step when enrolled" on public.ledgers;

create policy "read own ledger"   on public.ledgers for select to authenticated using ((select auth.uid()) = user_id);
create policy "create own ledger" on public.ledgers for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "update own ledger" on public.ledgers for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "delete own ledger" on public.ledgers for delete to authenticated using ((select auth.uid()) = user_id);

-- If an account has turned on 2-step verification, its data is only reachable
-- from a session that completed the 2-step code (aal2). Enforced by the database,
-- so skipping the code screen in the browser gets nothing.
create policy "require 2-step when enrolled" on public.ledgers
  as restrictive for all to authenticated
  using (
    array[(select auth.jwt() ->> 'aal')] <@ (
      select case when count(id) > 0 then array['aal2'] else array['aal1', 'aal2'] end
      from auth.mfa_factors
      where (select auth.uid()) = user_id and status = 'verified'
    )
  )
  with check (
    array[(select auth.jwt() ->> 'aal')] <@ (
      select case when count(id) > 0 then array['aal2'] else array['aal1', 'aal2'] end
      from auth.mfa_factors
      where (select auth.uid()) = user_id and status = 'verified'
    )
  );

-- Server-side timestamp; the client can't fake it.
create or replace function public.ledgers_touch() returns trigger
language plpgsql set search_path = '' as $$
begin
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists ledgers_touch on public.ledgers;
create trigger ledgers_touch before insert or update on public.ledgers
  for each row execute function public.ledgers_touch();
