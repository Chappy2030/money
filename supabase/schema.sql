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
-- Signed-in users can't read auth.mfa_factors, so a definer function in a schema
-- the API doesn't expose answers "what level does *my* account need?".
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;

create or replace function private.required_aal() returns text[]
language sql stable security definer set search_path = '' as $$
  select case
    when exists (select 1 from auth.mfa_factors f where f.user_id = auth.uid() and f.status = 'verified')
    then array['aal2'] else array['aal1', 'aal2'] end
$$;
revoke all on function private.required_aal() from public, anon;
grant execute on function private.required_aal() to authenticated;

create policy "require 2-step when enrolled" on public.ledgers
  as restrictive for all to authenticated
  using (array[(select auth.jwt() ->> 'aal')] <@ (select private.required_aal()))
  with check (array[(select auth.jwt() ->> 'aal')] <@ (select private.required_aal()));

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

-- Bank links made through Plaid. Holds each bank's access token, so it is
-- locked away from the browser entirely: no grants and no policies for anon or
-- authenticated. Only the "plaid" edge function (service role) touches it.
create table if not exists public.plaid_items (
  item_id      text primary key,
  user_id      uuid not null references auth.users (id) on delete cascade,
  access_token text not null,
  institution  text,
  cursor       text,
  last_sync    timestamptz,
  created_at   timestamptz not null default now()
);
create index if not exists plaid_items_user on public.plaid_items (user_id);
alter table public.plaid_items enable row level security;
alter table public.plaid_items force row level security;
revoke all on public.plaid_items from public, anon, authenticated;
grant select, insert, update, delete on public.plaid_items to service_role;

-- Usernames (shared with Mail Thing: public.mail_usernames, created by its schema).
-- A username picked at sign-up rides along in the user's metadata; this claims it
-- when the account is created. If it was taken in the meantime, the account is
-- still created without one, and the user can pick another under Account.
create or replace function private.claim_username() returns trigger
language plpgsql security definer set search_path = '' as $$
declare u text := lower(trim(new.raw_user_meta_data->>'username'));
begin
  if u ~ '^[a-z0-9_.-]{3,30}$' then
    insert into public.mail_usernames (user_id, username) values (new.id, u) on conflict do nothing;
  end if;
  return new;
end $$;
revoke all on function private.claim_username() from public, anon, authenticated;
drop trigger if exists claim_username on auth.users;
create trigger claim_username after insert on auth.users for each row execute function private.claim_username();

-- 2-step backup codes. Only SHA-256 hashes are stored; only the plaid edge function reads them.
create table if not exists public.mfa_backup_codes (
  user_id   uuid not null references auth.users (id) on delete cascade,
  code_hash text not null,
  used_at   timestamptz,
  primary key (user_id, code_hash)
);
alter table public.mfa_backup_codes enable row level security;
alter table public.mfa_backup_codes force row level security;
revoke all on public.mfa_backup_codes from public, anon, authenticated;
grant select, insert, update, delete on public.mfa_backup_codes to service_role;
