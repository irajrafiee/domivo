begin;
create table if not exists public.domain_watchlist (
  domain text primary key check (domain ~ '^[a-z]{5,8}[.](com|ir)$'),
  extension text not null check (extension = split_part(domain,'.',2)),
  sector text,
  demand_percent smallint check (demand_percent between 0 and 100),
  score smallint check (score between 0 and 100),
  is_available boolean,
  expire_date date,
  registrar_url text,
  alert_sent boolean not null default false,
  checked_at timestamptz
);
create table if not exists public.found_domains (
  like public.domain_watchlist including all
);
alter table public.domain_watchlist enable row level security;
alter table public.found_domains enable row level security;
revoke all on public.domain_watchlist, public.found_domains from public, anon, authenticated;
grant select,insert,update on public.domain_watchlist, public.found_domains to service_role;
grant select on public.found_domains to anon, authenticated;
drop policy if exists dashboard on public.found_domains;
create policy dashboard on public.found_domains for select to anon, authenticated
  using (score >= 75 and is_available is true);
commit;
