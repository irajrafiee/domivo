-- Migration for the deployed NAMGATE 1.5 database, preserving both watchlists.
alter table public.found_domains
 add column if not exists word_origin text,
 add column if not exists ai_note text,
 add column if not exists ir_status text not null default 'unknown' check(ir_status in ('available','registered','unknown')),
 add column if not exists com_status text not null default 'unknown' check(com_status in ('available','registered','unknown')),
 add column if not exists days_until_expiry integer;

update public.found_domains set
 ir_status=case when extension='ir' then 'available' else 'unknown' end,
 com_status=case when extension='com' then 'available' else 'unknown' end
where is_available and ir_status='unknown' and com_status='unknown';

create table if not exists public.namgate_checks(
 domain text primary key, score smallint check(score between 0 and 100),
 ir_status text not null check(ir_status in ('available','registered','unknown')),
 com_status text not null check(com_status in ('available','registered','unknown')),
 expire_date date, days_until_expiry integer, checked_at timestamptz not null,
 notified_expiry date
);
alter table public.namgate_checks enable row level security;
revoke all on public.namgate_checks from public,anon,authenticated;
grant select,insert,update on public.namgate_checks to service_role;

create or replace view public.namgate_queue with (security_invoker=true) as
with names as (
 select domain from public.namgate_v15_watchlist
 union
 select lower(d.fqdn) from public.domain_watchlist w join public.domains d on d.id=w.domain_id
 where w.active and lower(d.fqdn) ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.]ir$'
)
select n.domain,w.sector,w.domain is not null as native,c.notified_expiry,c.checked_at,
 c.ir_status,c.com_status,c.expire_date,c.score
from names n left join public.namgate_v15_watchlist w using(domain)
left join public.namgate_checks c using(domain);
revoke all on public.namgate_queue from public,anon,authenticated;
grant select on public.namgate_queue to service_role;

-- Expose only qualifying expiration information, never notes, budgets or IDs.
create or replace function public.namgate_expiring()
returns table(domain text, score smallint, expire_date date, days_until_expiry integer, ir_status text, com_status text, checked_at timestamptz)
language sql stable security definer set search_path='' as $$
 select q.domain,q.score,q.expire_date,q.expire_date-(now() at time zone 'UTC')::date,
 q.ir_status,q.com_status,q.checked_at
 from public.namgate_queue q where q.domain like '%.ir' and q.score>=50 and q.ir_status='registered'
 and q.expire_date >= (now() at time zone 'UTC')::date order by q.expire_date
$$;
create or replace function public.namgate_recent()
returns table(base text,ir_status text,com_status text,checked_at timestamptz)
language sql stable security definer set search_path='' as $$
 select split_part(domain,'.',1),ir_status,com_status,checked_at
 from public.found_domains where extension='ir' and checked_at is not null
 order by checked_at desc limit 12
$$;
revoke all on function public.namgate_expiring(), public.namgate_recent() from public;
grant execute on function public.namgate_expiring(), public.namgate_recent() to anon,authenticated;
alter table public.namgate_v15_watchlist add column if not exists ir_status text default 'unknown',add column if not exists com_status text default 'unknown',add column if not exists days_until_expiry integer;
