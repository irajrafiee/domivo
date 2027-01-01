-- Run after minute.sql. Keep existing manual entries independent.
alter table public.namgate_v15_watchlist add column if not exists auto_added boolean not null default false;
alter table public.namgate_checks add column if not exists expiry_source text, add column if not exists registry_fields text;
create or replace function public.namgate_enroll_ir() returns trigger
 language plpgsql security invoker set search_path='' as $$
begin
 insert into public.namgate_v15_watchlist as w(domain,extension,sector,demand_percent,score,is_available,registrar_url,ir_status,com_status,auto_added)
 values(new.domain,'ir',new.sector,new.demand_percent,new.score,false,'https://www.nic.ir/',new.ir_status,new.com_status,true)
 on conflict(domain) do update set score=excluded.score,sector=excluded.sector where w.auto_added;
 return new;
end $$;
revoke all on function public.namgate_enroll_ir() from public,anon,authenticated;
drop trigger if exists enroll_ir on public.found_domains;
create trigger enroll_ir after insert or update on public.found_domains for each row
when(new.extension='ir' and new.ir_status='registered' and new.is_available is false and new.score>=50)
execute function public.namgate_enroll_ir();

insert into public.namgate_v15_watchlist(domain,extension,sector,demand_percent,score,is_available,registrar_url,ir_status,com_status,auto_added)
 select domain,extension,sector,demand_percent,score,false,'https://www.nic.ir/',ir_status,com_status,true
 from public.found_domains where extension='ir' and ir_status='registered' and is_available is false and score>=50
 on conflict(domain) do nothing;

create or replace view public.namgate_queue with (security_invoker=true) as
with names as (
 select w.domain from public.namgate_v15_watchlist w
 left join public.found_domains f on f.domain=w.domain
 where not w.auto_added or (f.score>=50 and f.ir_status<>'available')
 union
 select lower(d.fqdn) from public.domain_watchlist l join public.domains d on d.id=l.domain_id
 where l.active and lower(d.fqdn) ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.]ir$'
)
select n.domain,w.sector,w.domain is not null as native,c.notified_expiry,c.checked_at,
 c.ir_status,c.com_status,c.expire_date,c.score,w.score as investment_score
from names n left join public.namgate_v15_watchlist w using(domain)
left join public.namgate_checks c using(domain);

create or replace function public.namgate_expiring()
returns table(domain text, score smallint, expire_date date, days_until_expiry integer, ir_status text, com_status text, checked_at timestamptz)
language sql stable security definer set search_path='' as $$
 select q.domain,q.score,q.expire_date,q.expire_date-(now() at time zone 'UTC')::date,
 q.ir_status,q.com_status,q.checked_at
 from public.namgate_queue q where q.domain like '%.ir' and q.score>=50 and q.ir_status='registered'
 and q.expire_date-(now() at time zone 'UTC')::date between 0 and 29 order by q.expire_date
$$;
create or replace function public.namgate_coverage()
returns table(total bigint,checked bigint,undated bigint,unknown_count bigint)
language sql stable security definer set search_path='' as $$
 select count(*),count(checked_at),count(*) filter(where ir_status='registered' and expire_date is null),
 count(*) filter(where ir_status='unknown') from public.namgate_queue where domain like '%.ir'
$$;
revoke all on function public.namgate_coverage() from public;
grant execute on function public.namgate_coverage() to anon,authenticated;
