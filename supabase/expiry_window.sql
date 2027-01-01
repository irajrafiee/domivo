alter table public.namgate_checks
 add column if not exists expires_at timestamptz,
 add column if not exists notified_stage text,
 add column if not exists supplement_at timestamptz,
 add column if not exists supplement_status text;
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
 c.ir_status,c.com_status,c.expire_date,c.score,w.score as investment_score,w.auto_added,c.supplement_at,c.supplement_status,c.notified_stage
from names n left join public.namgate_v15_watchlist w using(domain)
left join public.namgate_checks c using(domain);

drop function public.namgate_expiring();
create function public.namgate_expiring()
returns table(domain text, score smallint, expire_date date, days_until_expiry integer, ir_status text, com_status text, checked_at timestamptz, expires_at timestamptz, stage text, expiry_source text)
language sql stable security definer set search_path='' as $$
 select q.domain,q.score,q.expire_date,q.expire_date-(now() at time zone 'Asia/Tehran')::date,
 q.ir_status,q.com_status,q.checked_at,c.expires_at,
 case when c.expires_at is not null then case when c.expires_at<=now() then 'elapsed' else 'soon' end
 when q.expire_date<(now() at time zone 'Asia/Tehran')::date then 'elapsed' else 'today' end,
 c.expiry_source
 from public.namgate_queue q join public.namgate_checks c using(domain)
 where q.domain like '%.ir' and q.score>=50 and q.ir_status='registered'
 and q.expire_date is not null
 and case when c.expires_at is not null then c.expires_at<now()+interval '24 hours'
 else q.expire_date<=(now() at time zone 'Asia/Tehran')::date end
 order by q.expire_date desc
$$;
revoke all on function public.namgate_expiring() from public;
grant execute on function public.namgate_expiring() to anon,authenticated;

drop function public.namgate_coverage();
create function public.namgate_coverage()
returns table(total bigint,checked bigint,undated bigint,unknown_count bigint,relay_checked bigint,relay_failed bigint)
language sql stable security definer set search_path='' as $$
 select count(*),count(checked_at),count(*) filter(where ir_status='registered' and expire_date is null),
 count(*) filter(where ir_status='unknown'),count(*) filter(where supplement_status in ('dated','no_date')),
 count(*) filter(where supplement_status='unavailable')
 from public.namgate_queue where domain like '%.ir'
$$;
revoke all on function public.namgate_coverage() from public;
grant execute on function public.namgate_coverage() to anon,authenticated;
