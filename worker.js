import config from "./config.json";

const sectors = {
  tourism_hospitality: [88, "tour stay trip inn"],
  fintech_payments: [85, "pay fin cash fund"],
  cloud_saas_ai: [84, "ai data code bot"],
  ev_energy_logistics: [82, "volt ev ride eco"],
  ecommerce_delivery: [80, "shop buy cart ship"],
  streaming_media: [74, "cast play tune vid"]
};
const endings = "ora ino iva uno ela ona aro ilo via io zen ava".split(" ");
const TRADEMARK_CAUTION_TERMS = (
  "google alphabet microsoft apple amazon meta facebook instagram whatsapp youtube tiktok " +
  "twitter netflix spotify disney hulu twitch zoom slack github openai chatgpt gemini " +
  "paypal visa mastercard stripe binance bitcoin uber airbnb booking expedia tesla " +
  "samsung sony adobe oracle ibm intel nvidia cloudflare shopify ebay walmart nike " +
  "digikala snapp tap30 tapsi divar aparat filimo namava zarinpal irancell hamrahaval"
).split(" ");
const caution = name => TRADEMARK_CAUTION_TERMS.some(term => name.includes(term));
const keywords = Object.values(sectors).flatMap(([, words]) => words.split(" "));
const rules = config.domain_rules;
function allowed(domain) {
  const name = domain.split(".")[0];
  return /^[a-z]+\.(com|ir)$/.test(domain) && config.extensions.includes(domain.split(".")[1])
    && name.length >= rules.min_length && name.length <= rules.max_length && !caution(name);
}

export function scoreDomain(domain) {
  const [name, ext] = domain.toLowerCase().split(".");
  const ratio = (name.match(/[aeiou]/g) || []).length / name.length;
  const length = Math.max(0, 30 - 5 * Math.abs(name.length - 5));
  const sound = ratio >= .3 && ratio <= .6 ? 20 : ratio >= .2 && ratio <= .7 ? 10 : 0;
  const keyword = keywords.some(k => name.includes(k)) ? 20 : 0;
  const penalty = 15 * Number(name.includes("-")) + 15 * Number(/\d/.test(name))
    + 100 * Number(caution(name));
  return Math.max(0, length + (ext === "com" ? 30 : ext === "ir" ? 20 : 0)
    + sound + keyword - penalty);
}

export function generate(slot) {
  return Object.entries(sectors).map(([sector, [, words]], i) => {
    const pool = words.split(" ").flatMap(root => endings.flatMap(end =>
      config.extensions.map(ext => root + end + "." + ext))).filter(allowed);
    return { sector, domain: pool[(slot + i) % pool.length] };
  });
}
function estimate(score, ext, rate) {
  const usd = Math.round((ext === "com" ? 500 : 100) * 2 ** ((score - 75) / 10));
  return { usd, toman: rate > 0 ? Math.round(usd * rate) : null };
}
function branding(score) {
  return score >= 90 ? "ممتاز" : score >= 80 ? "قوی" : "قابل بررسی";
}
function registrar(domain) {
  return domain.endsWith(".ir") ? "https://www.nic.ir/Domain_Registration"
    : "https://www.namecheap.com/domains/registration/results/?domain=" + domain;
}
const request = (url, opts = {}) => fetch(url, { signal: AbortSignal.timeout(12000), ...opts });

export async function check(domain, env) {
  if (domain.endsWith(".ir")) {
    const url = new URL("/check", env.IR_WHOIS_PROXY_URL);
    url.searchParams.set("domain", domain);
    const res = await request(url, {redirect:"error", headers:{"X-Proxy-Secret":env.PROXY_SECRET || ""}});
    if (!res.ok) throw Error("WHOIS " + res.status);
    const data = await res.json();
    if (data.domain !== domain || typeof data.available !== "boolean") throw Error("unknown WHOIS");
    return {is_available:data.available, expire_date:data.expire_date || null};
  }
  const res = await request("https://rdap.org/domain/" + domain, {
    headers:{Accept:"application/rdap+json, application/json"}
  });
  const data = await res.json();
  if (res.status === 404 && data.errorCode === 404) return {is_available:true, expire_date:null};
  if (!res.ok || data.ldhName?.toLowerCase() !== domain) throw Error("RDAP " + res.status);
  const event = data.events?.find(e => e.eventAction === "expiration");
  return {is_available:false, expire_date:event?.eventDate?.slice(0,10) || null};
}

async function database(env, path, method = "GET", body) {
  const key = env.SUPABASE_SERVICE_ROLE_KEY;
  const res = await request(new URL("/rest/v1/" + path, env.SUPABASE_URL), {
    method, redirect:"error", body:JSON.stringify(body),
    headers:{apikey:key, Authorization:"Bearer " + key, "Content-Type":"application/json",
      Prefer:method === "POST" ? "resolution=merge-duplicates,return=representation" : "return=minimal"}
  });
  if (!res.ok) throw Error("Supabase " + res.status);
  return method === "PATCH" ? null : res.json();
}

async function alertDomain(row, env) {
  const {domain, score, extension, registrar_url} = row;
  const {usd,toman} = estimate(score, extension, Number(env.USD_TOMAN));
  const text = [
    "<b>NAMGATE · " + domain + "</b>",
    "امتیاز " + score + " · " + branding(score),
    "ارزش تقریبی " + usd + " دلار" + (toman ? " / " + toman + " تومان" : ""),
    '<a href="' + registrar_url + '">بررسی و ثبت</a>'
  ].join("\n");
  const res = await request("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage", {
    method:"POST", headers:{"Content-Type":"application/json"},
    body:JSON.stringify({chat_id:env.TELEGRAM_CHAT_ID, parse_mode:"HTML", text})
  });
  if (!res.ok || !(await res.json()).ok) throw Error("Telegram " + res.status);
}

export async function run(env, time) {
  const min = Number(env.MIN_SCORE_ALERT || config.min_score_alert);
  if (!Number.isInteger(min) || min < 0 || min > 100) throw Error("MIN_SCORE_ALERT");
  const watch = await database(env,"domain_watchlist?select=domain,sector&order=checked_at.asc.nullsfirst,domain.asc&limit=2");
  const candidates = config.modules.sector_opportunities ? generate(Math.floor(time / 3600000)) : [];
  const jobs = new Map(candidates.map(x => [x.domain,x]));
  for (const x of watch) jobs.set(x.domain,{...x, watched:true});
  const result = {checked:0, alerts:0, errors:[]};
  for (const {domain, sector, watched} of jobs.values()) {
    const filter = "?domain=eq." + domain;
    const checked_at = new Date().toISOString();
    try {
      if (watched) await database(env,"domain_watchlist"+filter,"PATCH",{checked_at});
      if (!allowed(domain)) continue;
      const score = scoreDomain(domain);
      if (!watched && score < min) continue;
      const state = await check(domain, env);
      result.checked++;
      const row = {domain, extension:domain.split(".")[1], sector,
        demand_percent:sectors[sector]?.[0] ?? null, score, checked_at,
        registrar_url:registrar(domain), ...state};
      if (!state.is_available) row.alert_sent = false;
      if (watched) await database(env,"domain_watchlist"+filter,"PATCH",row);
      if (!state.is_available || score < min) {
        await database(env,"found_domains"+filter,"PATCH",row);
        continue;
      }
      const [saved] = await database(env,"found_domains?on_conflict=domain","POST",row);
      if (!saved.alert_sent) {
        await alertDomain(row,env);
        await database(env,"found_domains"+filter,"PATCH",{alert_sent:true});
        result.alerts++;
      }
      if (watched) await database(env,"domain_watchlist"+filter,"PATCH",{alert_sent:true});
    } catch (error) {
      result.errors.push(domain);
      console.warn(domain, error.name, /^(Supabase|RDAP|WHOIS|Telegram) \d+$/.test(error.message) ? error.message : "check failed");
    }
  }
  return result;
}

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (path === "/sectors") return Response.json(Object.entries(sectors).map(
      ([sector,[demand_percent]]) => ({sector,demand_percent})));
    if (path !== "/run" || req.method !== "POST") return new Response("Not found",{status:404});
    if (!env.RUN_SECRET || req.headers.get("Authorization") !== "Bearer " + env.RUN_SECRET)
      return new Response("Unauthorized",{status:401});
    return Response.json(await run(env,Date.now()));
  },
  scheduled(event, env, ctx) {
    ctx.waitUntil(run(env,event.scheduledTime).then(result => console.log(result)));
  }
};
