import { connect } from "cloudflare:sockets";
async function directIR(domain) {
  const socket = connect({ hostname: "whois.nic.ir", port: 43 });
  const timer = setTimeout(() => socket.close().catch(() => {}), 9000);
  try {
    await socket.opened;
    const writer = socket.writable.getWriter();
    await writer.write(new TextEncoder().encode(domain + "\r\n"));
    const reader = socket.readable.getReader();
    let body = "";
    while (body.length < 65536) {
      const { done, value } = await reader.read();
      if (done) break;
      body += new TextDecoder().decode(value);
    }
    const match = body.match(/^domain:\s*(\S+)/im);
    if (match?.[1].toLowerCase() === domain)
      return {
        is_available: false,
        expire_date:
          body.match(/^expire-date:\s*(\d{4}-\d\d-\d\d)/im)?.[1] || null,
      };
    if (/^%?\s*(?:ERROR:101: )?no entries found\.?\s*$/im.test(body))
      return { is_available: true, expire_date: null };
    throw Error("WHOIS inconclusive " + body.length);
  } finally {
    clearTimeout(timer);
    socket.close().catch(() => {});
  }
}
import config from "./config.json";
const sectors = {
  tourism_hospitality: [88, "tour stay trip inn"],
  fintech_payments: [85, "pay fin cash fund"],
  cloud_saas_ai: [84, "ai data code bot"],
  ev_energy_logistics: [82, "volt ev ride eco"],
  ecommerce_delivery: [80, "shop buy cart ship"],
  streaming_media: [74, "cast play tune vid"],
};
const TRADEMARK_CAUTION_TERMS = (
  "google alphabet microsoft apple amazon meta facebook instagram whatsapp youtube tiktok " +
  "twitter netflix spotify disney hulu twitch zoom slack github openai chatgpt gemini " +
  "paypal visa mastercard stripe binance bitcoin uber airbnb booking expedia tesla " +
  "samsung sony adobe oracle ibm intel nvidia cloudflare shopify ebay walmart nike " +
  "digikala snapp tap30 tapsi divar aparat filimo namava zarinpal irancell hamrahaval"
).split(" ");
const caution = (name) =>
  TRADEMARK_CAUTION_TERMS.some((term) => name.includes(term));
const keywords = Object.values(sectors)
  .flatMap(([, words]) => words.split(" "))
  .concat(
    "rah",
    "safar",
    "arz",
    "rial",
    "abr",
    "web",
    "bar",
    "sun",
    "kala",
    "pik",
    "ava",
    "film",
  );
const rules = config.domain_rules;
function allowed(domain) {
  const name = domain.split(".")[0];
  return (
    /^[a-z]+\.(com|ir)$/.test(domain) &&
    config.extensions.includes(domain.split(".")[1]) &&
    name.length >= rules.min_length &&
    name.length <= rules.max_length &&
    !caution(name)
  );
}

export function scoreDomain(domain) {
  const [name, ext] = domain.toLowerCase().split(".");
  const ratio = (name.match(/[aeiou]/g) || []).length / name.length;
  const length = Math.max(0, 30 - 5 * Math.abs(name.length - 5));
  const sound =
    ratio >= 0.3 && ratio <= 0.6 ? 20 : ratio >= 0.2 && ratio <= 0.7 ? 10 : 0;
  const keyword = keywords.some((k) => name.includes(k)) ? 20 : 0;
  const penalty =
    15 * Number(name.includes("-")) +
    15 * Number(/\d/.test(name)) +
    100 * Number(caution(name));
  return Math.max(
    0,
    length +
      (ext === "com" ? 30 : ext === "ir" ? 20 : 0) +
      sound +
      keyword -
      penalty,
  );
}

const roots = [
  ["rah", "inn", "trip", "tour", "stay", "safar"],
  ["fin", "pay", "arz", "cash", "fund", "rial"],
  ["ai", "bot", "code", "data", "abr", "web"],
  ["ev", "eco", "volt", "ride", "bar", "sun"],
  ["buy", "cart", "shop", "ship", "kala", "pik"],
  ["vid", "cast", "tune", "play", "ava", "film"],
];
const words = [
  "yar nav rah ban gasht rooz now bin go joy map hub fly",
  "yar ban kar pouya sada now plus win box lab net kit",
  "yar kar nav bin lab hub pad box kit net mind now",
  "rah yar nav ro ban bar pak go sun map van pod",
  "yar ban ro bin now pak bar go box hub net run",
  "yar bin nav ro now gol lab box hub mix pod art",
];
export function generate(slot) {
  return Object.keys(sectors).map((sector, i) => {
    const pool = roots[i]
      .flatMap((a) =>
        words[i]
          .split(" ")
          .filter((b) => a !== b)
          .map((b) => a + b),
      )
      .filter(
        (n) =>
          n.length <= 7 && allowed(n + ".ir") && scoreDomain(n + ".ir") >= 75,
      );
    const ext = config.extensions[(slot + i) % 2];
    return {
      sector,
      domain: pool[(Math.floor(slot / 2) + i * 5) % pool.length] + "." + ext,
    };
  });
}
function estimate(score, domain) {
  if (domain.endsWith(".com"))
    return Math.round(500 * 2 ** ((score - 75) / 10));
  const short = Math.max(0, 8 - domain.split(".")[0].length);
  return (
    100000 *
    Math.round(
      score < 85
        ? Math.min(90, 25 + Math.max(0, score - 75) * 6 + short * 4)
        : Math.min(250, 80 + (score - 85) * 9 + short * 12),
    )
  );
}
function branding(score) {
  return score >= 85 ? "ممتاز" : score >= 80 ? "قوی" : "خوب";
}
function registrar(domain) {
  return domain.endsWith(".ir")
    ? "https://www.nic.ir/"
    : "https://www.namecheap.com/domains/registration/results/?domain=" +
        domain;
}
const request = (url, opts = {}) =>
  fetch(url, { signal: AbortSignal.timeout(12000), ...opts });

export async function check(domain, env) {
  if (domain.endsWith(".ir")) return directIR(domain);
  const res = await request(
    "https://rdap.verisign.com/com/v1/domain/" + domain,
    { redirect: "manual" },
  );
  if (
    res.status === 404 &&
    res.headers.get("content-type")?.includes("application/rdap+json")
  ) {
    const body = await res.text();
    if (!body.trim() || JSON.parse(body).errorCode === 404)
      return { is_available: true, expire_date: null };
  }
  const data = await res.json();
  if (!res.ok || data.ldhName?.toLowerCase() !== domain)
    throw Error("RDAP " + res.status);
  const event = data.events?.find((e) => e.eventAction === "expiration");
  return {
    is_available: false,
    expire_date: event?.eventDate?.slice(0, 10) || null,
  };
}

async function database(env, path, method = "GET", body) {
  const key = env.SUPABASE_ANON_KEY;
  const res = await request(
    new URL("/functions/v1/namgate-v15-store/" + path, env.SUPABASE_URL),
    {
      method,
      redirect: "manual",
      body: JSON.stringify(body),
      headers: {
        "x-gateway": env.STORE_SECRET,
        apikey: key,
        Authorization: "Bearer " + key,
        "Content-Type": "application/json",
        Prefer:
          method === "POST"
            ? "resolution=merge-duplicates,return=representation"
            : "return=minimal",
      },
    },
  );
  if (!res.ok) throw Error("Supabase " + res.status);
  return method === "PATCH" ? null : res.json();
}

async function alertDomain(row, env) {
  const { domain, score, extension, registrar_url } = row;
  const price =
    estimate(score, domain).toLocaleString("fa-IR") +
    (extension === "ir" ? " تومان" : " دلار");
  const text = [
    "<b>NAMGATE · " + domain + "</b>",
    "امتیاز " + score + " · " + branding(score),
    "ارزش تقریبی " + price,
    '<a href="' + registrar_url + '">بررسی و ثبت</a>',
  ].join("\n");
  const res = await request(
    "https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: env.TELEGRAM_CHAT_ID,
        parse_mode: "HTML",
        text,
      }),
    },
  );
  if (!res.ok || !(await res.json()).ok) throw Error("Telegram " + res.status);
}

export async function run(env, time, manual = false) {
  const min = Number(env.MIN_SCORE_ALERT || config.min_score_alert);
  if (!Number.isInteger(min) || min < 0 || min > 100)
    throw Error("MIN_SCORE_ALERT");
  const watch = manual
    ? []
    : await database(
        env,
        "namgate_v15_watchlist?select=domain,sector&order=checked_at.asc.nullsfirst,domain.asc&limit=2",
      );
  const candidates = config.modules.sector_opportunities
    ? generate(manual ? Math.floor(time / 300000) : Math.floor(time / 3600000))
    : [];
  const jobs = new Map(candidates.map((x) => [x.domain, x]));
  for (const x of watch) jobs.set(x.domain, { ...x, watched: true });
  const result = { found: [], checked: 0, alerts: 0, errors: [] };
  for (const { domain, sector, watched } of jobs.values()) {
    const filter = "?domain=eq." + domain;
    const checked_at = new Date().toISOString();
    try {
      if (watched)
        await database(env, "namgate_v15_watchlist" + filter, "PATCH", {
          checked_at,
        });
      if (!allowed(domain)) continue;
      const score = scoreDomain(domain);
      if (!watched && score < min) continue;
      const state = await check(domain, env);
      result.checked++;
      const row = {
        domain,
        extension: domain.split(".")[1],
        sector,
        demand_percent: sectors[sector]?.[0] ?? null,
        score,
        checked_at,
        registrar_url: registrar(domain),
        ...state,
      };
      if (!state.is_available) row.alert_sent = false;
      if (watched)
        await database(env, "namgate_v15_watchlist" + filter, "PATCH", row);
      if (!state.is_available || score < min) {
        await database(env, "found_domains" + filter, "PATCH", row);
        continue;
      }
      const [saved] = await database(
        env,
        "found_domains?on_conflict=domain",
        "POST",
        row,
      );
      result.found.push(domain);
      if (manual) continue;
      if (
        !saved.alert_sent &&
        !(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID)
      )
        continue;
      if (!saved.alert_sent) {
        await alertDomain(row, env);
        await database(env, "found_domains" + filter, "PATCH", {
          alert_sent: true,
        });
        result.alerts++;
      }
      if (watched)
        await database(env, "namgate_v15_watchlist" + filter, "PATCH", {
          alert_sent: true,
        });
    } catch (error) {
      result.errors.push(watched ? "watchlist" : domain);
      console.warn(
        domain,
        error.name,
        /^(Supabase|RDAP|WHOIS|Telegram) \d+$/.test(error.message)
          ? error.message
          : "check failed",
      );
    }
  }
  return result;
}

const headers = {
  "Access-Control-Allow-Origin": "https://namgate-v15.pages.dev",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Cache-Control": "no-store",
};
const json = (data, status = 200) => Response.json(data, { headers, status });
async function scan(env, kind) {
  const now = Date.now(),
    manual = kind === "public";
  const lock = await env.STATUS.prepare(
    "INSERT INTO scans(kind,started) VALUES(?,?) ON CONFLICT(kind) DO UPDATE SET started=excluded.started WHERE started<=?",
  )
    .bind(kind, now, now - (manual ? 300000 : 60000))
    .run();
  if (!lock.meta.changes) return null;
  const result = await run(env, now, manual);
  const summary = { ...result, finished: Date.now() };
  await env.STATUS.prepare(
    "UPDATE scans SET finished=?,summary=? WHERE kind=? AND started=?",
  )
    .bind(summary.finished, JSON.stringify(summary), kind, now)
    .run();
  return summary;
}
export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (req.method === "OPTIONS") return new Response(null, { headers });
    if (path === "/sectors")
      return json(
        Object.entries(sectors).map(([sector, [demand_percent]]) => ({
          sector,
          demand_percent,
        })),
      );
    try {
      if (path === "/status") {
        const last = await env.STATUS.prepare(
          "SELECT finished FROM scans WHERE finished IS NOT NULL ORDER BY finished DESC LIMIT 1",
        ).first();
        return json({ finished: last?.finished || null });
      }
      if (req.method !== "POST") return json({}, 404);
      if (path === "/scan") {
        if (
          req.headers.get("Origin") !==
            headers["Access-Control-Allow-Origin"] ||
          req.headers.get("Content-Type") !== "application/json"
        )
          return json({}, 403);
        const data = await scan(env, "public");
        if (data) return json(data);
        const prev = await env.STATUS.prepare(
          "SELECT started,summary FROM scans WHERE kind='public'",
        ).first();
        return json(
          { retry: prev.started + 300000, previous: JSON.parse(prev.summary) },
          429,
        );
      }
      if (
        path !== "/run" ||
        !env.RUN_SECRET ||
        req.headers.get("Authorization") !== "Bearer " + env.RUN_SECRET
      )
        return json({}, 401);
      const data = await scan(env, "admin");
      return json(data || {}, data ? 200 : 429);
    } catch (e) {
      console.error(e.name);
      return json({ error: "scan failed" }, 502);
    }
  },
  scheduled(event, env, ctx) {
    ctx.waitUntil(scan(env, "cron"));
  },
};
