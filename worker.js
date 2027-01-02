import { connect } from "cloudflare:sockets";
export function expiryInfo(body) {
  // Keep field names only. Contact details and DNS values never leave the parser.
  const fields = [
    ...new Set(
      [...body.matchAll(/^([a-z][a-z-]{0,40}):/gim)].map((x) =>
        x[1].toLowerCase(),
      ),
    ),
  ].sort();
  const match = body.match(
    /^(expire-date|expiry-date|expiration date|registry expiry date|expires|expires-on):[ \t]*(\d{4}[-/]\d\d[-/]\d\d)([T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:\d\d))?[ \t]*\r?$/im,
  );
  const date = match?.[2].replaceAll("/", "-");
  const stamp = match?.[3] ? Date.parse(date + "T" + match[3].slice(1)) : null;
  const valid =
    days(date, Date.now()) !== null &&
    (stamp === null || Number.isFinite(stamp));
  return {
    expire_date: valid ? (stamp === null ? date : tehranDay(stamp)) : null,
    expires_at: valid && stamp !== null ? new Date(stamp).toISOString() : null,
    expiry_source: valid ? "IRNIC" : null,
    registry_fields: fields.join(","),
  };
}
async function directIR(domain) {
  const socket = connect({ hostname: "whois.nic.ir", port: 43 });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    socket.close().catch(() => {});
  }, 5500);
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
    if (timedOut || body.length >= 65536) throw Error("truncated");
    if (/rate limit|quota|too many|access denied|limit exceeded/i.test(body))
      throw Error("rate");
    const match = body.match(/^domain:\s*(\S+)/im);
    if (match?.[1].toLowerCase() === domain)
      return {
        is_available: false,
        ...expiryInfo(body),
      };
    if (!match && /^%?\s*(?:ERROR:101: )?no entries found\.?\s*$/im.test(body))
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
  if (!res.ok) throw Error("RDAP " + res.status);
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

// Latin labels omit diacritics. Origin describes the root, not the modern compound.
export const lexicon = {
  پهلوی: [
    ["rozan", "rōzan", "روزنه و روشنایی", 2],
    ["shahr", "šahr", "سرزمین و شهر", 0],
    ["mihr", "mihr", "مهر و پیمان", 1],
    ["abzar", "abzār", "ابزار", 2],
    ["wahar", "wahār", "بهار و تازگی", 0],
    ["ganj", "ganj", "گنج و دارایی", 1],
  ],
  کهن: [
    ["sepehr", "سپهر", "آسمان و گستردگی", 2],
    ["parva", "پروا", "توجه و مراقبت", 1],
    ["soroush", "سروش", "پیام و آوا", 5],
    ["diba", "دیبا", "پارچهٔ نفیس", 4],
    ["rakhsh", "رخش", "شتاب و حرکت", 3],
    ["navid", "نوید", "خبر خوش", 5],
  ],
  معاصر: [
    ["rah", "راه", "مسیر سفر", 0],
    ["pouya", "پویا", "تحرک و رشد", 3],
    ["ava", "آوا", "صدا و موسیقی", 5],
    ["abri", "ابری", "رایانش ابری", 2],
    ["sabad", "سبد", "خرید آنلاین", 4],
    ["rial", "ریال", "خدمات مالی", 1],
  ],
};
const labels = ["سفر", "پرداخت", "فناوری", "حمل‌ونقل", "خرید", "رسانه"];
export function persian(slot) {
  const origin = Object.keys(lexicon)[slot % 3];
  const pool = lexicon[origin]
    .flatMap(([root, form, meaning, i]) =>
      ["", "yar", "no", "bin", "ban", "go", "lab", "net", "plus", "kar"].map(
        (part) => ({
          base: root + part,
          word_origin: origin,
          meaning,
          form,
          sector: Object.keys(sectors)[i],
        }),
      ),
    )
    .filter((x) => allowed(x.base + ".ir") && !/(.)\1\1/.test(x.base));
  return pool[Math.floor(slot / 3) % pool.length];
}
const wordBank = [
  ["rahyab","راه‌یاب","پیداکنندهٔ راه","برنامهٔ مسیریابی برای سفرهای جاده‌ای",0],
  ["eyvan","ایوان","فضای نیمه‌باز خانه","رزرو خانه‌های محلی با تأکید بر معماری ایرانی",0],
  ["kashane","کاشانه","خانه و جای زندگی","اجارهٔ اقامتگاه خانوادگی برای سفرهای طولانی",0],
  ["kavir","کویر","دشت خشک و بیابانی","رزرو تورهای شب‌مانی و رصد ستاره‌ها",0],
  ["pasandaz","پس‌انداز","اندوخته","برنامهٔ هدف‌گذاری برای خریدهای آینده",1],
  ["taraz","تراز","تعادل و سنجش","داشبورد مقایسهٔ درآمد و هزینهٔ ماهانه",1],
  ["sanjesh","سنجش","اندازه‌گیری","مقایسهٔ ریسک سبدهای سرمایه‌گذاری",1],
  ["darayi","دارایی","آنچه در مالکیت فرد است","ردیابی ارزش دارایی‌های شخصی",1],
  ["binish","بینش","درک و شناخت","تبدیل داده‌های فروش به گزارش مدیریتی",2],
  ["rozan","روزن","دریچهٔ کوچک","پنل یکپارچه برای دیدن وضعیت چند سرویس",2],
  ["ravesh","روش","شیوهٔ انجام کار","خودکارسازی گردش کار تیم‌های کوچک",2],
  ["payesh","پایش","بررسی پیوسته","هشدار قطعی و کندی وب‌سایت‌ها",2],
  ["tavan","توان","نیرو و ظرفیت","مدیریت مصرف برق خانه و محل کار",3],
  ["tabesh","تابش","پرتوافشانی","محاسبهٔ بازده پنل‌های خورشیدی",3],
  ["badpa","بادپا","تندرو و چابک","ارسال سریع سفارش درون‌شهری",3],
  ["rahbar","راهبر","هدایت‌کننده","هماهنگی مسیر رانندگان یک ناوگان",3],
  ["golchin","گلچین","دست‌چین و برگزیده","فروشگاه محصولات منتخب سازندگان محلی",4],
  ["baste","بسته","کالا یا هدیهٔ بسته‌بندی‌شده","سرویس جعبه‌های هدیهٔ سفارشی",4],
  ["arzan","ارزان","کم‌قیمت","موتور یافتن تخفیف و مقایسهٔ قیمت",4],
  ["kalayar","کالایار","ترکیب کالا و یار","دستیار انتخاب کالا بر اساس بودجه",4],
  ["pezhvak","پژواک","بازتاب صدا","استودیوی تولید و انتشار پادکست",5],
  ["navak","ناوک","تیر کوچک","رسانهٔ خبرهای کوتاه و هدفمند",5],
  ["ahang","آهنگ","نوا و ریتم","کشف موسیقی بر اساس حال‌وهوای شنونده",5],
  ["negar","نگار","نقش و تصویر","گالری دیجیتال برای تصویرگران مستقل",5],
].map(([base,form,meaning,use,i]) => ({
  base, form, meaning, use, word_origin: "فارسی", sector: Object.keys(sectors)[i],
})).filter(w => allowed(w.base+".ir"));

export function wordSlot(slot) {
  // Shift the first slot each round so a fixed even/odd cooldown cannot
  // permanently exclude the collection.
  const n = wordBank.length, pos = slot % (2*n+1);
  return pos < 2*n && pos%2===0 ? wordBank[pos/2] : persian(Math.floor(slot/2));
}

export async function wordList(db, now) {
  const {results} = await db.prepare(
    "SELECT kind,started,summary FROM scans WHERE kind LIKE 'word-%'"
  ).all();
  const cache = new Map(results.map(r=>[r.kind.slice(5),r]));
  return wordBank.map(w=>{
    const last=cache.get(w.base);
    const fresh=last && last.started<=now && now-last.started<7200000;
    const pair=fresh ? JSON.parse(last.summary) : {};
    return {...w, ir_score:investment(w,"ir"), com_score:investment(w,"com"),
      checked_at:last?.started || null, ir_status:pair.ir_status || "unknown",
      com_status:pair.com_status || "unknown"};
  });
}

function note(job) {
  if (job.use) return "«"+job.form+"» به معنی "+job.meaning+"؛ مناسب برای "+job.use+".";
  const { base, meaning, form, sector } = job;
  const ratio = (base.match(/[aeiou]/g) || []).length / base.length;
  if (
    !allowed(base + ".com") ||
    ratio < 0.28 ||
    ratio > 0.62 ||
    /[^aeiou]{4}|[aeiou]{4}/.test(base)
  )
    return null;
  const use = labels[Object.keys(sectors).indexOf(sector)] || "خدمات دیجیتال";
  const reason = [
    "نامی که مسافر پس از شنیدن به خاطر بسپارد، برای رزروهای تکراری مزیت دارد.",
    "کوتاهی نام، بازگویی آدرس سرویس پرداخت را برای مشتری آسان می‌کند.",
    "این ساختار برای نام محصول و نشانی کوتاه مستندات نرم‌افزار مناسب است.",
    "تلفظ روان نام به یادآوری آن در سفارش تلفنی و تبلیغات ناوگان کمک می‌کند.",
    "املای کوتاه، نوشتن نشانی فروشگاه روی بسته و جست‌وجوی مجدد را آسان می‌کند.",
    "ریتم کوتاه نام برای معرفی صوتی یک برنامه یا کانال مناسب است.",
  ][Object.keys(sectors).indexOf(sector)];
  const concept = meaning
    ? "«" + form + "» یادآور " + meaning + " است."
    : "این نام " +
      base.length.toLocaleString("fa-IR") +
      " حرفی در حوزهٔ " +
      use +
      " به لاتین ساده نوشته می‌شود.";
  return (
    concept + " " + (reason || "ریتم کوتاه نام برای معرفی شفاهی مناسب است.")
  );
}
const day = 86400000;
export function days(date, time) {
  if (!date) return null;
  const stamp = Date.parse(date + "T00:00:00Z");
  if (
    !Number.isFinite(stamp) ||
    new Date(stamp).toISOString().slice(0, 10) !== date
  )
    return null;
  return stamp / day - Math.floor(time / day);
}
const fa = (n) => n.toLocaleString("fa-IR");
const tehranDay = (time) =>
  new Date(time + 12600000).toISOString().slice(0, 10);
export function stage(row, now = Date.now()) {
  if (
    !row.domain.endsWith(".ir") ||
    row.ir_status !== "registered" ||
    !(row.score >= 50) ||
    days(row.expire_date, now) === null
  )
    return null;
  if (row.expires_at) {
    const remaining = Date.parse(row.expires_at) - now;
    return remaining <= 0 ? "elapsed" : remaining < day ? "soon" : null;
  }
  const today = tehranDay(now);
  return row.expire_date < today
    ? "elapsed"
    : row.expire_date === today
      ? "today"
      : null;
}
export function expiring(row, now = Date.now()) {
  const current = stage(row, now);
  return Boolean(
    current &&
    (row.notified_expiry !== row.expire_date || row.notified_stage !== current),
  );
}
export function parseRelay(data, dom) {
  if (
    data.domain?.toLowerCase() !== dom ||
    data.available !== "no" ||
    typeof data.whois !== "string"
  )
    return null;
  const body = data.whois;
  if (
    !/^source:[ \t]*IRNIC\s*$/im.test(body) ||
    body.match(/^domain:[ \t]*(\S+)/im)?.[1].toLowerCase() !== dom ||
    /rate limit|quota|too many|access denied/i.test(body)
  )
    return null;
  return expiryInfo(body);
}
async function supplement(w, s, now) {
  const meta = {
    supplement_at: w.supplement_at || null,
    supplement_status: w.supplement_status || null,
  };
  if (
    !w.auto_added ||
    !w.domain.endsWith(".ir") ||
    s.ir.status !== "registered" ||
    s.ir.date
  )
    return meta;
  const ttl = w.supplement_status === "no_date" ? 86400000 : 3600000;
  if (
    w.supplement_status !== "dated" &&
    now - Date.parse(w.supplement_at) < ttl
  )
    return meta;
  meta.supplement_at = new Date(now).toISOString();
  try {
    const res = await fetch(
      "https://api.whois.vu/?q=" + encodeURIComponent(w.domain),
      { signal: AbortSignal.timeout(5500), redirect: "manual" },
    );
    if (!res.ok) throw Error();
    const info = parseRelay(await res.json(), w.domain);
    if (!info) throw Error();
    meta.supplement_status = info.expire_date ? "dated" : "no_date";
    if (info.expire_date) {
      s.ir.date = info.expire_date;
      s.ir.instant = info.expires_at;
      s.ir.source = "IRNIC / WHOIS.VU";
    }
  } catch {
    meta.supplement_status = "unavailable";
  }
  return meta;
}
const dual = (r) =>
  "🇮🇷 .ir " +
  statusText(r.ir_status) +
  "  |  🌐 .com " +
  statusText(r.com_status);
function statusText(status) {
  return status === "registered"
    ? "ثبت‌شده"
    : status === "available"
      ? "آزاد"
      : "نامشخص";
}
export function expiryMessage(row, now) {
  const state = stage(row, now);
  const title =
    state === "elapsed"
      ? "🔴 تاریخ انقضا گذشته است"
      : state === "soon"
        ? "🟠 کمتر از ۲۴ ساعت تا انقضا"
        : "🟡 انقضا امروز است (ساعت نامشخص)";
  const when = row.expires_at
    ? new Date(row.expires_at).toLocaleString("fa-IR", {
        timeZone: "Asia/Tehran",
      })
    : new Date(row.expire_date + "T00:00:00Z").toLocaleDateString("fa-IR", {
        timeZone: "UTC",
      });
  return [
    "<b>NAMGATE | پایش انقضای دامنه</b>",
    "",
    "<code>" + row.domain + "</code>",
    "<b>" + title + "</b>",
    dual(row),
    "📅 تاریخ انقضا • " + when + " (تهران)",
    "⭐ امتیاز سرمایه‌گذاری • " + fa(row.score) + " از ۱۰۰",
    "منبع • " + row.expiry_source,
    "",
    "دامنه هنوز ثبت‌شده است. انقضا به معنای امکان ثبت مجدد نیست.",
    '<a href="https://www.nic.ir/">ایرنیک</a>  ·  <a href="https://namgate-v15.pages.dev/#expiry">مشاهدهٔ پایش</a>',
  ].join("\n");
}
async function notify(env, text) {
  const res = await request(
    "https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: env.TELEGRAM_CHAT_ID,
        parse_mode: "HTML",
        text,
        disable_web_page_preview: true,
      }),
    },
  );
  const reply = await res.json();
  if (!res.ok || !reply.ok)
    throw Error(
      reply.ok === false ? "Telegram rejected" : "Telegram uncertain",
    );
}
async function lookup(base, ext, env, blocked) {
  if (blocked.has(ext)) return { status: "unknown", paused: true };
  try {
    const r = await check(base + "." + ext, env);
    if (typeof r.is_available !== "boolean") throw Error();
    return {
      status: r.is_available ? "available" : "registered",
      date: r.expire_date,
      fields: r.registry_fields,
      source: r.expiry_source,
      instant: r.expires_at,
    };
  } catch (e) {
    const delay = /429|rate|quota/i.test(e.message) ? 900000 : 60000;
    blocked.add(ext);
    await env.STATUS.prepare(
      "INSERT INTO scans(kind,started) VALUES(?,?) ON CONFLICT(kind) DO UPDATE SET started=max(started,excluded.started)",
    )
      .bind("pause-" + ext, Date.now() + delay)
      .run();
    return { status: "unknown" };
  }
}
export async function pair(base, env, blocked = new Set()) {
  const [ir, com] = await Promise.all(
    ["ir", "com"].map((ext) => lookup(base, ext, env, blocked)),
  );
  return { ir, com };
}
function investment(job, ext) {
  const base = scoreDomain(job.base + "." + ext);
  if (!job.word_origin) return base;
  return Math.min(
    100,
    base + (keywords.some((k) => job.base.includes(k)) ? 0 : 20),
  );
}
async function watch(env, w, s, now) {
  const dom = w.domain;
  const score = w.investment_score ?? scoreDomain(dom);
  const meta = await supplement(w, s, now);
  const irDate = days(s.ir.date, now + 12600000);
  const row = {
    domain: dom,
    score,
    checked_at: new Date(now).toISOString(),
    ir_status: s.ir.status,
    com_status: s.com.status,
    expire_date: irDate === null ? null : s.ir.date,
    days_until_expiry: irDate,
    notified_expiry: w.notified_expiry,
    notified_stage: w.notified_stage ?? null,
    expires_at: s.ir.instant ?? null,
    ...meta,
    registry_fields: s.ir.fields ?? null,
    expiry_source: s.ir.source ?? null,
  };
  const save = () =>
    database(env, "namgate_checks?on_conflict=domain", "POST", row);
  await save();
  if (w.native) {
    const {
      notified_expiry,
      notified_stage,
      expires_at,
      supplement_at,
      supplement_status,
      domain,
      registry_fields,
      expiry_source,
      ...patch
    } = row;
    const ext = dom.split(".")[1],
      state = s[ext];
    patch.is_available =
      state.status === "unknown" ? null : state.status === "available";
    patch.expire_date = days(state.date, now) === null ? null : state.date;
    patch.days_until_expiry = ext === "ir" ? irDate : days(state.date, now);
    await database(
      env,
      "namgate_v15_watchlist?domain=eq." + dom,
      "PATCH",
      patch,
    );
  }
  if (expiring(row, now)) {
    await notify(env, expiryMessage(row, now));
    row.notified_stage = stage(row, now);
    row.notified_expiry = row.expire_date;
    await save();
    return 1;
  }
  return 0;
}
// The public list is a moving window. Never treat its update as an expiry.
export function flyRows(html, now) {
  const rows = new Map();
  for (const [tr] of html.matchAll(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi)) {
    const domain = tr
      .match(
        /href="https:\/\/www\.flynic\.net\/domain\/([a-z0-9-]+\.ir)"/i,
      )?.[1]
      ?.toLowerCase();
    const age = tr
      .replace(/[۰-۹]/g, (c) => String(c.charCodeAt(0) - 1776))
      .match(/<td>\s*(\d+)\s+(ثانیه|دقیقه|ساعت) پیش\s*<\/td>/);
    if (!domain || !age) continue;
    const seconds =
      Number(age[1]) * { ثانیه: 1, دقیقه: 60, ساعت: 3600 }[age[2]];
    if (seconds < 86400) rows.set(domain, now - seconds * 1000);
  }
  return rows;
}
export async function collectFly(time, get = request) {
  const root = "https://www.flynic.net/available-domains";
  const rows = new Map();
  let total = null,
    pages = 1,
    read = 0,
    reason = null;
  const signal = AbortSignal.timeout(10000);
  for (let page = 1; page <= pages; page++) {
    try {
      const res = await get(page === 1 ? root : root + "?page=" + page, {
        redirect: "manual",
        headers: {
          "User-Agent": "NAMGATE/1.5 (+https://namgate-v15.pages.dev)",
          Accept: "text/html",
        },
        signal,
      });
      if (!res.ok) {
        reason = "http-" + res.status;
        break;
      }
      const html = await res.text();
      if (page === 1) {
        const counts = html
          .replace(/[۰-۹]/g, (c) => String(c.charCodeAt(0) - 1776))
          .match(/([\d,٬]+) دامنه در (\d+) صفحه/);
        if (counts) {
          total = Number(counts[1].replace(/[,٬]/g, ""));
          pages = Number(counts[2]);
        }
      }
      const list = flyRows(
        html,
        Math.min(time, Date.parse(res.headers.get("date")) || time),
      );
      if (!list.size && total !== 0) {
        reason = html.includes("ادامه لیست") ? "login-required" : "no-rows";
        break;
      }
      read++;
      for (const [domain, listed] of list)
        if (listed > time - 86400000) rows.set(domain, listed);
    } catch {
      reason = "fetch-failed";
      break;
    }
  }
  return {
    rows,
    coverage: {
      total,
      pages,
      read,
      unique: rows.size,
      reason,
      complete: !reason && read === pages && rows.size === total,
    },
  };
}
function feedPage(text, time) {
  if (text.trimStart().startsWith("<")) {
    const counts = text
      .replace(/[۰-۹]/g, (c) => String(c.charCodeAt(0) - 1776))
      .match(/([\d,٬]+) دامنه در (\d+) صفحه/);
    if (!counts) throw Error();
    return {
      list: flyRows(text, time),
      total: Number(counts[1].replace(/[,٬]/g, "")),
      pages: Number(counts[2]),
    };
  }
  const payload = JSON.parse(text);
  const data = payload.data ?? payload;
  const meta = payload.meta ?? data.meta ?? data;
  const items = Array.isArray(data)
    ? data
    : (data.items ?? data.domains ?? data.data);
  if (!Array.isArray(items)) throw Error();
  const total = Number(meta.total ?? payload.total ?? items.length);
  const pages = Number(
    meta.last_page ??
      meta.total_pages ??
      meta.pages ??
      payload.last_page ??
      payload.total_pages ??
      payload.pages ??
      (items.length ? Math.ceil(total / items.length) : 1),
  );
  if (
    !Number.isSafeInteger(total) ||
    total < 0 ||
    !Number.isSafeInteger(pages) ||
    pages < 1
  )
    throw Error();
  const list = new Map();
  for (const item of items) {
    const domain = String(item.domain ?? item.name ?? "").toLowerCase();
    const raw = item.released_at ?? item.updated_at ?? item.listed_at;
    const stamp =
      typeof raw === "number" ? raw * (raw < 1e12 ? 1000 : 1) : Date.parse(raw);
    if (
      !/^[a-z0-9-]{1,63}\.ir$/.test(domain) ||
      !Number.isFinite(stamp) ||
      stamp > time + 60000
    )
      throw Error();
    if (stamp > time - 86400000) list.set(domain, Math.min(time, stamp));
  }
  return { list, total, pages };
}
export async function accountFly(env, time, get = request) {
  const rows = new Map();
  let total = null,
    pages = 1,
    read = 0,
    reason = null;
  try {
    const url = new URL(env.FLYNIC_FEED_URL);
    if (
      url.protocol !== "https:" ||
      url.port ||
      url.username ||
      url.password ||
      !/(^|\.)flynic\.(net|ir)$/.test(url.hostname)
    )
      throw Error();
    const headers = { Accept: "application/json, text/html" };
    if (env.FLYNIC_API_KEY) {
      if (env.FLYNIC_AUTH === "X-API-Key")
        headers["X-API-Key"] = env.FLYNIC_API_KEY;
      else if (env.FLYNIC_AUTH === "Bearer")
        headers.Authorization = "Bearer " + env.FLYNIC_API_KEY;
      else throw Error();
    }
    const signal = AbortSignal.timeout(18000);
    for (let p = 1; p <= pages; p++) {
      if (p > 1) url.searchParams.set("page", String(p));
      const res = await get(url.href, {
        headers,
        redirect: "manual",
        signal,
        cache: "no-store",
      });
      if (!res.ok) {
        reason = "http-" + res.status;
        break;
      }
      const page = feedPage(await res.text(), time);
      if (p === 1) {
        total = page.total;
        pages = page.pages;
      }
      if (page.pages !== pages || page.total !== total) {
        reason = "list-changed";
        break;
      }
      if (total && !page.list.size) {
        reason = "empty-page";
        break;
      }
      for (const [domain, stamp] of page.list) rows.set(domain, stamp);
      read++;
    }
  } catch {
    reason = "configuration-or-response";
  }
  return {
    rows,
    coverage: {
      source: "account",
      total,
      pages,
      read,
      unique: rows.size,
      reason,
      complete: !reason && read === pages && rows.size === total,
    },
  };
}

// Reusable naming cues, never full-domain overrides.
const brandCues = [
  [10, "web code app bot cloud dev", "خدمات دیجیتال"],
  [12, "solo plus nova pro", "برند مستقل"],
  [10, "yek tak", "تمایز محصول"],
  [10, "dana kala yar", "فروشگاه ایرانی"],
  [10, "digit smart tech", "محصولات فناوری"],
  [10, "bay shop cart buy", "بازار آنلاین"],
  [8, "hal rang art negar", "هنر و طراحی"],
  [6, "soda", "تجارت"],
  [7, "host server net", "میزبانی و شبکه"],
  [8, "tv film vid", "رسانه"],
  [7, "scan lab", "ابزار بررسی"],
  [14, "data", "تحلیل داده"],
  [10, "pay fin cash fund", "خدمات مالی"],
  [9, "safar trip tour inn", "گردشگری"],
  [9, "bar ride ship pik", "حمل‌ونقل"],
  [9, "sun volt eco", "انرژی"],
  [8, "ava gol mah rooz shad", "برند فارسی"],
].flatMap(([points, words, use]) =>
  words.split(" ").map((word) => ({ word, points, use })),
);
export function flyBrand(domain) {
  if (!allowed(domain) || !domain.endsWith(".ir"))
    return { score: 0, reason: "خارج از معیار نام‌گذاری" };
  const name = domain.slice(0, -3);
  const vowels = (name.match(/[aeiou]/g) || []).length;
  const easy =
    vowels / name.length >= 0.25 &&
    vowels / name.length <= 0.7 &&
    !/[^aeiou]{4}/.test(name);
  const confusing = /([a-z])\1\1|ii|uu/.test(name);
  const repeat = /^([a-z]{3,4})\1$/.test(name);
  const soft = /^[aeiou][^aeiou][aeiou][^aeiou](ie|ia|io|a|o)$/.test(name);
  const matches = brandCues
    .filter((c) => name.startsWith(c.word) || name.endsWith(c.word))
    .sort((a, b) => b.word.length - a.word.length);
  const first = matches.find((c) => name.startsWith(c.word));
  const last = matches.find(
    (c) =>
      name.endsWith(c.word) &&
      (!first || c.word.length + first.word.length <= name.length),
  );
  const cues = [first, last].filter(Boolean);
  const market = Math.min(
    22,
    cues.reduce((n, c) => n + c.points, 0),
  );
  const score = Math.min(
    100,
    43 +
      3 * (9 - name.length) +
      (easy ? 12 : 0) +
      (confusing ? -4 : 8) +
      market +
      (repeat ? 5 : soft ? 12 : 0),
  );
  const reason = [
    repeat
      ? "تکرار دو بخش یکسان، به‌خاطر سپردن نام را آسان می‌کند."
      : soft
        ? "شروع و پایان صدادار، تلفظ نرمی برای برندهای مد و زیبایی می‌سازد."
        : easy
          ? "توزیع حروف صدادار، تلفظ نام را روان می‌کند."
          : "نام کوتاه است، ولی تلفظ حروف کنار هم را باید آزمود.",
    ...cues.map((c) => "«" + c.word + "» به " + c.use + " اشاره دارد."),
    confusing ? "تکرار حروف خطر اشتباه تایپی دارد." : "",
  ]
    .filter(Boolean)
    .join(" ");
  return { score, reason };
}
async function refreshScores(db, time) {
  if (await db.prepare("SELECT 1 FROM scans WHERE kind='fly-brand-v1'").first())
    return;
  const { results } = await db
    .prepare("SELECT domain,score FROM flynic WHERE listed>?")
    .bind(time - 86400000)
    .all();
  const updates = results
    .map((r) => [r.domain, flyBrand(r.domain).score])
    .filter(([, s], i) => s !== results[i].score);
  for (let i = 0; i < updates.length; i += 200) {
    await db
      .prepare(
        "UPDATE flynic SET score=json_extract(j.value,'$[1]'),checked=0,status='unknown' FROM json_each(?) j WHERE domain=json_extract(j.value,'$[0]')",
      )
      .bind(JSON.stringify(updates.slice(i, i + 200)))
      .run();
  }
  await db
    .prepare(
      "INSERT OR IGNORE INTO scans(kind,started) VALUES('fly-brand-v1',?)",
    )
    .bind(time)
    .run();
}

function archiveFly(db, rows) {
  const entries = Array.from(rows, ([domain, listed]) => [
    domain,
    listed,
    flyBrand(domain).score,
  ]);
  const ops = [];
  for (let i = 0; i < entries.length; i += 200) {
    ops.push(
      db
        .prepare(
          "INSERT OR IGNORE INTO flynic(domain,listed,score) SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]'),json_extract(value,'$[2]') FROM json_each(?)",
        )
        .bind(JSON.stringify(entries.slice(i, i + 200))),
    );
  }
  return ops;
}
async function ingestFly(env, time) {
  const account = env.FLYNIC_FEED_URL ? await accountFly(env, time) : null;
  const { rows, coverage } = account?.coverage.read
    ? account
    : await collectFly(time);
  if (!coverage.source) coverage.source = "public";
  if (account && !account.coverage.read)
    coverage.accountError = account.coverage.reason;

  const db = env.STATUS;
  const ops = [
    db.prepare("DELETE FROM flynic WHERE listed<=?").bind(time - 86400000),
  ];
  ops.push(...archiveFly(db, rows));
  ops.push(
    db
      .prepare(
        "INSERT OR REPLACE INTO scans(kind,started,summary) VALUES('fly-attempt',?,?)",
      )
      .bind(time, JSON.stringify(coverage)),
  );
  if (coverage.read)
    ops.push(
      db
        .prepare(
          "INSERT OR REPLACE INTO scans(kind,started,summary) VALUES('fly-feed',?,?)",
        )
        .bind(time, String(rows.size)),
    );
  for (let i = 0; i < ops.length; i += 75) await db.batch(ops.slice(i, i + 75));
}
export async function reserveAlerts(db, rows, time) {
  if (!rows.length) return [];
  const claims = await db.batch(
    rows.map((r) =>
      db
        .prepare(
          "INSERT OR IGNORE INTO domain_alerts(domain,claimed,state) VALUES(?,?,'pending')",
        )
        .bind(r.domain, time),
    ),
  );
  return rows.filter((_, i) => claims[i].meta.changes === 1);
}
// Give one queued FlyNic name the first registry request. Keep all other
// jobs in order and share the same cooldown and alert locks.
export function orderedJobs(jobs) {
  const list = [...jobs.values()];
  const i = list.findIndex(job => job.fly);
  if (i > 0) list.unshift(...list.splice(i, 1));
  return list;
}

export async function run(env, time, manual = false) {
  const slot = Math.floor(time / 60000) + (manual ? 37 : 0),
    min = Number(env.MIN_SCORE_ALERT || config.min_score_alert);
  const queue = manual
    ? []
    : await database(
        env,
        "namgate_queue?order=checked_at.asc.nullsfirst,domain.asc&limit=4",
      );
  const regular = generate(Math.floor(slot / 6))[slot % 6];
  let second = { base: regular.domain.split(".")[0], sector: regular.sector };
  if (!manual && slot % 2 === 0) {
    const [old] = await database(
      env,
      "found_domains?select=domain,sector&is_available=eq.true&word_origin=is.null&order=checked_at.asc.nullsfirst&limit=1&checked_at=lt." +
        new Date(time - 3600000).toISOString(),
    );
    if (old) second = { base: old.domain.split(".")[0], sector: old.sector };
  }
  const jobs = new Map();
  if (config.modules.sector_opportunities) jobs.set(second.base, second);
  const pick = wordSlot(slot);
  jobs.set(pick.base, pick);
  for (const [index, w] of queue.entries()) {
    if (index > 0 && (index >= 3 || w.supplement_at || !w.auto_added)) break;
    const base = w.domain.split(".")[0];
    jobs.set(base, {
      ...(jobs.get(base) || { base, sector: w.sector, private: true }),
      watch: w,
    });
  }
  const result = { checked: 0, found: [], alerts: 0, errors: [], pairs: [] };
  const pauses = await env.STATUS.prepare(
    "SELECT kind FROM scans WHERE kind LIKE 'pause-%' AND started>?",
  )
    .bind(time)
    .all();
  const blocked = new Set(pauses.results.map((r) => r.kind.slice(6)));
  let selected = [];
  if (!manual) {
    await refreshScores(env.STATUS, time);
    if (!blocked.has("ir")) {
      selected = (
        await env.STATUS.prepare(
          "SELECT domain FROM flynic WHERE listed>? AND (checked<? OR (status='unknown' AND checked<?)) AND score>0 AND (score>=? OR (checked=0 AND domain IN (SELECT domain FROM domain_alerts WHERE state='sent'))) ORDER BY checked,score DESC,listed DESC LIMIT 2",
        )
          .bind(time - 86400000, time - 3600000, time - 300000, min)
          .all()
      ).results;
      for (const fly of selected) {
        const base = fly.domain.split(".")[0];
        jobs.set(base, { ...jobs.get(base), base, fly: true, private: false });
      }
    }
  }
  const batch = [],
    pending = [];
  for (const job of orderedJobs(jobs)) {
    const { base, sector } = job;
    if ((job.watch || job.fly) && blocked.has("ir")) continue;
    const s = await pair(base, env, blocked);
    const shared = {
      ir_status: s.ir.status,
      com_status: s.com.status,
      checked_at: new Date().toISOString(),
    };
    if (job.use) {
      await env.STATUS.prepare(
        "INSERT INTO scans(kind,started,summary) VALUES(?,?,?) ON CONFLICT(kind) DO UPDATE SET started=excluded.started,summary=excluded.summary WHERE started<excluded.started"
      ).bind("word-"+base, Date.parse(shared.checked_at), JSON.stringify(shared)).run()
        .catch(()=>result.errors.push("word-cache"));
    }
    if (!job.private) result.pairs.push({ base, ...shared });
    if (job.watch) {
      try {
        result.alerts += await watch(env, job.watch, s, time);
      } catch {
        result.errors.push("watchlist");
      }
    }
    if (!allowed(base + ".ir")) continue;
    const previous = await database(
      env,
      "found_domains?select=domain,alert_sent,sector,word_origin,ai_note,score&domain=in.(" +
        base +
        ".ir," +
        base +
        ".com)",
    );
    for (const extension of ["ir", "com"]) {
      const domain = base + "." + extension,
        state = s[extension],
        prev = previous.find((r) => r.domain === domain);
      const available =
        state.status === "unknown" ? null : state.status === "available";
      if (available === null)
        result.errors.push(job.private ? "watchlist" : domain);
      else result.checked++;
      if (job.private && !prev && !(domain === job.watch.domain && available))
        continue;
      const fromFly =
        extension === "ir" && (job.fly || prev?.word_origin === "فلای‌نیک");
      if (job.fly && !prev && (!fromFly || flyBrand(domain).score < min))
        continue;
      const score = fromFly
        ? flyBrand(domain).score
        : prev?.word_origin && !job.word_origin
          ? prev.score
          : investment(job, extension);
      const row = {
        ...shared,
        domain,
        extension,
        sector: sector || prev?.sector || null,
        demand_percent: sectors[sector || prev?.sector]?.[0] ?? null,
        score,
        is_available: available,
        expire_date: days(state.date, time) === null ? null : state.date,
        days_until_expiry: days(state.date, time),
        registrar_url: registrar(domain),
        word_origin: fromFly
          ? "فلای‌نیک"
          : job.word_origin || prev?.word_origin || null,
        ai_note: fromFly
          ? prev?.ai_note || null
          : note(job) || prev?.ai_note || null,
        alert_sent: available === false ? false : prev?.alert_sent || false,
      };
      batch.push(row);
      if (available && score >= min) {
        result.found.push(domain);
        if (!manual && !row.alert_sent) pending.push(row);
      }
    }
  }
  const save = (rows) =>
    database(env, "found_domains?on_conflict=domain", "POST", rows);
  if (batch.length) await save(batch);
  const registered = batch.filter((r) => r.is_available === false);
  if (registered.length)
    await env.STATUS.batch(
      registered.map((r) =>
        env.STATUS.prepare(
          "DELETE FROM domain_alerts WHERE domain=? AND claimed<?",
        ).bind(r.domain, time - 86400000),
      ),
    );
  const claimed = await reserveAlerts(env.STATUS, pending, time);
  if (claimed.length) {
    const text = claimed
      .map((r) => {
        const price =
          estimate(r.score, r.domain).toLocaleString("fa-IR") +
          (r.extension === "ir" ? " تومان" : " دلار");
        return [
          "🟢 <code>" + r.domain + "</code>  •  <b>آزاد در زمان بررسی</b>",
          dual(r),
          "⭐ " +
            fa(r.score) +
            " از ۱۰۰  ·  " +
            branding(r.score) +
            "  ·  " +
            (r.word_origin || "ترکیبی"),
          ...(r.word_origin === "فلای‌نیک"
            ? ["🔎 " + flyBrand(r.domain).reason]
            : []),
          "💰 ارزش تخمینی • " + price,
          '<a href="' + r.registrar_url + '">بررسی و ثبت</a>',
        ].join("\n");
      })
      .join("\n\n");
    try {
      await notify(env, "<b>NAMGATE | فرصت‌های ثبت</b>\n\n" + text);
      result.alerts++;
      await env.STATUS.batch(
        claimed.map((r) =>
          env.STATUS.prepare(
            "UPDATE domain_alerts SET state='sent' WHERE domain=? AND claimed=?",
          ).bind(r.domain, time),
        ),
      );
      await save(claimed.map((r) => ({ ...r, alert_sent: true })));
    } catch (e) {
      // Only a definitive Telegram rejection is safe to retry.
      if (e.message === "Telegram rejected")
        await env.STATUS.batch(
          claimed.map((r) =>
            env.STATUS.prepare(
              "DELETE FROM domain_alerts WHERE domain=? AND claimed=? AND state='pending'",
            ).bind(r.domain, time),
          ),
        );
      result.errors.push("telegram");
    }
  }
  for (const fly of selected) {
    const checked = result.pairs.find((p) => p.base + ".ir" === fly.domain);
    if (checked)
      await env.STATUS.prepare(
        "UPDATE flynic SET checked=?,status=? WHERE domain=?",
      )
        .bind(
          time,
          checked.ir_status,
          fly.domain,
        )
        .run();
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
    .bind(kind, now, now - (kind === "cron" ? 45000 : 60000))
    .run();
  if (!lock.meta.changes) return null;
  const busy = await env.STATUS.prepare(
    "INSERT INTO scans(kind,started) VALUES('busy',?) ON CONFLICT(kind) DO UPDATE SET started=excluded.started WHERE started<=?",
  )
    .bind(now, now - 90000)
    .run();
  if (!busy.meta.changes) return null;
  let result;
  try {
    result = await run(env, now, manual);
  } finally {
    await env.STATUS.prepare(
      "DELETE FROM scans WHERE kind='busy' AND started=?",
    )
      .bind(now)
      .run();
  }

  const summary = { ...result, finished: Date.now() };
  await env.STATUS.prepare(
    "UPDATE scans SET finished=?,summary=? WHERE kind=? AND started=?",
  )
    .bind(summary.finished, JSON.stringify(summary), kind, now)
    .run();
  return summary;
}
async function browserFeed(req, env) {
  const key = req.headers.get("X-Feed-Key");
  if (!key || key.length !== 72) return json({}, 403);
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(key),
  );
  const hash = Array.from(new Uint8Array(digest), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
  const db = env.STATUS,
    now = Date.now();
  if (
    !(await db
      .prepare("SELECT 1 FROM scans WHERE kind='fly-auth' AND summary=?")
      .bind(hash)
      .first())
  )
    return json({}, 403);
  const { pages, rows } = await req.json();
  if (
    !Number.isInteger(pages) ||
    !Array.isArray(rows) ||
    !rows.length ||
    rows.length > 10000 ||
    pages !== Math.ceil(rows.length / 20)
  )
    return json({}, 400);
  const items = new Map();
  for (const row of rows) {
    if (!Array.isArray(row)) return json({}, 400);
    const [domain, age] = row;
    if (
      typeof domain !== "string" ||
      !/^([a-z0-9-]{1,63})\.ir$/.test(domain) ||
      !Number.isInteger(age) ||
      age < 0 ||
      age >= 86400
    )
      return json({}, 400);
    items.set(domain, now - age * 1000);
  }
  const coverage = {
    pages,
    read: pages,
    total: rows.length,
    unique: items.size,
    complete: items.size === rows.length,
  };
  const ops = [];
  ops.push(...archiveFly(db, items));
  ops.push(
    db
      .prepare(
        "INSERT OR REPLACE INTO scans(kind,started,summary) VALUES('fly-browser',?,?)",
      )
      .bind(now, JSON.stringify(coverage)),
  );
  let added = 0;
  for (let i = 0; i < ops.length; i += 75)
    for (const r of await db.batch(ops.slice(i, i + 75)))
      added += r.meta.changes;
  return json({ ...coverage, added: added - 1 });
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
      if (path === "/words" && req.method === "GET")
        return json(await wordList(env.STATUS, Date.now()));
      if (path === "/flynic/import" && req.method === "POST")
        return await browserFeed(req, env);
      if (path === "/flynic") {
        const feed = await env.STATUS.prepare(
          "SELECT started,summary FROM scans WHERE kind='fly-feed'",
        ).first();
        const cutoff = Date.now() - 86400000;
        const { results } = await env.STATUS.prepare(
          "SELECT domain,score,checked,listed FROM flynic WHERE listed>? AND checked>? AND status='available' AND score>=? ORDER BY score DESC",
        )
          .bind(
            cutoff,
            Date.now() - 7200000,
            Number(env.MIN_SCORE_ALERT || config.min_score_alert),
          )
          .all();
        const attempt = await env.STATUS.prepare(
          "SELECT started,summary FROM scans WHERE kind='fly-attempt'",
        ).first();
        const browser = await env.STATUS.prepare(
          "SELECT started,summary FROM scans WHERE kind='fly-browser'",
        ).first();
        const archive = await env.STATUS.prepare(
          "SELECT domain,listed,score,checked,status FROM flynic WHERE listed>? ORDER BY listed DESC, domain",
        )
          .bind(cutoff)
          .all();
        return json({
          archive: archive.results.map((r) => ({
            ...r,
            eligible: allowed(r.domain),
            status: r.checked > Date.now() - 7200000 ? r.status : "unknown",
          })),
          browser: browser
            ? { at: browser.started, ...JSON.parse(browser.summary) }
            : null,
          feed,
          coverage: attempt
            ? { at: attempt.started, ...JSON.parse(attempt.summary) }
            : null,
          items: results.map((r) => ({
            ...r,
            reason: flyBrand(r.domain).reason,
            toman: estimate(r.score, r.domain),
            register: registrar(r.domain),
          })),
        });
      }
      if (path === "/status") {
        const last = await env.STATUS.prepare(
          "SELECT finished FROM scans WHERE finished IS NOT NULL ORDER BY finished DESC LIMIT 1",
        ).first();
        const [cron, telegram, queue] = await Promise.all([
          env.STATUS.prepare("SELECT finished,summary FROM scans WHERE kind='cron'").first(),
          env.STATUS.prepare("SELECT MAX(CASE WHEN state='sent' THEN claimed END) AS lastSentClaim, COUNT(CASE WHEN state='pending' THEN 1 END) AS pending FROM domain_alerts").first(),
          env.STATUS.prepare("SELECT COUNT(*) AS waiting FROM flynic WHERE listed>? AND score>=75 AND (checked=0 OR status='unknown' OR checked<?)")
            .bind(Date.now()-86400000, Date.now()-7200000).first(),
        ]);
        const pairs=JSON.parse(cron?.summary || "{}")?.pairs || [];
        const answered=ext=>pairs.filter(p=>["available","registered"].includes(p[ext+"_status"])).length;
        return json({ finished:last?.finished || null, cron:cron?.finished || null,
          sample:pairs.length, ir:answered("ir"), com:answered("com"),
          telegram, waiting:queue.waiting });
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
          { retry: prev.started + 60000, previous: JSON.parse(prev.summary) },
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
    ctx.waitUntil(
      (async () => {
        try {
          await ingestFly(env, Date.now());
        } catch {
          console.error("flynic ingestion failed");
        }
        if (!(await scan(env, "cron"))) {
          await new Promise((r) => setTimeout(r, 15000));
          await scan(env, "cron-retry");
        }
      })(),
    );
  },
};
