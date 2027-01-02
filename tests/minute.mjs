import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const source = readFileSync("worker.js", "utf8")
  .replace(
    /import .*cloudflare:sockets.*/,
    "const connect=()=>{throw Error('timeout')}",
  )
  .replace(
    'import config from "./config.json";',
    "const config=" + readFileSync("config.json", "utf8") + ";",
  );
const {
  persian,
  generate,
  days,
  expiring,
  pair,
  expiryInfo,
  stage,
  expiryMessage,
  parseRelay,
} = await import(
  "data:text/javascript;base64," + Buffer.from(source).toString("base64")
);
const roots = new Set();
for (let n = 0; n < 2000; n++) {
  const p = persian(n);
  roots.add(p.word_origin);
  assert.match(p.base, /^[a-z]{5,8}$/);
  assert.equal(generate(n).length, 6);
}
assert.equal(roots.size, 3);
assert.equal(days("2027-01-02", Date.parse("2027-01-01T22:00:00Z")), 1);
assert.equal(days("2027-02-31", Date.now()), null);
const row = {
  domain: "sample.ir",
  ir_status: "registered",
  score: 50,
  days_until_expiry: 29,
  expire_date: "2027-02-04",
};
const time = Date.parse("2027-02-04T14:00:00Z");
assert.equal(stage(row, time), "today");
assert.equal(stage(row, time + 7 * 3600000), "elapsed");
assert.equal(stage({ ...row, expire_date: "2027-02-05" }, time), null);
assert.equal(stage({ ...row, expires_at: "2027-02-05T14:00:00Z" }, time), null);
assert.equal(
  stage({ ...row, expires_at: "2027-02-05T13:59:59Z" }, time),
  "soon",
);
const sent = {
  ...row,
  notified_expiry: row.expire_date,
  notified_stage: "today",
};
assert(!expiring(sent, time));
assert(expiring(sent, time + 86400000));
for (const fields of [
  { score: 49 },
  { ir_status: "unknown" },
  { ir_status: "available" },
  { expire_date: null },
])
  assert(!expiring({ ...row, ...fields }, time));
assert.match(
  expiryMessage({ ...row, expiry_source: "IRNIC" }, time),
  /ساعت نامشخص/,
);
const relay = {
  domain: row.domain,
  available: "no",
  whois: "domain: sample.ir\nexpire-date: 2027-02-04\nsource: IRNIC",
};
assert.equal(parseRelay(relay, row.domain).expire_date, row.expire_date);
assert.equal(parseRelay(relay, "wrong.ir"), null);
assert.equal(parseRelay({ ...relay, available: "yes" }, row.domain), null);
const env = {
  STATUS: { prepare: () => ({ bind: () => ({ run: () => {} }) }) },
};
for (const code of [429, 503, 404]) {
  globalThis.fetch = async () => new Response("error", { status: code });
  const p = await pair("sample", env);
  assert.equal(p.ir.status, "unknown");
  assert.equal(p.com.status, "unknown");
}
globalThis.fetch = async () =>
  new Response("", {
    status: 404,
    headers: { "Content-Type": "application/rdap+json" },
  });
assert.equal((await pair("sample", env)).com.status, "available");
console.log(
  "Passed: vocabulary, UTC dates, expiry deduplication, independent errors and RDAP.",
);
assert.equal(
  expiryInfo("domain: sample.ir\r\nexpire-date:\t2027-01-20\r\n").expire_date,
  "2027-01-20",
);
assert.equal(expiryInfo("last-updated: 2027-01-21\n").expire_date, null);
assert.equal(expiryInfo("expire-date: 2027-02-31").expire_date, null);
assert.equal(
  expiryInfo("Registry Expiry Date: 2027-02-03T00:00:00Z").expire_date,
  "2027-02-03",
);
const { flyRows, scoreDomain } = await import(
  "data:text/javascript;base64," + Buffer.from(source).toString("base64")
);
const link = (domain, age) =>
  `<tr><td><a href="https://www.flynic.net/domain/${domain}">link</a></td><td>${age} پیش</td></tr>`;
const feed = flyRows(
  link("websolo.ir", "۲ دقیقه") +
    link("late.ir", "۲۴ ساعت") +
    link("bad.ir", "دیروز") +
    link("foo.com", "۲ ثانیه"),
  200000,
);
assert.deepEqual([...feed], [["websolo.ir", 80000]]);
assert.equal(scoreDomain("websolo.ir"), 80);
assert.equal(scoreDomain("biigdata.ir"), 75);
const { collectFly, reserveAlerts } = await import(
  "data:text/javascript;base64," + Buffer.from(source).toString("base64")
);
const page1 =
  "۳ دامنه در ۲ صفحه" +
  link("websolo.ir", "۳ دقیقه") +
  link("biigdata.ir", "۵ دقیقه");
const all = await collectFly(
  Date.now(),
  async (url) =>
    new Response(
      url.includes("?")
        ? link("websolo.ir", "۳ دقیقه") + link("short.ir", "۱ ساعت")
        : page1,
    ),
);
assert.equal(all.coverage.complete, true);
assert.equal(all.rows.size, 3);
const locked = await collectFly(
  Date.now(),
  async (url) => new Response(url.includes("?") ? "ادامه لیست" : page1),
);
assert.equal(locked.coverage.reason, "login-required");
assert.equal(locked.coverage.complete, false);
assert.equal(locked.rows.size, 2);
const claims = new Set();
const mockDb = {
  prepare: () => ({ bind: (domain) => domain }),
  batch: (names) =>
    names.map((name) => {
      const changes = Number(!claims.has(name));
      claims.add(name);
      return { meta: { changes } };
    }),
};
const batch = [{ domain: "websolo.ir" }, { domain: "websolo.ir" }];
assert.equal((await reserveAlerts(mockDb, batch, 1)).length, 1);
assert.equal((await reserveAlerts(mockDb, batch, 2)).length, 0);
console.log("Passed: pagination, overlap, login wall and repeated alerts");
const { accountFly } = await import(
  "data:text/javascript;base64," + Buffer.from(source).toString("base64")
);
const envFeed = {
  FLYNIC_FEED_URL: "https://www.flynic.net/available-domains",
  FLYNIC_AUTH: "Bearer",
  FLYNIC_API_KEY: "test",
};
const timeFeed = Date.now();
const account = await accountFly(envFeed, timeFeed, async (url, opts) => {
  assert.equal(opts.redirect, "manual");
  assert.equal(opts.headers.Authorization, "Bearer test");
  const page = Number(new URL(url).searchParams.get("page") || 1);
  return Response.json({
    data: [
      {
        domain: ["websolo.ir", "biigdata.ir", "example.ir", "namgate.ir"][
          page - 1
        ],
        updated_at: timeFeed - 60000,
      },
    ],
    total: 4,
    last_page: 4,
  });
});
assert.equal(account.coverage.complete, true);
assert.equal(account.rows.size, 4);
const invalid = await accountFly(
  { ...envFeed, FLYNIC_FEED_URL: "https://flynic.net.example.com" },
  timeFeed,
  () => {
    throw Error();
  },
);
assert.equal(invalid.coverage.read, 0);
const expired = await accountFly(
  envFeed,
  timeFeed,
  async () => new Response(null, { status: 401 }),
);
assert.equal(expired.coverage.reason, "http-401");
console.log("Passed: account feed, four pages and expired access");
const { flyBrand, orderedJobs } = await import(
  "data:text/javascript;base64," + Buffer.from(source).toString("base64")
);
for (const [name, score] of Object.entries({
  websolo: 91,
  yekdana: 89,
  digitbay: 86,
  adelie: 84,
  halerang: 82,
  sodahost: 79,
  loflof: 77,
  tvscan: 75,
  biigdata: 68,
  google: 0,
  "x-yar": 0,
  abc12: 0,
})) {
  const actual = flyBrand(name + ".ir");
  assert.equal(actual.score, score, name);
  assert.ok(actual.reason);
}
assert.ok(flyBrand("paynova.ir").score >= 75);
console.log("Passed: FlyNic brand calibration and exclusions");
const sampleJobs = [{base:"plain"}, {base:"first",fly:true}, {base:"second",fly:true}];
assert.deepEqual(orderedJobs(new Map(sampleJobs.map(j=>[j.base,j]))).map(j=>j.base), ["first","plain","second"]);
assert.deepEqual(orderedJobs(new Map()), []);
assert.deepEqual(orderedJobs(new Map([["plain",sampleJobs[0]]])), [sampleJobs[0]]);
console.log("Passed: FlyNic priority without duplicated jobs");
const {wordSlot,wordList}=await import("data:text/javascript;base64,"+Buffer.from(source).toString("base64"));
const clock=Date.now();
const fixture={prepare:()=>({all:async()=>({results:[{kind:"word-eyvan",started:clock,summary:'{"ir_status":"available","com_status":"registered"}'}]})})};
const bank=await wordList(fixture,clock);
assert.equal(bank.length,24);
assert.equal(new Set(bank.map(w=>w.base)).size,24);
bank.forEach((w,i)=>{
  assert.match(w.base,/^[a-z]{5,8}$/);
  assert.equal(wordSlot(2*i).base,w.base);
  assert.equal(w.ir_status,w.base==="eyvan"?"available":"unknown");
});
assert.equal((await wordList(fixture,clock+7200000))[1].ir_status,"unknown");
console.log("Passed: Persian bank, rotation, independent status and stale results");
