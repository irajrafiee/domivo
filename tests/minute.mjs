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
const { persian, generate, days, expiring, pair, expiryInfo } = await import(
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
assert(expiring(row));
for (const fields of [
  { score: 49 },
  { days_until_expiry: 30 },
  { days_until_expiry: -1 },
  { notified_expiry: row.expire_date },
  { ir_status: "unknown" },
])
  assert(!expiring({ ...row, ...fields }));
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
