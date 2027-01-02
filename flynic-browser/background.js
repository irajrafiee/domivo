// Only the dedicated tab created by a click on the extension is used.
importScripts("local-key.js");
const root = "https://my.flynic.net/available-domains";
const badge = (text) => chrome.action.setBadgeText({ text });
async function read(page) {
  const wait = async (test) => {
    for (let i = 0; i < 80; i++) {
      const found = test();
      if (found) return found;
      await new Promise((resolve) => setTimeout(resolve, 125));
    }
    throw Error("not ready");
  };
  if (location.pathname !== "/available-domains") return null;
  const numbers = (t) =>
    t.replace(/[۰-۹]/g, (c) => String(c.charCodeAt(0) - 1776));
  const current = () =>
    numbers(document.body.innerText).match(/صفحه\s+(\d+)\s+از\s+(\d+)/);
  const table = () =>
    Array.from(document.querySelectorAll("tr"), (r) =>
      r.innerText.trim().split(/\s+/),
    ).filter((a) => /^[a-z0-9-]+\.ir$/i.test(a[0]));
  await wait(() => table().length);
  if (!document.body.innerText.includes("یک روز گذشته")) return null;
  if (+(current()?.[1] || 1) !== page) {
    const old = table()[0][0];
    const button = await wait(() =>
      [...document.links].find((a) => a.hash === "#page-" + page),
    );
    button.click();
    await wait(
      () => +current()?.[1] === page && table().length && table()[0][0] !== old,
    );
  }
  const rows = table().map(([domain, len, count, unit]) => [
    domain,
    Number(numbers(count || "")) * { ثانیه: 1, دقیقه: 60, ساعت: 3600 }[unit],
  ]);
  return { pages: Number(current()?.[2] || 1), rows };
}
let busy = false;
async function tick(id) {
  if (busy) return;
  busy = true;
  try {
    const tab = await chrome.tabs.get(id);
    if (tab.url?.split("#")[0] !== root) {
      await badge("IN");
      return;
    }
    await chrome.tabs.update(id, { url: root });
    await chrome.tabs.reload(id);
    await new Promise((r) => setTimeout(r, 1500));
    let pages = 1,
      rows = [];
    for (let i = 1; i <= pages; i++) {
      const [item] = await chrome.scripting.executeScript({
        target: { tabId: id },
        func: read,
        args: [i],
      });
      if (!item.result) throw Error();
      pages = Math.min(10, item.result.pages);
      if (!Number.isInteger(pages) || pages < i || !item.result.rows.length ||
          (i < item.result.pages && item.result.rows.length !== 20)) throw Error();
      rows.push(...item.result.rows);
    }
    const response = await fetch(
      "https://namgate-v15.iraj-rafiee-maz.workers.dev/flynic/import",
      {
        method: "POST",
        redirect: "error",
        headers: { "X-Feed-Key": FEED_KEY, "Content-Type": "application/json" },
        body: JSON.stringify({ pages, rows }),
      },
    );
    if (!response.ok) throw Error();
    await badge(String(pages));
  } catch {
    await badge("!");
  } finally {
    busy = false;
  }
}
chrome.alarms.onAlarm.addListener((a) => tick(Number(a.name)));
chrome.tabs.onRemoved.addListener(async (id) => {
  if (await chrome.alarms.clear(String(id))) await badge("");
});
chrome.action.onClicked.addListener(async () => {
  if ((await chrome.alarms.getAll()).length) {
    await chrome.alarms.clearAll();
    await badge("");
    return;
  }
  const tab = await chrome.tabs.create({ url: root });
  await chrome.alarms.create(String(tab.id), { periodInMinutes: 1 });
  await badge("ON");
});
