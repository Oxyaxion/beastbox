// Favorite toggle in static/app.js: in a folder listing (meta[name="dav"]), starring/unstarring refreshes the listing
// and sidebar favorites immediately and restores focus to the moved star button; on /web/favorites (no dav meta), it
// toggles in place so an accidental unstar can be undone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("../../static/app.js", import.meta.url), "utf8");

function makeBtn(details, pressed) {
  const attrs = new Map([["aria-pressed", String(pressed)]]);
  const btn = {
    disabled: false,
    focused: false,
    textContent: pressed ? "★" : "☆",
    getAttribute: (k) => attrs.get(k) ?? null,
    setAttribute: (k, v) => attrs.set(k, String(v)),
    focus() { this.focused = true; },
    closest(sel) {
      if (sel === "[data-etoile]") return btn;
      if (sel === "[data-details]") return row;
      return null;
    },
  };
  const row = {
    dataset: { details },
    querySelector: (sel) => (sel === "[data-etoile]" ? btn : null),
  };
  return { row, btn };
}

function runApp({ dav, initialItems, refreshedItems }) {
  const listeners = new Map();
  let items = initialItems.map((x) => makeBtn(x.details, x.pressed));
  let replacedContenu = false, replacedFavs = false;
  const oldContenu = { replaceWith() { replacedContenu = true; items = refreshedItems.map((x) => makeBtn(x.details, x.pressed)); } };
  const oldFavs = { replaceWith() { replacedFavs = true; } };
  const freshDoc = {
    querySelector(sel) {
      if (sel === "[data-contenu]") return { kind: "fresh-contenu" };
      if (sel === "[data-favs]") return { kind: "fresh-favs" };
      return null;
    },
    querySelectorAll: () => [],
  };
  const metas = { csrf: "tok-1", dav: dav ?? null, drop: null };
  const doc = {
    documentElement: { lang: "en", classList: { add() {} }, dataset: {} },
    body: { addEventListener() {} },
    querySelector(sel) {
      const m = sel.match(/^meta\[name="(.+)"\]$/);
      if (m) return metas[m[1]] !== null ? { content: metas[m[1]] } : null;
      if (sel === "[data-contenu]") return oldContenu;
      if (sel === "[data-favs]") return oldFavs;
      return null;
    },
    querySelectorAll(sel) {
      if (sel === "[data-details]") return items.map((x) => x.row);
      return [];
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
  };
  const calls = [];
  const ctx = {
    document: doc,
    window: { addEventListener() {}, isSecureContext: false },
    location: { href: "https://x.alpha.example/web/files/F/", pathname: "/web/files/F/", assign() {}, reload() {} },
    history: { pushState() {} },
    URLSearchParams,
    DOMParser: class { parseFromString() { return freshDoc; } },
    setTimeout, clearTimeout,
    fetch: async (url, opts) => {
      calls.push({ url, method: opts?.method || "GET", body: opts?.body ? opts.body.toString() : null });
      if (url === "/web/favorite") return { ok: true, status: 303, type: "opaqueredirect" };
      return { ok: true, status: 200, text: async () => "<html></html>" };
    },
  };
  vm.runInNewContext(src, ctx);
  async function clickStar(index) {
    const target = items[index].btn;
    for (const fn of listeners.get("click") || []) {
      await fn({ target, button: 0, preventDefault() {} });
    }
  }
  return {
    clickStar,
    get calls() { return calls; },
    get items() { return items; },
    get replacedContenu() { return replacedContenu; },
    get replacedFavs() { return replacedFavs; },
  };
}

test("folder listing refreshes immediately on star click and restores focus to the moved item", async () => {
  const app = runApp({
    dav: "/web/dav/F/",
    initialItems: [
      { details: "/web/view/F/a.txt", pressed: false },
      { details: "/web/view/F/z.txt", pressed: false },
    ],
    refreshedItems: [
      { details: "/web/view/F/z.txt", pressed: true },
      { details: "/web/view/F/a.txt", pressed: false },
    ],
  });
  await app.clickStar(1);
  assert.equal(app.calls.length, 2);
  assert.equal(app.calls[0].url, "/web/favorite");
  assert.equal(app.calls[0].body, "csrf=tok-1&path=F%2Fz.txt&on=1");
  assert.equal(app.calls[1].url, "https://x.alpha.example/web/files/F/");
  assert.equal(app.replacedContenu, true);
  assert.equal(app.replacedFavs, true);
  assert.equal(app.items[0].btn.focused, true);
  assert.equal(app.items[1].btn.focused, false);
});

test("folder listing handles item moving off the current page without throwing", async () => {
  const app = runApp({
    dav: "/web/dav/F/",
    initialItems: [{ details: "/web/view/F/page2.txt", pressed: false }],
    refreshedItems: [{ details: "/web/view/F/other.txt", pressed: false }],
  });
  await app.clickStar(0);
  assert.equal(app.replacedContenu, true);
  assert.equal(app.items[0].btn.focused, false);
});

test("favorites page toggles star in place without replacing the listing, while refreshing sidebar favs", async () => {
  const app = runApp({
    dav: null,
    initialItems: [{ details: "/web/view/F/z.txt", pressed: true }],
    refreshedItems: [],
  });
  await app.clickStar(0);
  assert.equal(app.calls.length, 2);
  assert.equal(app.calls[0].url, "/web/favorite");
  assert.equal(app.calls[0].body, "csrf=tok-1&path=F%2Fz.txt&on=0");
  assert.equal(app.calls[1].url, "https://x.alpha.example/web/files/F/");
  assert.equal(app.replacedContenu, false);
  assert.equal(app.replacedFavs, true);
  assert.equal(app.items[0].btn.getAttribute("aria-pressed"), "false");
  assert.equal(app.items[0].btn.textContent, "☆");
  assert.equal(app.items[0].btn.disabled, false);
});
