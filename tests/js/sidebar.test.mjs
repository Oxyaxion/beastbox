// Sidebar resize handle in static/app.js: pointer drag widens/shrinks within [180, min(640, 50% viewport)],
// saves to localStorage on release, resets on double-click or Home/Escape, and steps by 24 px with arrow keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("../../static/app.js", import.meta.url), "utf8");

function runSidebar({ innerWidth = 1440, startWidth = 304, left = 24, blocked = false } = {}) {
  const store = new Map();
  const vars = new Map();
  const htmlClasses = new Set();
  const handleClasses = new Set();
  const handleListeners = new Map();
  let curWidth = startWidth;
  let captured = null;

  const aside = {
    getBoundingClientRect: () => ({ left, width: curWidth }),
  };
  const handle = {
    previousElementSibling: aside,
    classList: {
      add: (c) => handleClasses.add(c),
      remove: (c) => handleClasses.delete(c),
      contains: (c) => handleClasses.has(c),
    },
    setPointerCapture: (id) => { captured = id; },
    addEventListener(type, fn) {
      if (!handleListeners.has(type)) handleListeners.set(type, []);
      handleListeners.get(type).push(fn);
    },
  };
  const html = {
    lang: "fr",
    dataset: {},
    classList: {
      add: (c) => htmlClasses.add(c),
      remove: (c) => htmlClasses.delete(c),
    },
    style: {
      setProperty: (k, v) => {
        vars.set(k, v);
        if (k === "--cote") curWidth = Number.parseInt(v, 10);
      },
      removeProperty: (k) => {
        vars.delete(k);
        if (k === "--cote") curWidth = startWidth;
      },
    },
  };
  const doc = {
    documentElement: html,
    body: { addEventListener() {} },
    querySelector: (sel) => (sel === "[data-cote-poignee]" ? handle : null),
    querySelectorAll: () => [],
    addEventListener() {},
  };
  const localStorage = {
    getItem: (k) => { if (blocked) throw new Error("blocked"); return store.get(k) ?? null; },
    setItem: (k, v) => { if (blocked) throw new Error("blocked"); store.set(k, String(v)); },
    removeItem: (k) => { if (blocked) throw new Error("blocked"); store.delete(k); },
  };
  const win = { innerWidth, addEventListener() {}, isSecureContext: false };
  vm.runInNewContext(src, {
    document: doc,
    window: win,
    localStorage,
    location: { href: "https://x.alpha.example/web/files/", pathname: "/web/files/" },
    history: { pushState() {} },
    setTimeout,
    clearTimeout,
  });

  const emit = (type, evt = {}) => {
    for (const fn of handleListeners.get(type) || []) {
      fn({ preventDefault() {}, ...evt });
    }
  };
  return {
    emit,
    setViewport: (w) => { win.innerWidth = w; },
    cote: () => vars.get("--cote"),
    stored: () => store.get("bb-cote"),
    active: () => handleClasses.has("actif") && htmlClasses.has("redim-cote"),
    captured: () => captured,
  };
}

test("drag widens and shrinks sidebar, clamps to bounds, and persists on release", () => {
  const s = runSidebar({ innerWidth: 1440, startWidth: 304, left: 24 });
  s.emit("pointerdown", { button: 0, pointerId: 7 });
  assert.equal(s.captured(), 7);
  assert.equal(s.active(), true);
  // Drag to 440 px width (clientX = 24 + 440)
  s.emit("pointermove", { clientX: 464 });
  assert.equal(s.cote(), "440px");
  assert.equal(s.stored(), undefined, "not persisted until drag ends");
  s.emit("pointerup");
  assert.equal(s.active(), false);
  assert.equal(s.stored(), "440");

  // Clamped at lower bound (180 px) and upper bound (min(960, 50% viewport)).
  s.emit("pointerdown", { button: 0, pointerId: 8 });
  s.emit("pointermove", { clientX: 50 });
  assert.equal(s.cote(), "180px");
  s.setViewport(2560);
  s.emit("pointermove", { clientX: 1500 });
  assert.equal(s.cote(), "960px");
  s.setViewport(1000);
  s.emit("pointermove", { clientX: 1200 });
  assert.equal(s.cote(), "500px");
  s.emit("pointerup");
  assert.equal(s.stored(), "500");
});

test("click without moving does not overwrite storage; double-click resets", () => {
  const s = runSidebar({ startWidth: 304 });
  s.emit("pointerdown", { button: 0, pointerId: 1 });
  s.emit("pointerup");
  assert.equal(s.stored(), undefined);
  // Secondary mouse button is ignored.
  s.emit("pointerdown", { button: 2, pointerId: 2 });
  assert.equal(s.active(), false);

  // Resize then double-click resets both CSS var and storage.
  s.emit("pointerdown", { button: 0, pointerId: 3 });
  s.emit("pointermove", { clientX: 424 });
  s.emit("pointerup");
  assert.equal(s.stored(), "400");
  s.emit("dblclick");
  assert.equal(s.cote(), undefined);
  assert.equal(s.stored(), undefined);
});

test("keyboard arrows resize by 24 px and Home/Escape reset; storage errors are tolerated", () => {
  const s = runSidebar({ startWidth: 304, blocked: true });
  s.emit("keydown", { key: "ArrowRight" });
  assert.equal(s.cote(), "328px");
  s.emit("keydown", { key: "ArrowLeft" });
  assert.equal(s.cote(), "304px");
  s.emit("keydown", { key: "Home" });
  assert.equal(s.cote(), undefined);
  s.emit("keydown", { key: "ArrowRight" });
  assert.equal(s.cote(), "328px");
  s.emit("keydown", { key: "Escape" });
  assert.equal(s.cote(), undefined);
});
