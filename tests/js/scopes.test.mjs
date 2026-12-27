// Account page repeatable folder scope fields in static/app.js (`node --test tests/js/scopes.test.mjs`).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("../../static/app.js", import.meta.url), "utf8");

function el(tag, attrs = {}) {
  const listeners = new Map();
  const children = [];
  const node = {
    tagName: tag.toUpperCase(),
    className: attrs.className || "",
    type: attrs.type || "",
    name: attrs.name || "",
    maxLength: attrs.maxLength || 0,
    placeholder: attrs.placeholder || "",
    textContent: attrs.textContent || "",
    disabled: false,
    focused: false,
    parent: null,
    dataset: {},
    attrs: new Map(Object.entries(attrs.attrs || {})),
    children,
    classList: { add() {}, remove() {}, contains: () => false },
    setAttribute(k, v) { this.attrs.set(k, String(v)); },
    getAttribute(k) { return this.attrs.get(k) ?? null; },
    hasAttribute(k) { return this.attrs.has(k); },
    addEventListener(ev, fn) {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    click() {
      if (this.disabled) return;
      for (const fn of listeners.get("click") || []) fn({ target: this, preventDefault() {} });
    },
    focus() { this.focused = true; },
    append(...kids) { for (const k of kids) this.appendChild(k); },
    appendChild(k) { k.parent = this; children.push(k); return k; },
    remove() {
      if (!this.parent) return;
      const i = this.parent.children.indexOf(this);
      if (i >= 0) this.parent.children.splice(i, 1);
      this.parent = null;
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) {
      const out = [];
      const walk = (n) => {
        for (const c of n.children) {
          if (matches(c, sel)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    },
  };
  return node;
}

function matches(node, sel) {
  if (sel === "[data-scopes]") return node.hasAttribute("data-scopes");
  if (sel === "[data-add-scope]") return node.hasAttribute("data-add-scope");
  if (sel === 'input[name="scope"]') return node.tagName === "INPUT" && node.name === "scope";
  return false;
}

function mount(lang = "fr") {
  const root = el("div");
  const box = el("div", { className: "scopes", attrs: { "data-scopes": "" } });
  const row0 = el("div", { className: "ligne" });
  const add = el("button", { className: "js scope-btn", attrs: { "data-add-scope": "" } });
  const input0 = el("input", { name: "scope", type: "text" });
  row0.append(add, input0);
  box.appendChild(row0);
  root.appendChild(box);
  const document = {
    documentElement: { lang, classList: { add() {} } },
    body: el("body"),
    querySelector: (s) => root.querySelector(s),
    querySelectorAll: (s) => root.querySelectorAll(s),
    addEventListener() {},
    createElement: (tag) => el(tag),
  };
  vm.runInNewContext(src, { document, window: { addEventListener() {} }, setTimeout, clearTimeout });
  return { box, add };
}

test("clicking + adds removable scope rows up to 16 and re-enables on removal", () => {
  const { box, add } = mount("fr");
  assert.equal(box.querySelectorAll('input[name="scope"]').length, 1);
  assert.equal(add.disabled, false);

  add.click();
  assert.equal(box.querySelectorAll('input[name="scope"]').length, 2);
  const addedRow = box.children[1];
  const [delBtn, addedInput] = addedRow.children;
  assert.equal(delBtn.textContent, "−");
  assert.equal(delBtn.getAttribute("aria-label"), "Retirer ce dossier");
  assert.equal(addedInput.name, "scope");
  assert.equal(addedInput.getAttribute("aria-label"), "Autre dossier");
  assert.equal(addedInput.focused, true);

  for (let i = 0; i < 20; i++) add.click();
  assert.equal(box.querySelectorAll('input[name="scope"]').length, 16);
  assert.equal(add.disabled, true);

  delBtn.click();
  assert.equal(box.querySelectorAll('input[name="scope"]').length, 15);
  assert.equal(add.disabled, false);
  assert.equal(add.focused, true);
});

test("English labels are used when html lang is en", () => {
  const { box, add } = mount("en");
  add.click();
  const [delBtn, addedInput] = box.children[1].children;
  assert.equal(delBtn.getAttribute("aria-label"), "Remove this folder");
  assert.equal(addedInput.getAttribute("aria-label"), "Another folder");
});
