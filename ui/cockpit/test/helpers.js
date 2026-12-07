// Shared test helpers: a minimal stand-in for the browser's document.
//
// It supports only the calls the package is allowed to make. Anything that
// would parse a string as HTML throws.
"use strict";
const path = require("node:path");
const pkg = (name) => require(path.join(__dirname, "..", "glassbox", name));

const { createApp } = pkg("app.js");
const createSampleClient = pkg("sample-client.js");
const sampleData = pkg("sample-data.js");

class Text {
  constructor(value) { this.text = String(value); }
}

class Element {
  constructor(tag) {
    this.tag = tag;
    this.attributes = new Map();
    this.listeners = new Map();
    this.children = [];
  }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  addEventListener(event, handler) { this.listeners.set(event, handler); }
  appendChild(child) { this.children.push(child); return child; }
  removeChild(child) { this.children.splice(this.children.indexOf(child), 1); }
  get firstChild() { return this.children[0] || null; }
  set innerHTML(_) { throw new Error("innerHTML must not be used"); }
  set outerHTML(_) { throw new Error("outerHTML must not be used"); }
  insertAdjacentHTML() { throw new Error("insertAdjacentHTML must not be used"); }
}

const fakeDocument = () => ({
  createElement: (tag) => new Element(tag),
  createTextNode: (value) => new Text(value),
});

function elements(root, wanted = () => true) {
  const found = [];
  const visit = (node) => {
    if (!(node instanceof Element)) return;
    if (wanted(node)) found.push(node);
    node.children.forEach(visit);
  };
  visit(root);
  return found;
}

const hasClass = (name) => (el) => (el.attributes.get("class") || "").split(" ").includes(name);
const byClass = (root, name) => elements(root, hasClass(name));
const byTag = (root, tag) => elements(root, (el) => el.tag === tag);

// All visible text, in order.
function textOf(node) {
  return node instanceof Text ? node.text : node.children.map(textOf).join("");
}

const NOW = new Date("2026-11-28T15:00:00Z");

function start({ data = sampleData(), client, clock = () => NOW } = {}) {
  const root = new Element("div");
  const source = client || createSampleClient(data, clock);
  const app = createApp({ client: source, root, document: fakeDocument(), clock });
  return {
    root, data, client: source,
    async show(hash) { await app.show(hash); return root; },
  };
}

// Every address the app has, for the boxes in the data.
function allRoutes(data) {
  const routes = ["", "#/overview", "#/logs", "#/activity", "#/specs", "#/audit", "#/settings",
    "#/nowhere"];
  for (const box of data.boxes) {
    const tail = encodeURIComponent(box.project) + "/" + encodeURIComponent(box.name);
    routes.push("#/box/" + tail, "#/logs/" + tail, "#/specs/" + tail);
  }
  return routes;
}

module.exports = {
  pkg, Element, Text, fakeDocument, elements, byClass, byTag, textOf, start, allRoutes,
  createSampleClient, sampleData, createApp, NOW,
};
