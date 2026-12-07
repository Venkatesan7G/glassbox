// Negative tests: text from a box cannot become markup, and the package opens
// no door of its own (SEC-6).
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const t = require("./helpers.js");

const { h, mount, cleanText } = t.pkg("safe-dom.js");

const PAYLOAD = "\"'><img src=x onerror=alert(1)><script>alert(2)</script>";
// fields whose value selects how something is shown
const CHOICES = new Set(["state", "tier", "intended_tier", "health", "class", "outcome", "kind",
  "status", "result", "to_kind", "change", "stream"]);

// Puts the payload in front of every string, including names used as keys.
function poison(value, skip, key) {
  if (typeof value === "string") return skip.has(key) ? value : PAYLOAD + value;
  if (Array.isArray(value)) return value.map((v) => poison(v, skip, key));
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => {
    // "project/box" keys of the sample data follow the renamed boxes
    const name = k.includes("/") ? k.split("/").map((p) => PAYLOAD + p).join("/") : k;
    return [name, poison(v, skip, k)];
  }));
}

const ALLOWED_TAGS = new Set(["a", "button", "code", "dd", "div", "dl", "dt", "h1", "h2", "h3",
  "header", "input", "label", "li", "main", "nav", "ol", "p", "pre", "section", "small", "span",
  "strong", "table", "tbody", "td", "th", "thead", "tr", "ul"]);

function assertInert(root, where) {
  for (const el of t.elements(root)) {
    assert.ok(ALLOWED_TAGS.has(el.tag), where + ": element " + el.tag);
    for (const [name, value] of el.attributes) {
      assert.ok(!name.startsWith("on"), where + ": attribute " + name);
      assert.ok(!value.includes("<"), where + ": markup in " + name);
      if (name === "href") assert.match(value, /^#\//, where);
    }
  }
}

for (const [label, skip] of [["free text", CHOICES], ["every value", new Set()]]) {
  test("injection through " + label + " stays text on every page", async () => {
    const data = poison(t.sampleData(), skip);
    const ui = t.start({ data });
    let shownAsText = 0;
    for (const route of t.allRoutes(data)) {
      const root = await ui.show(route);
      assertInert(root, route);
      if (t.textOf(root).includes("<script>alert(2)</script>")) shownAsText += 1;
      assert.ok(!t.textOf(root).includes("This page cannot be shown"), route);
    }
    // the payload really reached the pages, as characters
    assert.ok(shownAsText >= 6, "only " + shownAsText + " pages showed the payload");
  });
}

test("box page links built from hostile names lead back to that box", async () => {
  const data = poison(t.sampleData(), CHOICES);
  const ui = t.start({ data });
  const root = await ui.show("#/overview");
  const links = t.byTag(root, "a").map((a) => a.attributes.get("href"))
    .filter((href) => href.startsWith("#/box/"));
  assert.ok(links.length >= data.boxes.length);
  const page = await ui.show(links[0]);
  assert.ok(t.textOf(page).includes("Box: " + data.boxes[0].project));
});

test("an error message from outside is shown as text", async () => {
  const sample = t.createSampleClient(t.sampleData());
  const ui = t.start({ client: { ...sample, getSettings: () => Promise.reject(new Error(PAYLOAD)) } });
  const root = await ui.show("#/settings");
  assertInert(root, "error page");
  assert.ok(t.textOf(root).includes(PAYLOAD));
});

test("h() refuses elements, attributes, links and handlers that could run code", () => {
  for (const tag of ["script", "img", "iframe", "style", "link", "svg", "form", "object"]) {
    assert.throws(() => h(tag, null), tag);
  }
  for (const props of [
    { onclick: "alert(1)" }, { style: "x" }, { src: "x" }, { srcdoc: "x" }, { id: "x" },
    { href: "javascript:alert(1)" }, { href: "https://evil.example" }, { href: "//evil.example" },
    { type: "submit" }, { on: { click: "alert(1)" } }, { on: { load: () => {} } },
  ]) {
    assert.throws(() => h("a", props), JSON.stringify(props));
  }
});

test("data cannot pass itself off as an element", () => {
  const forged = JSON.parse('{"tag":"script","attributes":{},"handlers":{},"children":["x"]}');
  assert.throws(() => h("p", null, forged));
  assert.throws(() => mount(new t.Element("div"), forged, t.fakeDocument()));
});

test("hidden and direction-changing characters are made visible", () => {
  assert.equal(cleanText("a\u202Eb\u001B[2J\u0000\u200B"), "a[U+202E]b[U+001B][2J[U+0000][U+200B]");
  assert.equal(cleanText("x\uD800y"), "x[U+D800]y");
  assert.equal(cleanText("ok \u{1F600}\n\ttab"), "ok \u{1F600}\n\ttab");
  assert.match(cleanText("a".repeat(5000)), /\(1000 more characters not shown\)$/);
});

test("a name that cannot go into an address does not break the page", async () => {
  const data = t.sampleData();
  data.boxes[0].name = "bad\uD800name";
  const root = await t.start({ data }).show("#/logs");
  assert.ok(!t.textOf(root).includes("This page cannot be shown"));
});

const dir = path.join(__dirname, "..", "glassbox");
const files = fs.readdirSync(dir);
const read = (name) => fs.readFileSync(path.join(dir, name), "utf8");

test("the code never turns strings into markup or code", () => {
  const banned = [/innerHTML/, /outerHTML/, /insertAdjacentHTML/, /document\.write/,
    /\beval\s*\(/, /new Function/, /DOMParser/, /createContextualFragment/,
    /set(Timeout|Interval)\s*\(\s*["'`]/];
  for (const name of files.filter((f) => f.endsWith(".js"))) {
    for (const pattern of banned) assert.doesNotMatch(read(name), pattern, name);
  }
});

test("SEC-6: no server, no network connection and no login of its own", () => {
  const banned = [/\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /EventSource/, /sendBeacon/,
    /require\(\s*["'](node:)?(http|https|net|dgram|tls)["']\s*\)/, /\.listen\s*\(/,
    /localStorage|sessionStorage|document\.cookie/, /type:\s*["']password["']/];
  for (const name of files) {
    for (const pattern of banned) assert.doesNotMatch(read(name), pattern, name);
  }
});

test("the package is a plain Cockpit package", () => {
  const manifest = JSON.parse(read("manifest.json"));
  assert.equal(manifest.menu.index.label, "glassbox");
  assert.doesNotMatch(manifest["content-security-policy"], /unsafe|\*|https?:/);

  const html = read("index.html");
  // no inline script, style or handler
  assert.doesNotMatch(html, /<script(?![^>]*\ssrc=)/i);
  assert.doesNotMatch(html, /<style|\sstyle=|\son[a-z]+=/i);
  const references = [...html.matchAll(/(?:src|href)="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(references.filter((r) => r === "../base1/cockpit.js").length, 1);
  for (const reference of references.filter((r) => r !== "../base1/cockpit.js")) {
    assert.ok(files.includes(reference), "missing file " + reference);
  }
  for (const name of files.filter((f) => f.endsWith(".js"))) {
    assert.ok(references.includes(name), name + " is not loaded");
  }
});

test("the scripts start in a browser-like page without require or module", () => {
  const vm = require("node:vm");
  const crash = new t.Element("div");
  const root = new t.Element("div");
  const listeners = {};
  const window = {
    location: { hash: "" },
    addEventListener: (name, handler) => { listeners[name] = handler; },
  };
  const document = { ...t.fakeDocument(), getElementById: (id) => ({ crash, app: root })[id] };
  const context = vm.createContext({ window, document });
  const scripts = [...read("index.html").matchAll(/<script src="([^"./][^"]*)"/g)].map((m) => m[1]);
  assert.ok(scripts.length >= 8);
  for (const name of scripts) vm.runInContext(read(name), context, { filename: name });
  return new Promise((resolve) => setImmediate(resolve)).then(() => {
    assert.equal(crash.textContent, undefined);
    assert.match(t.textOf(root), /Sample data\./);
    assert.match(t.textOf(root), /Overview/);
    // FAIL-1: a later script error is put on screen
    listeners.error({ message: "boom" });
    assert.match(crash.textContent, /had an error.*What to do: reload.*boom/);
  });
});
