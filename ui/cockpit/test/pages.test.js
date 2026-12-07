// What the pages must show (TRN-2, TRN-3, TRN-4, USE-2, USE-3, FAIL-1,
// FAIL-3, FAIL-4).
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const t = require("./helpers.js");

const { parseRoute } = t.pkg("app.js");
const { assertClient, METHODS } = t.pkg("client.js");
const text = t.pkg("text.js");

const shown = async (ui, route) => t.textOf(await ui.show(route));
const settle = () => new Promise((resolve) => setImmediate(resolve));
const badges = (root) => t.byClass(root, "badge").map(t.textOf);

test("addresses", () => {
  assert.deepEqual(parseRoute(""), { page: "overview", project: undefined, box: undefined });
  assert.deepEqual(parseRoute("#/box/a%2Fb/c"), { page: "box", project: "a/b", box: "c" });
  for (const bad of ["#/box", "#/box/a", "#/audit/a/b", "#/x", "#/box/%/a", "#/logs/a/b/c"]) {
    assert.equal(parseRoute(bad).page, "unknown", bad);
  }
});

test("every DESIGN 11.2 page can be opened and says it shows sample data", async () => {
  const ui = t.start();
  for (const route of t.allRoutes(ui.data)) {
    const page = await shown(ui, route);
    assert.match(page, /Sample data\. Nothing on this page comes from your machine/, route);
    assert.ok(!page.includes("This page cannot be shown"), route);
  }
  for (const title of ["Overview", "Logs", "Activity map", "Specs", "Audit", "Settings"]) {
    const root = await ui.show("#/" + title.split(" ")[0].toLowerCase());
    assert.equal(t.textOf(t.byTag(root, "h1")[0]), title);
  }
});

test("only a source that says it is the core removes the sample notice", async () => {
  const sample = t.createSampleClient(t.sampleData());
  const notice = async (info) => t.byClass(await t.start({ client: { ...sample, info } })
    .show(""), "sample").length;
  assert.equal(await notice(() => ({ source: "core" })), 0);
  assert.equal(await notice(() => ({})), 1);
  assert.equal(await notice(() => { throw new Error("no"); }), 1);
});

test("FAIL-3: an unavailable source is shown on every page with since when", async () => {
  const ui = t.start();
  for (const route of t.allRoutes(ui.data)) {
    const page = await shown(ui, route);
    assert.match(page, /File activity is unavailable since 2026-11-28 14:02:00 UTC/, route);
    assert.match(page, /Apps keep running/, route);
  }
});

test("FAIL-3: not knowing is not shown as fine", async () => {
  for (const health of [null, {}, { sources: [] }, { sources: [null] }]) {
    const data = t.sampleData();
    data.health = health;
    assert.match(await shown(t.start({ data }), ""), /cannot tell whether activity is being recorded/,
      JSON.stringify(health));
  }
  const sample = t.createSampleClient(t.sampleData());
  const client = { ...sample, getHealth: () => Promise.reject(new Error("socket closed")) };
  assert.match(await shown(t.start({ client }), ""), /cannot tell whether activity/);
});

test("FAIL-4: lost data is counted, and an unknown count says so", async () => {
  const ui = t.start();
  assert.match(await shown(ui, ""), /Lost since 2026-11-28 00:00:00 UTC: 128 log lines, 3 usage measurements/);
  assert.match(await shown(ui, "#/logs/tools/downloaded-tool"), /128 lines from this box were lost/);
  assert.match(await shown(ui, "#/logs/tools/image-builder"), /unknown whether lines from this box were lost/);
  assert.doesNotMatch(await shown(ui, "#/logs/shop/web"), /from this box were lost/);

  const data = t.sampleData();
  delete data.health.lost;
  assert.match(await shown(t.start({ data }), ""),
    /unknown whether any log lines, events, usage measurements were lost/);
});

test("unknown usage is not shown as zero", async () => {
  const root = await t.start().show("#/box/tools/downloaded-tool");
  assert.match(t.textOf(root), /Processorunknown/);
  assert.match(t.textOf(root), /Memoryunknown/);
});

test("TRN-2: a weaker tier has a badge, a reason and a history", async () => {
  const ui = t.start();
  assert.ok(badges(await ui.show("")).includes("Standard box, stricter rules (weaker than intended)"));
  const page = await shown(ui, "#/box/tools/downloaded-tool");
  assert.match(page, /should run as "Virtual machine box" but runs as "Standard box, stricter rules"/);
  assert.match(page, /Tier history.*2026-11-28 11:00:00 UTC.*cannot run virtual machines/);
});

test("TRN-2: an unknown tier is never shown as strong", () => {
  for (const box of [{}, { tier: "new", intended_tier: "namespace" }, { tier: "__proto__" }]) {
    assert.equal(text.tierStatus(box).level, "danger");
    assert.ok(text.tierStatus(box).action);
  }
  assert.equal(text.tierStatus({ tier: "microvm" }).level, "caution");
  assert.equal(text.tierStatus({ tier: "microvm", intended_tier: "namespace" }).level, "plain");
});

// A badge, or the full warning.
const marked = (root) =>
  badges(root).includes("Unconfined") || /This box is unconfined/.test(t.textOf(root));

test("TRN-4: the unconfined mark is on every page that names the box", async () => {
  const ui = t.start();
  for (const route of ["", "#/box/tools/image-builder", "#/logs", "#/logs/tools/image-builder",
    "#/specs", "#/specs/tools/image-builder", "#/audit"]) {
    assert.ok(marked(await ui.show(route)), route);
  }
  ui.data.activity.push({ project: "tools", from: "image-builder", to: "example.test:443",
    to_kind: "internet", result: "allowed", count: 1, last_seen: null });
  assert.ok(badges(await ui.show("#/activity")).includes("Unconfined"));
});

test("TRN-4: taking the grant back or a wrong flag does not remove the mark", async () => {
  const data = t.sampleData();
  const box = data.boxes.find((b) => b.name === "image-builder");
  box.unconfined = false; // the revoked isolation-breaking grant still counts
  for (const route of ["", "#/logs", "#/box/tools/image-builder", "#/audit"]) {
    assert.ok(marked(await t.start({ data }).show(route)), route);
  }
  assert.equal(text.unconfinedStatus(box, data.grants), "yes");
  assert.equal(text.unconfinedStatus({ name: "x" }, []), "unknown");
  delete data.boxes[0].unconfined;
  assert.ok(badges(await t.start({ data }).show("")).includes("Confinement unknown"));
});

test("TRN-3: grants show who decided and when", async () => {
  const page = await shown(t.start(), "#/audit");
  assert.match(page, /Approved by alex, 2026-11-20 16:40:00 UTC/);
  assert.match(page, /Taken back by alex, 2026-11-21 10:05:00 UTC/);
  assert.match(page, /Denied by alex, 2026-11-28 11:03:00 UTC/);

  const data = t.sampleData();
  data.grants[0].approved_by = null;
  data.grants[1].approved_at = "yesterday";
  const broken = await shown(t.start({ data }), "#/audit");
  assert.match(broken, /Approved by unknown/);
  assert.match(broken, /unknown time/);
  assert.match(broken, /record of who decided this, or when, is missing/);
});

// Presses a button on the waiting request with the given title.
async function press(ui, title, label, typed) {
  const card = t.byClass(ui.root, "request").find((c) => t.textOf(c).includes(title));
  assert.ok(card, "no request " + title);
  if (typed !== undefined) {
    t.byTag(card, "input")[0].listeners.get("input")({ target: { value: typed } });
  }
  const button = t.byTag(card, "button").find((b) => t.textOf(b) === label);
  await button.listeners.get("click")();
  await settle();
}

test("an ordinary grant is allowed in one step and attributed", async () => {
  const ui = t.start();
  await ui.show("#/box/shop/api");
  await press(ui, "api.stripe.com", "Allow");
  const grant = ui.data.grants.at(-1);
  assert.equal(grant.outcome, "granted");
  assert.match(t.textOf(ui.root), /Approved by sample user, 2026-11-28 15:00:00 UTC/);
  assert.equal(t.byClass(ui.root, "request").length, 1);
});

test("a sensitive grant needs the box name typed", async () => {
  const ui = t.start();
  await ui.show("#/box/shop/api");
  for (const typed of [undefined, "", "web", "API"]) {
    await press(ui, "/etc/shadow", "Allow", typed);
    assert.match(t.textOf(ui.root), /Your decision was not saved/);
    assert.equal(ui.data.requests.length, 2);
  }
  await press(ui, "/etc/shadow", "Allow", "api");
  assert.equal(ui.data.requests.length, 1);
  assert.equal(ui.data.grants.at(-1).outcome, "granted");
  assert.doesNotMatch(t.textOf(ui.root), /Your decision was not saved/);
});

test("denying needs no confirmation", async () => {
  const ui = t.start();
  await ui.show("#/box/shop/api");
  await press(ui, "/etc/shadow", "Deny");
  assert.equal(ui.data.grants.at(-1).outcome, "denied");
  assert.match(t.textOf(ui.root), /Denied by sample user/);
});

test("a grant of unknown risk is treated as sensitive", async () => {
  const data = t.sampleData();
  data.requests[0].class = "brand-new";
  const ui = t.start({ data });
  await ui.show("#/box/shop/api");
  await press(ui, "api.stripe.com", "Allow", "");
  assert.equal(data.requests.length, 2);
});

test("TRN-4: allowing an isolation-breaking grant marks the box for good", async () => {
  const data = t.sampleData();
  data.requests[0].class = "isolation_breaking";
  const ui = t.start({ data });
  assert.ok(!badges(await ui.show("#/box/shop/api")).includes("Unconfined"));
  await press(ui, "api.stripe.com", "Allow", "api");
  assert.ok(badges(ui.root).includes("Unconfined"));
});

// Every warning on every page carries something to do (USE-3).
async function assertActions(data) {
  const ui = t.start({ data });
  let total = 0;
  for (const route of t.allRoutes(data)) {
    for (const warning of t.byClass(await ui.show(route), "warning")) {
      const action = t.byClass(warning, "action");
      assert.equal(action.length, 1, route + ": " + t.textOf(warning));
      assert.ok(t.textOf(action[0]).replace("What to do: ", "").length > 5, route);
      assert.ok(t.textOf(t.byClass(warning, "message")[0]).length > 5, route);
      total += 1;
    }
  }
  return total;
}

test("USE-3: every warning has an action", async () => {
  assert.ok(await assertActions(t.sampleData()) > 20);
});

test("USE-3: every warning has an action even when the data gives none", async () => {
  const strip = (value) => JSON.parse(JSON.stringify(value), (key, v) =>
    ["suggested_fix", "suggested_action", "reason", "effect", "state_reason"].includes(key) ? null : v);
  assert.ok(await assertActions(strip(t.sampleData())) > 20);
  const { warning } = t.pkg("views.js");
  const { mount } = t.pkg("safe-dom.js");
  const root = new t.Element("div");
  mount(root, warning("caution", "Something happened.", ""), t.fakeDocument());
  assert.ok(t.textOf(root).includes(text.DEFAULT_ACTION));
});

test("an event of an unknown kind is flagged, not dropped", async () => {
  const data = t.sampleData();
  data.events.unshift({ kind: "something.new", reason: "A new thing.", box: null, project: null });
  const page = await shown(t.start({ data }), "");
  assert.match(page, /Other event \(something\.new\)/);
});

test("every DESIGN 7.1 event kind has plain wording", () => {
  for (const kind of ["denied.file", "denied.network", "denied.syscall", "oom_killed",
    "cpu_throttled", "disk_quota", "port.never_opened", "dns.blocked", "dns.nxdomain",
    "health.failed", "restarted", "exited", "tier.degraded", "plugin.down", "plugin.up",
    "logs.lost", "grant.approved", "grant.revoked", "spec.changed", "spec.verified",
    "spec.failed", "core.error", "network.cut", "network.restored"]) {
    assert.doesNotMatch(text.eventInfo({ kind }).label, /^Other event/, kind);
  }
  // good news is not a warning
  assert.equal(text.eventInfo({ kind: "plugin.up" }).isWarning, false);
});

test("USE-2: pages use no internal vocabulary", async () => {
  const ui = t.start();
  const jargon = /namespace|cgroup|nftables|seccomp|landlock|closure|plugin|container|veth|SIGKILL|\bOOM\b|microvm|daemon/i;
  for (const route of t.allRoutes(ui.data)) {
    assert.doesNotMatch(await shown(ui, route), jargon, route);
  }
});

test("FAIL-1: a failed page says why and since when, then recovers", async () => {
  const sample = t.createSampleClient(t.sampleData());
  let broken = true;
  let minute = 0;
  const clock = () => new Date(Date.UTC(2026, 10, 28, 15, minute++));
  const client = { ...sample, listBoxes: () =>
    broken ? Promise.reject(new Error("The glassbox service did not answer.")) : sample.listBoxes() };
  const ui = t.start({ client, clock });
  const first = await shown(ui, "");
  const since = first.match(/No data since ([^:]+:\d\d:\d\d UTC)/)[1];
  assert.match(first, /The glassbox service did not answer/);
  assert.ok((await shown(ui, "")).includes("No data since " + since));
  broken = false;
  const button = t.byClass(ui.root, "refresh")[0];
  await button.listeners.get("click")();
  assert.doesNotMatch(t.textOf(ui.root), /No data since/);
});

test("FAIL-1: when nothing answers, every page still explains itself", async () => {
  const client = Object.fromEntries(METHODS.map((m) =>
    [m, () => Promise.reject(new Error("No connection."))]));
  client.info = () => ({ source: "core" });
  const ui = t.start({ client });
  for (const route of t.allRoutes(t.sampleData()).filter((r) => r !== "#/nowhere")) {
    const page = await shown(ui, route);
    assert.match(page, /This page cannot be shown/, route);
    assert.match(page, /cannot tell whether activity/, route);
  }
});

test("FAIL-1: data in the wrong form is an error, not an empty page", async () => {
  const sample = t.createSampleClient(t.sampleData());
  for (const [method, route] of [["listBoxes", ""], ["getEvents", ""], ["getAudit", "#/audit"],
    ["getBox", "#/box/shop/web"], ["getSettings", "#/settings"], ["getActivity", "#/activity"],
    ["getLogs", "#/logs/shop/web"], ["listSpecs", "#/specs"]]) {
    for (const answer of [null, {}]) {
      const client = { ...sample, [method]: () => Promise.resolve(answer) };
      assert.match(await shown(t.start({ client }), route), /This page cannot be shown/,
        method + " " + JSON.stringify(answer));
    }
  }
});

test("a slow older page does not replace a newer one", async () => {
  const sample = t.createSampleClient(t.sampleData());
  let release;
  const client = { ...sample, getSettings: () => new Promise((resolve) => {
    release = () => resolve(sample.getSettings());
  }) };
  const ui = t.start({ client });
  const slow = ui.show("#/settings");
  await settle();
  await ui.show("#/audit");
  release();
  await slow;
  assert.equal(t.textOf(t.byTag(ui.root, "h1")[0]), "Audit");
});

test("an incomplete data source is refused at start", () => {
  assert.throws(() => assertClient({ info() {} }), /incomplete: getHealth/);
});
