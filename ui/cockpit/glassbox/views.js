// The pages of DESIGN section 11.2. Each function turns data into elements;
// none of them fetches anything. Content is only ever built with h().
"use strict";
(function () {
  const node = typeof module === "object";
  const { h, segment } = node ? require("./safe-dom.js") : window.glassbox.safeDom;
  const text = node ? require("./text.js") : window.glassbox.text;

  // A list that is absent is not an empty list.
  function required(value, what) {
    if (!Array.isArray(value)) throw new Error("The list of " + what + " is missing.");
    return value;
  }

  // USE-3: a warning cannot be made without something to do about it.
  function warning(level, message, action) {
    return h("div", { class: "warning " + level, role: "alert" },
      h("p", { class: "message" }, message),
      h("p", { class: "action" }, "What to do: ", action || text.DEFAULT_ACTION));
  }

  const badge = (level, label) => h("span", { class: "badge " + level }, label);
  const link = (label, ...parts) =>
    h("a", { href: "#/" + parts.map(segment).join("/") }, label);
  const empty = (message) => h("p", { class: "empty" }, message);

  function table(headings, rows, emptyMessage) {
    if (!rows.length) return empty(emptyMessage);
    return h("table", null,
      h("thead", null, h("tr", null, headings.map((t) => h("th", null, t)))),
      h("tbody", null, rows.map((cells) => h("tr", null, cells.map((c) => h("td", null, c))))));
  }

  const section = (title, ...content) => h("section", null, h("h2", null, title), content);

  // TRN-2 and TRN-4: wherever a box is named, its tier and mark go with it.
  function boxBadges(box, grants) {
    const tier = text.tierStatus(box);
    const mark = text.unconfinedStatus(box, grants);
    return [
      badge(tier.level, tier.label),
      mark === "yes" && badge("danger", "Unconfined"),
      mark === "unknown" && badge("danger", "Confinement unknown"),
    ];
  }

  function boxWarnings(box, grants) {
    const tier = text.tierStatus(box);
    const mark = text.unconfinedStatus(box, grants);
    return [
      mark === "yes" && warning("danger",
        "This box is unconfined: it was given a grant that breaks isolation. The mark is permanent.",
        "Treat the app as able to reach the whole machine. For a confined box, create a new one without that grant."),
      mark === "unknown" && warning("danger",
        "glassbox cannot tell whether this box is unconfined.",
        "Treat it as able to reach the whole machine until this is shown."),
      tier.warning && warning(tier.level, tier.warning, tier.action),
    ];
  }

  const STATES = new Map([
    ["running", "Running"], ["stopped", "Stopped"], ["waiting", "Waiting"], ["failed", "Failed"],
  ]);
  const HEALTH = new Map([
    ["passing", "Healthy"], ["failing", "Not healthy"], ["none", "No health check"],
  ]);
  const stateName = (box) => STATES.get(box.state) || "Unknown";
  const healthName = (box) => HEALTH.get(box.health) || "Unknown";

  // FAIL-3, FAIL-4: shown on every page.
  function dataWarnings(health) {
    // an empty list would mean nothing is watched, which is not "all is well"
    if (!health || !Array.isArray(health.sources) || !health.sources.length) {
      return [warning("danger",
        "glassbox cannot tell whether activity is being recorded, or whether anything was lost.",
        "Reload the page. If this stays, check that the glassbox service is running.")];
    }
    const out = health.sources.filter((s) => s.available !== true).map((s) =>
      warning("caution",
        [(s.name || "An unnamed source") + " is unavailable since " + text.time(s.since) + ". ",
          s.effect || "What it records is missing from these pages."],
        s.suggested_action || "Open Settings to see which part of glassbox is not running."));
    const lost = health.lost || {};
    const kinds = [
      ["log_lines", "log lines"], ["events", "events"], ["usage_samples", "usage measurements"],
    ];
    const unknown = kinds.filter(([key]) => !text.isCount(lost[key])).map(([, name]) => name);
    const counted = kinds.filter(([key]) => text.isCount(lost[key]) && lost[key] > 0)
      .map(([key, name]) => lost[key] + " " + name);
    if (counted.length) {
      out.push(warning("caution",
        "Lost since " + text.time(lost.since) + ": " + counted.join(", ") +
          ". What you see is incomplete.",
        "If this keeps growing, reduce how much the app writes or free up the server."));
    }
    if (unknown.length) {
      out.push(warning("caution",
        "It is unknown whether any " + unknown.join(", ") + " were lost.",
        "Do not assume these pages are complete. Check that the glassbox service is running."));
    }
    return out;
  }

  function eventList(events) {
    if (!events.length) return empty("No events recorded.");
    return h("ul", { class: "events" }, events.map((event) => {
      const info = text.eventInfo(event);
      const where = [event.project, event.box].filter(Boolean).join(" / ") || "glassbox";
      const title = h("p", null, h("strong", null, info.label), " - ", where, " - ",
        h("small", null, text.time(event.time)));
      return h("li", null, title, info.isWarning
        ? warning(event.requires_human === true ? "danger" : "caution", info.reason, info.action)
        : h("p", null, info.reason));
    }));
  }

  function attribution(grant) {
    // TRN-3
    const verb = grant.outcome === "denied" ? "Denied" : "Approved";
    const parts = [h("p", null, verb + " by " + (grant.approved_by || "unknown") +
      ", " + text.time(grant.approved_at))];
    if (grant.revoked_at || grant.revoked_by) {
      parts.push(h("p", null, "Taken back by " + (grant.revoked_by || "unknown") +
        ", " + text.time(grant.revoked_at)));
    }
    if (!grant.approved_by || text.time(grant.approved_at) === "unknown time") {
      parts.push(warning("danger", "The record of who decided this, or when, is missing.",
        "Do not trust this box until you know who made this decision."));
    }
    return parts;
  }

  const OUTCOMES = new Map([
    ["granted", "Allowed"], ["redirected", "Given a private copy"], ["denied", "Denied"],
  ]);

  function grantTable(grants, withBox) {
    const headings = ["Grant", "Risk", "Result", "Who and when"];
    if (withBox) headings.unshift("Box");
    return table(headings, grants.map((g) => {
      const cells = [
        g.what || "Unknown",
        text.grantClass(g.class).label,
        g.revoked_at ? "Taken back" : OUTCOMES.get(g.outcome) || "Unknown",
        attribution(g),
      ];
      if (withBox) cells.unshift(link(g.project + " / " + g.box, "box", g.project, g.box));
      return cells;
    }), "No grants recorded.");
  }

  function requestCard(request, actions) {
    const kind = text.grantClass(request.class);
    let typed = "";
    return h("div", { class: "request" },
      h("h3", null, request.what || "Unknown grant"),
      h("p", null, "Box ", request.project + " / " + request.box, ". Risk: ", kind.label, ". ",
        kind.explain),
      warning(kind.confirm ? "danger" : "caution",
        request.reason || "No reason was recorded.",
        kind.confirm
          ? "Deny unless you know why the app needs this. To allow it, type the box name and choose Allow."
          : "Allow it if you expect the app to do this. Otherwise choose Deny."),
      kind.confirm && h("label", null, "Type the box name to confirm: ",
        h("input", { type: "text", autocomplete: "off",
          on: { input: (e) => { typed = e.target.value; } } })),
      h("button", { type: "button", class: "deny",
        on: { click: () => actions.decide(request.id, "deny", "") } }, "Deny"),
      h("button", { type: "button", class: "allow",
        on: { click: () => actions.decide(request.id, "allow", typed) } }, "Allow"));
  }

  function overview({ boxes, events, grants, requests }) {
    required(boxes, "boxes");
    required(requests, "requests");
    required(grants, "grants");
    const projects = [...new Set(boxes.map((b) => b.project))];
    const attention = required(events, "events").filter((e) => text.eventInfo(e).isWarning);
    return [
      h("h1", null, "Overview"),
      section("Waiting for your decision", requests.length
        ? h("ul", null, requests.map((r) => h("li", null,
          warning(text.grantClass(r.class).confirm ? "danger" : "caution",
            r.project + " / " + r.box + " asks: " + (r.what || "an unknown grant") + ". Risk: " +
              text.grantClass(r.class).label + ".",
            "Open the box to read why and choose Allow or Deny."),
          link("Open " + r.box, "box", r.project, r.box))))
        : empty("Nothing is waiting.")),
      projects.length === 0 && empty("No boxes yet."),
      projects.map((project) => section("Project " + project,
        table(["Box", "State", "Tier", "Health", "Processor", "Memory"],
          boxes.filter((b) => b.project === project).map((b) => [
            link(b.name, "box", b.project, b.name),
            stateName(b),
            boxBadges(b, grants),
            healthName(b),
            text.percent(b.cpu),
            text.bytes(b.memory_bytes),
          ]), "No boxes in this project."))),
      section("Recent warnings", eventList(attention.slice(0, 5))),
    ];
  }

  function boxHeading(title, box, grants) {
    return [
      h("h1", null, title + ": " + box.project + " / " + box.name),
      h("p", null, boxBadges(box, grants)),
      boxWarnings(box, grants),
    ];
  }

  function boxDetail({ detail, events }, actions) {
    const { box } = detail;
    const grants = required(detail.grants, "grants");
    const history = required(detail.tier_history, "tier changes");
    const tier = text.tierStatus(box);
    return [
      boxHeading("Box", box, grants),
      h("p", null, link("Logs", "logs", box.project, box.name), " ",
        link("Spec", "specs", box.project, box.name)),
      section("Now",
        h("dl", null,
          h("dt", null, "State"), h("dd", null, stateName(box)),
          h("dt", null, "Health"), h("dd", null, healthName(box)),
          h("dt", null, "Processor"), h("dd", null, text.percent(box.cpu)),
          h("dt", null, "Memory"), h("dd", null, text.bytes(box.memory_bytes)),
          h("dt", null, "Address"), h("dd", null, box.address || "None"),
          h("dt", null, "Seal"), h("dd", null,
            box.sealed === true ? "Sealed: anything not granted is refused"
              : box.sealed === false ? "Not sealed" : "Unknown"),
          h("dt", null, "Tier"), h("dd", null, tier.explain || tier.warning)),
        box.state === "failed" && warning("danger",
          box.state_reason || "The app failed and no reason was recorded.",
          "Read the logs and the recent events below."),
        box.health === "failing" && warning("caution", "The health check is failing.",
          "Look at the logs for a crash or a wrong port."),
        h("button", { type: "button", disabled: true }, "Seal this box"),
        h("p", null, "Sealing needs the glassbox service, which this page is not connected to.")),
      section("Waiting for your decision",
        required(detail.requests, "requests").length
          ? detail.requests.map((r) => requestCard(r, actions))
          : empty("Nothing is waiting.")),
      section("Grants", grantTable(grants, false)),
      section("Tier history", table(["When", "Tier", "Reason"], history.map((entry) => [
        text.time(entry.time),
        badge(text.wasWeaker(entry) ? "caution" : "plain", text.tierStatus(entry).label),
        entry.reason || "No reason was recorded.",
      ]), "No tier changes recorded.")),
      section("Recent events", eventList(required(events, "events")
        .filter((e) => e.project === box.project && e.box === box.name))),
    ];
  }

  function boxPicker(title, boxes, grants, page) {
    required(grants, "grants");
    return [
      h("h1", null, title),
      table(["Box", "Tier"], required(boxes, "boxes").map((b) => [
        link(b.project + " / " + b.name, page, b.project, b.name),
        boxBadges(b, grants),
      ]), "No boxes yet."),
    ];
  }

  function logs({ detail, log }) {
    const lines = required(log.lines, "log lines");
    return [
      boxHeading("Logs", detail.box, detail.grants),
      h("p", null, link("Back to the box", "box", detail.box.project, detail.box.name)),
      // FAIL-4
      !text.isCount(log.lost_lines)
        ? warning("caution", "It is unknown whether lines from this box were lost.",
          "Do not assume this log is complete.")
        : log.lost_lines > 0 && warning("caution",
          log.lost_lines + " lines from this box were lost and are not shown.",
          "If it keeps happening, make the app write less."),
      table(["Time", "From", "Line"], lines.map((line) => [
        text.time(line.time),
        line.stream === "stderr" ? "errors" : line.stream === "stdout" ? "output" : "unknown",
        h("pre", null, line.text === undefined || line.text === null ? "" : String(line.text)),
      ]), "No log lines to show."),
    ];
  }

  function activity({ connections, boxes, grants, events }) {
    required(connections, "connections");
    required(boxes, "boxes");
    const projects = [...new Set(connections.map((c) => c.project))];
    const end = (project, name) => {
      const box = boxes.find((b) => b.project === project && b.name === name);
      return box ? [link(name, "box", project, name), " ", boxBadges(box, grants)] : name;
    };
    return [
      h("h1", null, "Activity map"),
      projects.length === 0 && empty("No connections recorded."),
      projects.map((project) => section("Project " + project,
        h("ul", { class: "map" }, connections.filter((c) => c.project === project).map((c) => {
          const allowed = c.result === "allowed";
          return h("li", { class: allowed ? "allowed" : "blocked" },
            h("p", null, end(project, c.from), " to ",
              c.to_kind === "box" ? end(project, c.to) : ["the internet: ", c.to], " - ",
              h("strong", null, allowed ? "allowed" : c.result === "blocked" ? "blocked" : "result unknown"),
              " - ", text.isCount(c.count) ? c.count + " times" : "count unknown",
              ", last " + text.time(c.last_seen)),
            !allowed && warning("caution",
              "This connection was not allowed, or its result is unknown.",
              "If the app needs it, open the box and look for a request to allow."));
        })))),
      section("All events", eventList(required(events, "events"))),
    ];
  }

  const SPEC_STATES = new Map([
    ["draft", "Draft: not yet tested in a clean box"],
    ["verified", "Verified: tested in a clean box"],
    ["failed", "Check failed"],
    ["sealed", "Sealed"],
  ]);
  const specState = (spec) => SPEC_STATES.get(spec.status) || "Unknown: treat as untested";

  function specs({ list, boxes, grants }) {
    required(boxes, "boxes");
    return [
      h("h1", null, "Specs"),
      h("p", null, "A spec is the written record of what a box needs to run."),
      table(["Box", "State", "Last check"], required(list, "specs").map((s) => {
        const box = boxes.find((b) => b.project === s.project && b.name === s.box);
        return [
          [link(s.project + " / " + s.box, "specs", s.project, s.box), " ",
            box && boxBadges(box, grants)],
          specState(s),
          s.checked_at ? text.time(s.checked_at) : "Never",
        ];
      }), "No specs yet."),
    ];
  }

  function specDetail({ detail, spec }) {
    const head = [
      boxHeading("Spec", detail.box, detail.grants),
      h("p", null, link("All specs", "specs")),
    ];
    if (!spec) return [head, empty("There is no spec for this box yet. It is written after a run.")];
    return [
      head,
      h("p", null, specState(spec), spec.checked_at ? ", " + text.time(spec.checked_at) : ""),
      spec.status === "failed" && warning("danger",
        spec.reason || "The check failed and no reason was recorded.", spec.suggested_fix),
      section("Changes since the last run",
        required(spec.changes, "spec changes").length
          ? h("ul", null, spec.changes.map((c) => h("li", null,
            (c.change === "added" ? "Added: " : c.change === "removed" ? "Removed: " : "Changed: "),
            h("code", null, c.text || ""))))
          : empty("No changes.")),
      section("Spec", h("pre", null, spec.text || "The spec text is missing.")),
      h("button", { type: "button", disabled: true }, "Export as Dockerfile"),
      h("p", null, "Exporting needs the glassbox service, which this page is not connected to."),
    ];
  }

  function audit({ grants, boxes }) {
    required(grants, "grants");
    const marked = required(boxes, "boxes")
      .filter((b) => text.unconfinedStatus(b, grants) !== "no");
    return [
      h("h1", null, "Audit"),
      section("Unconfined boxes", marked.length
        ? marked.map((b) => h("div", null,
          h("p", null, link(b.project + " / " + b.name, "box", b.project, b.name)),
          boxWarnings(b, grants)))
        : empty("No box is marked unconfined.")),
      section("Every grant", grantTable(
        [...grants].sort((a, b) => String(b.approved_at).localeCompare(String(a.approved_at))),
        true)),
    ];
  }

  const PART_STATES = new Map([["running", "Running"], ["down", "Not responding"], ["off", "Turned off"]]);

  function settings({ data }) {
    const parts = required(data.parts, "parts of glassbox");
    const tiers = required(data.tiers, "tiers");
    const retention = data.retention || {};
    return [
      h("h1", null, "Settings"),
      h("p", null, "This page shows settings. Changing them is not possible here yet."),
      section("Parts of glassbox", table(["Part", "State"], parts.map((p) => [
        p.name || "Unnamed",
        [PART_STATES.get(p.state) || "Unknown",
          p.state !== "running" && p.state !== "off" && warning("caution",
            (p.effect || "What this part does is not happening or cannot be confirmed.") +
              " Since " + text.time(p.since) + ".",
            p.suggested_action || "Check this part on the server.")],
      ]), "No parts reported.")),
      section("Tiers on this machine", table(["Tier", "Available"], tiers.map((t) => {
        const known = text.TIERS.get(t.tier);
        return [
          known ? known.label : "Unknown tier (" + t.tier + ")",
          t.available === true ? "Yes" : warning("caution",
            (t.available === false ? "Not available. " : "Availability unknown. ") + (t.reason || ""),
            t.suggested_action || "Check what this machine supports."),
        ];
      }), "No tiers reported.")),
      section("How long records are kept",
        h("p", null, "Crash and run records: " + (text.isCount(retention.record_hours)
          ? retention.record_hours + " hours" : "unknown") + "."),
        h("p", null, "Space per project: " + text.bytes(retention.size_cap_bytes) + ".")),
    ];
  }

  const api = Object.freeze({
    warning, link, dataWarnings, overview, boxDetail, boxPicker, logs, activity,
    specs, specDetail, audit, settings,
  });
  if (node) module.exports = api;
  else window.glassbox.views = api;
})();
