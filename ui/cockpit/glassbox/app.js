// Chooses the page from the address, fetches its data and shows it. Every
// failure ends up on screen (FAIL-1).
"use strict";
(function () {
  const node = typeof module === "object";
  const { h, mount } = node ? require("./safe-dom.js") : window.glassbox.safeDom;
  const { assertClient } = node ? require("./client.js") : window.glassbox.client;
  const views = node ? require("./views.js") : window.glassbox.views;
  const text = node ? require("./text.js") : window.glassbox.text;

  const NAV = [
    ["overview", "Overview"], ["logs", "Logs"], ["activity", "Activity map"],
    ["specs", "Specs"], ["audit", "Audit"], ["settings", "Settings"],
  ];

  function parseRoute(hash) {
    const raw = String(hash || "").replace(/^#\/?/, "");
    let parts;
    try {
      parts = raw.split("/").filter((p) => p !== "").map(decodeURIComponent);
    } catch {
      return { page: "unknown" };
    }
    const [page = "overview", project, box, ...rest] = parts;
    const takesBox = ["box", "logs", "specs"].includes(page);
    const known = page === "box" || NAV.some(([id]) => id === page);
    const complete = project === undefined
      ? page !== "box"
      : takesBox && box !== undefined && rest.length === 0;
    return known && complete ? { page, project, box } : { page: "unknown" };
  }

  // Grants and waiting requests for every box.
  async function everyBox(client, boxes) {
    const details = await Promise.all(boxes.map((b) => client.getBox(b.project, b.name)));
    return {
      grants: details.flatMap((d) => d.grants),
      requests: details.flatMap((d) => d.requests),
    };
  }

  async function page(client, route, actions) {
    const { project, box } = route;
    switch (route.page) {
      case "overview": {
        const [boxes, events] = await Promise.all([client.listBoxes(), client.getEvents()]);
        return views.overview({ boxes, events, ...(await everyBox(client, boxes)) });
      }
      case "box": {
        const [detail, events] = await Promise.all(
          [client.getBox(project, box), client.getEvents()]);
        return views.boxDetail({ detail, events }, actions);
      }
      case "logs": {
        if (project === undefined) {
          const [boxes, grants] = await Promise.all([client.listBoxes(), client.getAudit()]);
          return views.boxPicker("Logs", boxes, grants, "logs");
        }
        const [detail, log] = await Promise.all(
          [client.getBox(project, box), client.getLogs(project, box)]);
        return views.logs({ detail, log });
      }
      case "activity": {
        const [connections, boxes, events, grants] = await Promise.all(
          [client.getActivity(), client.listBoxes(), client.getEvents(), client.getAudit()]);
        return views.activity({ connections, boxes, events, grants });
      }
      case "specs": {
        if (project === undefined) {
          const [list, boxes, grants] = await Promise.all(
            [client.listSpecs(), client.listBoxes(), client.getAudit()]);
          return views.specs({ list, boxes, grants });
        }
        const [detail, list] = await Promise.all(
          [client.getBox(project, box), client.listSpecs()]);
        const spec = list.find((s) => s.project === project && s.box === box);
        return views.specDetail({ detail, spec });
      }
      case "audit": {
        const [grants, boxes] = await Promise.all([client.getAudit(), client.listBoxes()]);
        return views.audit({ grants, boxes });
      }
      case "settings":
        return views.settings({ data: await client.getSettings() });
      default:
        return [
          h("h1", null, "Page not found"),
          views.warning("caution", "There is no page at this address.",
            "Go to the overview."),
          views.link("Overview", "overview"),
        ];
    }
  }

  // A TypeError means the data did not have the expected form; its own wording
  // means nothing to a user.
  const reason = (error) =>
    error instanceof TypeError ? "The data received was not in the expected form."
      : (error && typeof error.message === "string" && error.message) || "No reason was given.";

  function createApp({ client, root, document, clock = () => new Date() }) {
    assertClient(client);
    let latest = 0;
    let current = "";
    let failingSince = null;
    let notice = null;

    async function show(hash) {
      const request = ++latest;
      if (hash !== current) notice = null;
      current = hash;
      const route = parseRoute(hash);

      const actions = {
        async decide(id, decision, confirmation) {
          let outcome = null;
          try {
            await client.decideRequest(id, { decision, confirmation });
          } catch (error) {
            outcome = views.warning("danger",
              "Your decision was not saved: " + reason(error),
              "Check the request below and try again.");
          }
          // shown even if the user moved on while this was running
          notice = outcome;
          await show(current);
        },
      };

      let health = null;
      try {
        health = await client.getHealth();
      } catch {
        health = null; // dataWarnings() says that this is unknown
      }

      let content;
      try {
        content = await page(client, route, actions);
        failingSince = null;
      } catch (error) {
        failingSince = failingSince || clock().toISOString();
        content = [
          h("h1", null, "This page cannot be shown"),
          views.warning("danger",
            "No data since " + text.time(failingSince) + ": " + reason(error),
            "Choose Refresh. If it stays, check that the glassbox service is running."),
        ];
      }
      if (request !== latest) return; // a newer page replaced this one

      let warnings;
      try {
        warnings = views.dataWarnings(health);
      } catch {
        warnings = views.dataWarnings(null);
      }

      let source;
      try {
        source = client.info().source;
      } catch {
        source = null;
      }
      mount(root, h("div", { class: "glassbox" },
        // anything that is not positively the core is sample data
        source !== "core" && h("div", { class: "sample", role: "status" },
          h("strong", null, "Sample data. "),
          "Nothing on this page comes from your machine, and buttons only change the sample."),
        h("header", null,
          h("nav", { "aria-label": "Pages" }, NAV.map(([id, label]) =>
            h("a", { href: "#/" + id, "aria-current": route.page === id && "page" }, label))),
          h("p", null, "Shown as of " + text.time(clock().toISOString()) + " ",
            h("button", { type: "button", class: "refresh",
              on: { click: () => show(current) } }, "Refresh"))),
        warnings,
        notice,
        h("main", null, content)), document);
    }

    return Object.freeze({ show });
  }

  const api = Object.freeze({ createApp, parseRoute });
  if (node) module.exports = api;
  else window.glassbox.app = api;
})();
