// A stand-in for the core: answers from sample data held in memory.
// It always identifies itself as "sample", which keeps the banner on screen.
"use strict";
(function () {
  const text = typeof module === "object" ? require("./text.js") : window.glassbox.text;

  function createSampleClient(data, clock = () => new Date()) {
    const copy = (value) => JSON.parse(JSON.stringify(value));
    const answer = (value) => Promise.resolve(copy(value));
    const same = (project, box) => (item) => item.project === project && item.box === box;
    const findBox = (project, name) =>
      data.boxes.find((b) => b.project === project && b.name === name);

    return Object.freeze({
      info: () => ({ source: "sample" }),
      getHealth: () => answer(data.health),
      listBoxes: () => answer(data.boxes),
      getBox(project, name) {
        const box = findBox(project, name);
        if (!box) return Promise.reject(new Error("There is no box with this name."));
        const key = project + "/" + name;
        return answer({
          box,
          grants: data.grants.filter(same(project, name)),
          requests: data.requests.filter(same(project, name)),
          tier_history: Object.hasOwn(data.tier_history, key) ? data.tier_history[key] : [],
        });
      },
      getEvents: () => answer(data.events),
      getLogs(project, name) {
        const key = project + "/" + name;
        if (!Object.hasOwn(data.logs, key)) {
          return Promise.reject(new Error("No logs are available for this box."));
        }
        return answer(data.logs[key]);
      },
      getActivity: () => answer(data.activity),
      listSpecs: () => answer(data.specs),
      getAudit: () => answer(data.grants),
      getSettings: () => answer(data.settings),
      decideRequest(id, { decision, confirmation } = {}) {
        const index = data.requests.findIndex((r) => r.id === id);
        if (index < 0) {
          return Promise.reject(new Error("This request is no longer waiting. Refresh the page."));
        }
        if (decision !== "allow" && decision !== "deny") {
          return Promise.reject(new Error("Choose Allow or Deny."));
        }
        const request = data.requests[index];
        const kind = text.grantClass(request.class);
        if (decision === "allow" && kind.confirm && confirmation !== request.box) {
          return Promise.reject(new Error(
            "Not allowed. To confirm, type the box name exactly, then choose Allow again."));
        }
        data.requests.splice(index, 1);
        const grant = {
          id: "g-" + id, project: request.project, box: request.box, what: request.what,
          class: request.class, outcome: decision === "allow" ? "granted" : "denied",
          approved_by: "sample user", approved_at: clock().toISOString(),
          revoked_by: null, revoked_at: null,
        };
        data.grants.push(grant);
        // TRN-4: the mark is set here and nothing ever clears it.
        if (grant.outcome === "granted" && grant.class === "isolation_breaking") {
          const box = findBox(request.project, request.box);
          if (box) box.unconfined = true;
        }
        return answer(grant);
      },
    });
  }

  if (typeof module === "object" && module.exports) module.exports = createSampleClient;
  else window.glassbox.createSampleClient = createSampleClient;
})();
