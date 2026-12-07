// The one door between the pages and glassbox.
//
// PROVISIONAL. The core API (crates/paddock-api) was not defined when this was
// written. The method names and data shapes below are what these pages need,
// not an agreed protocol; each is listed in docs/STATUS.md "API requests".
// Event fields are the ones in DESIGN section 7.1.
//
// A real client will implement the same methods over the core's Unix socket
// through Cockpit (SEC-6): no network port and no login of its own.
//
// info()  -> { source: "sample" | "core" }          (not a promise)
//
// All other methods return a promise and reject with an Error whose message is
// plain language. A value that is not known is left out or null, never zero.
//
// getHealth()   -> { sources: [Source], lost: Lost }
// listBoxes()   -> [Box]
// getBox(project, box) -> { box: Box, grants: [Grant], requests: [Request],
//                           tier_history: [{ time, tier, intended_tier, reason }] }
// getEvents()   -> [Event]                          newest first
// getLogs(project, box) -> { lines: [{ time, stream, text }], lost_lines }
// getActivity() -> [{ project, from, to, to_kind: "box" | "internet",
//                     result: "allowed" | "blocked", count, last_seen }]
// listSpecs()   -> [Spec]
// getAudit()    -> [Grant]
// getSettings() -> { parts: [Part], tiers: [{ tier, available, reason, suggested_action }],
//                    retention: { record_hours, size_cap_bytes } }
// decideRequest(id, { decision: "allow" | "deny", confirmation }) -> Grant
//               `confirmation` is the box name, required to allow sensitive
//               and isolation-breaking grants. The core decides who the
//               approver is; the page never sends a name (TRN-3).
//
// Source  { name, available, since, effect, suggested_action }          FAIL-3
// Lost    { log_lines, events, usage_samples, since }                   FAIL-4
// Box     { project, name, state, state_reason, tier, intended_tier,
//           unconfined, sealed, health, cpu, memory_bytes, address }
// Grant   { id, project, box, what, class, outcome: "granted" | "redirected"
//           | "denied", approved_by, approved_at, revoked_by, revoked_at }
// Request { id, project, box, what, class, reason, requested_at }
// Event   { id, time, project, box, kind, reason, class, suggested_fix,
//           requires_human, source_component }
// Spec    { project, box, status, checked_at, reason, suggested_fix, text,
//           changes: [{ change: "added" | "removed", text }] }
// Part    { name, state: "running" | "down" | "off", since, effect,
//           suggested_action }
"use strict";
(function () {
  const METHODS = Object.freeze([
    "info", "getHealth", "listBoxes", "getBox", "getEvents", "getLogs",
    "getActivity", "listSpecs", "getAudit", "getSettings", "decideRequest",
  ]);

  // Fails at start-up, not on the first click.
  function assertClient(client) {
    const missing = METHODS.filter((m) => !client || typeof client[m] !== "function");
    if (missing.length) {
      throw new Error("The glassbox data source is incomplete: " + missing.join(", "));
    }
    return client;
  }

  const api = Object.freeze({ METHODS, assertClient });
  if (typeof module === "object" && module.exports) module.exports = api;
  else (window.glassbox = window.glassbox || {}).client = api;
})();
