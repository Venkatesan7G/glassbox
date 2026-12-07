// Plain-language wording and the rules for what must be flagged (USE-3).
// Only five ideas are taught to the user: box, project, grant, seal, tier
// (USE-2).
//
// Rule for anything missing or unrecognised: say "unknown" and warn. It is
// never shown as safe, strong, healthy or complete.
"use strict";
(function () {
  // Tier identifiers are PROVISIONAL until the API defines them.
  const TIERS = new Map([
    ["namespace", { label: "Standard box", strength: 1,
      explain: "Its own view of files, processes and network. It shares this machine's Linux kernel." }],
    ["namespace-strict", { label: "Standard box, stricter rules", strength: 2,
      explain: "A standard box with fewer things allowed. It shares this machine's Linux kernel." }],
    ["gvisor", { label: "Filtered box (gVisor)", strength: 3,
      explain: "An extra layer answers most of the app's requests before they reach the kernel." }],
    ["microvm", { label: "Virtual machine box", strength: 4,
      explain: "The app runs with its own kernel in a small virtual machine, inside a box." }],
  ]);

  const GRANT_CLASSES = new Map([
    ["safe", { label: "Safe", confirm: false,
      explain: "Public data such as certificates or time zones." }],
    ["neutral", { label: "Ordinary", confirm: false,
      explain: "A library, tool or website the app may need." }],
    ["sensitive", { label: "Sensitive", confirm: true,
      explain: "This can expose secrets or other people's files. Denied unless you confirm it." }],
    ["isolation_breaking", { label: "Breaks isolation", confirm: true,
      explain: "This lets the app out of its box. The box is marked unconfined forever, even if you take the grant back." }],
  ]);

  // A class that is missing or new is treated like a sensitive one (fail closed).
  function grantClass(id) {
    return GRANT_CLASSES.get(id) || { label: "Unknown kind", confirm: true,
      explain: "glassbox cannot tell how risky this is, so treat it as sensitive." };
  }

  // Event kinds from DESIGN section 7.1. "notice" kinds need no action.
  const KINDS = new Map([
    ["denied.file", { label: "File access blocked" }],
    ["denied.network", { label: "Connection blocked" }],
    ["denied.syscall", { label: "System request blocked" }],
    ["oom_killed", { label: "Stopped: out of memory" }],
    ["cpu_throttled", { label: "Slowed down: processor limit" }],
    ["disk_quota", { label: "Disk limit reached" }],
    ["port.never_opened", { label: "Expected port never opened" }],
    ["dns.blocked", { label: "Website blocked" }],
    ["dns.nxdomain", { label: "Website name not found" }],
    ["health.failed", { label: "Health check failed" }],
    ["restarted", { label: "Restarted" }],
    ["exited", { label: "App stopped" }],
    ["tier.degraded", { label: "Weaker tier than intended" }],
    ["plugin.down", { label: "Part of glassbox not responding" }],
    ["plugin.up", { label: "Part of glassbox responding again", notice: true }],
    ["logs.lost", { label: "Log lines lost" }],
    ["grant.approved", { label: "Grant approved", notice: true }],
    ["grant.revoked", { label: "Grant taken back", notice: true }],
    ["spec.changed", { label: "Spec changed", notice: true }],
    ["spec.verified", { label: "Spec verified", notice: true }],
    ["spec.failed", { label: "Spec check failed" }],
    ["core.error", { label: "glassbox itself had an error" }],
    ["network.cut", { label: "Network cut off for safety" }],
    ["network.restored", { label: "Network restored", notice: true }],
  ]);

  const DEFAULT_ACTION =
    "Open the box's logs and recent activity around this time to see what happened.";

  function eventInfo(event) {
    const known = KINDS.get(event.kind);
    return {
      label: known ? known.label : "Other event (" + (event.kind || "no kind") + ")",
      isWarning: !known || !known.notice || event.requires_human === true,
      reason: event.reason || "No reason was recorded.",
      action: event.suggested_fix || DEFAULT_ACTION,
    };
  }

  // TRN-2: what the tier badge says and whether to warn.
  function tierStatus(box) {
    const now = TIERS.get(box.tier);
    const wanted = TIERS.get(box.intended_tier);
    if (!now) {
      return { label: "Tier unknown", level: "danger",
        warning: "glassbox does not know how strongly this box is isolated.",
        action: "Do not run code you do not trust in it until the tier is shown." };
    }
    const base = { label: now.label, level: "plain", explain: now.explain };
    if (!wanted) {
      return { ...base, level: "caution",
        warning: "The intended tier is unknown, so this tier may be weaker than it should be.",
        action: "Check which tier this app needs before trusting it." };
    }
    if (now.strength < wanted.strength) {
      return { ...base, level: "caution",
        label: now.label + " (weaker than intended)",
        warning: "This box should run as \"" + wanted.label + "\" but runs as \"" + now.label + "\".",
        action: "See the tier history for the reason, and Settings for what this machine supports." };
    }
    return base;
  }

  function wasWeaker(entry) {
    return tierStatus(entry).level !== "plain";
  }

  // TRN-4: "yes", "no" or "unknown". Once yes, always yes: a granted
  // isolation-breaking grant counts even after it was taken back.
  function unconfinedStatus(box, grants) {
    const broke = (grants || []).some((g) =>
      g.class === "isolation_breaking" && g.outcome === "granted" &&
      g.project === box.project && g.box === box.name);
    if (box.unconfined === true || broke) return "yes";
    return box.unconfined === false ? "no" : "unknown";
  }

  function time(value) {
    const date = typeof value === "string" ? new Date(value) : null;
    if (!date || Number.isNaN(date.getTime())) return "unknown time";
    return date.toISOString().slice(0, 19).replace("T", " ") + " UTC";
  }

  function isCount(value) {
    return Number.isInteger(value) && value >= 0;
  }

  function bytes(value) {
    if (!isCount(value)) return "unknown";
    if (value < 1024 * 1024) return Math.ceil(value / 1024) + " KiB";
    return Math.round(value / (1024 * 1024)) + " MiB";
  }

  function percent(value) {
    return typeof value === "number" && Number.isFinite(value) && value >= 0
      ? (value * 100).toFixed(0) + " %" : "unknown";
  }

  const api = Object.freeze({
    TIERS, grantClass, eventInfo, tierStatus, wasWeaker, unconfinedStatus,
    time, isCount, bytes, percent, DEFAULT_ACTION,
  });
  if (typeof module === "object" && module.exports) module.exports = api;
  else (window.glassbox = window.glassbox || {}).text = api;
})();
