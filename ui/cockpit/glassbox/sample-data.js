// SAMPLE DATA. Invented for building and testing the pages. Nothing here comes
// from a real machine. Shapes are PROVISIONAL (see client.js).
"use strict";
(function () {
  function sampleData() {
    const box = (project, name, extra) => ({
      project, name, state: "running", state_reason: null,
      tier: "namespace", intended_tier: "namespace",
      unconfined: false, sealed: false, health: "passing",
      cpu: 0.02, memory_bytes: 48 * 1024 * 1024, address: null, ...extra,
    });
    const grant = (id, project, boxName, what, cls, extra) => ({
      id, project, box: boxName, what, class: cls, outcome: "granted",
      approved_by: "alex", approved_at: "2026-11-27T09:12:00Z",
      revoked_by: null, revoked_at: null, ...extra,
    });
    const event = (id, time, project, boxName, kind, reason, fix, extra) => ({
      id, time, project, box: boxName, kind, reason, class: null,
      suggested_fix: fix, requires_human: false, source_component: "sample", ...extra,
    });

    return {
      health: {
        sources: [
          { name: "Network activity", available: true, since: null, effect: null, suggested_action: null },
          { name: "File activity", available: false, since: "2026-11-28T14:02:00Z",
            effect: "Apps keep running, but files they open are not being recorded.",
            suggested_action: "Restart the file activity part from the server, then reload this page." },
        ],
        lost: { log_lines: 128, events: 0, usage_samples: 3, since: "2026-11-28T00:00:00Z" },
      },
      boxes: [
        box("shop", "web", { address: "https://shop.example.test", cpu: 0.08, sealed: true }),
        box("shop", "api", { memory_bytes: 142 * 1024 * 1024 }),
        box("tools", "downloaded-tool", {
          tier: "namespace-strict", intended_tier: "microvm", health: "none",
          state: "failed", state_reason: "The app used all of its memory and was stopped.",
          cpu: null, memory_bytes: null,
        }),
        box("tools", "image-builder", { unconfined: true, health: "failing" }),
      ],
      tier_history: {
        "tools/downloaded-tool": [
          { time: "2026-11-28T11:00:00Z", tier: "namespace-strict", intended_tier: "microvm",
            reason: "This machine cannot run virtual machines, so stricter rules are used instead." },
        ],
        "shop/web": [
          { time: "2026-11-26T08:00:00Z", tier: "namespace", intended_tier: "namespace",
            reason: "Your own app, built on this machine." },
        ],
      },
      grants: [
        grant("g1", "shop", "web", "Reach the box \"api\"", "neutral"),
        grant("g2", "shop", "api", "Read the system certificates", "safe",
          { approved_by: "glassbox (automatic)" }),
        grant("g3", "tools", "image-builder", "Use the Docker control socket", "isolation_breaking",
          { approved_at: "2026-11-20T16:40:00Z", revoked_by: "alex",
            revoked_at: "2026-11-21T10:05:00Z" }),
        grant("g4", "tools", "downloaded-tool", "Read your SSH keys (~/.ssh)", "sensitive",
          { outcome: "denied", approved_by: "alex", approved_at: "2026-11-28T11:03:00Z" }),
      ],
      requests: [
        { id: "r1", project: "shop", box: "api", what: "Connect to api.stripe.com", class: "neutral",
          reason: "The app tried to reach api.stripe.com and was blocked.",
          requested_at: "2026-11-28T13:50:00Z" },
        { id: "r2", project: "shop", box: "api", what: "Read /etc/shadow", class: "sensitive",
          reason: "The app tried to read the file that stores password hashes.",
          requested_at: "2026-11-28T13:52:00Z" },
      ],
      events: [
        event("e6", "2026-11-28T14:02:00Z", "tools", null, "plugin.down",
          "The file activity part of glassbox stopped answering.",
          "Restart it from the server. Your apps keep running meanwhile."),
        event("e5", "2026-11-28T13:50:00Z", "shop", "api", "dns.blocked",
          "api.stripe.com is not on the list of websites this box may reach.",
          "If the app should use Stripe, allow it on the box page.", { requires_human: true }),
        event("e4", "2026-11-28T12:10:00Z", "tools", "image-builder", "health.failed",
          "The health check got no answer.", "Look at the logs for a crash or a wrong port."),
        event("e3", "2026-11-28T11:20:00Z", "tools", "downloaded-tool", "oom_killed",
          "The app used all of its memory and was stopped.",
          "Give the box more memory, or check the app for a leak."),
        event("e2", "2026-11-28T11:00:00Z", "tools", "downloaded-tool", "tier.degraded",
          "This machine cannot run virtual machines, so stricter rules are used instead.",
          "Use a machine with hardware virtualisation to run this app safely."),
        event("e1", "2026-11-27T09:12:00Z", "shop", "web", "grant.approved",
          "alex allowed the box to reach \"api\".", null),
      ],
      logs: {
        "shop/web": { lost_lines: 0, lines: [
          { time: "2026-11-28T13:59:58Z", stream: "stdout", text: "GET / 200 12ms" },
        ] },
        "shop/api": { lost_lines: 0, lines: [
          { time: "2026-11-28T13:50:00Z", stream: "stderr", text: "could not resolve api.stripe.com" },
        ] },
        "tools/downloaded-tool": { lost_lines: 128, lines: [
          { time: "2026-11-28T11:19:57Z", stream: "stdout", text: "loading data" },
          { time: "2026-11-28T11:19:59Z", stream: "stdout",
            text: "<script>alert('a log line is only text')</script>" },
        ] },
        "tools/image-builder": { lost_lines: null, lines: [] },
      },
      activity: [
        { project: "shop", from: "web", to: "api", to_kind: "box", result: "allowed",
          count: 412, last_seen: "2026-11-28T13:59:58Z" },
        { project: "shop", from: "api", to: "api.stripe.com:443", to_kind: "internet",
          result: "blocked", count: 3, last_seen: "2026-11-28T13:50:00Z" },
      ],
      specs: [
        { project: "shop", box: "web", status: "verified", checked_at: "2026-11-27T10:00:00Z",
          reason: null, suggested_fix: null, changes: [],
          text: "app: web\narch: x86_64\nruntime:\n  node: 22.3.0\nrun: node server.js\nlistens: [3000]\n" },
        { project: "shop", box: "api", status: "draft", checked_at: null,
          reason: null, suggested_fix: null,
          changes: [{ change: "added", text: "packages: stripe 11.1.0" }],
          text: "app: api\narch: x86_64\nruntime:\n  python: 3.12.7\nrun: gunicorn app:app -b 0.0.0.0:5000\nlistens: [5000]\n" },
        { project: "tools", box: "image-builder", status: "failed", checked_at: "2026-11-28T03:00:00Z",
          reason: "The app did not answer its health check in a clean box.",
          suggested_fix: "Open the logs of the check and add anything the app could not find.",
          changes: [], text: "app: image-builder\n" },
      ],
      settings: {
        parts: [
          { name: "Project network", state: "running", since: null, effect: null, suggested_action: null },
          { name: "File activity", state: "down", since: "2026-11-28T14:02:00Z",
            effect: "Files your apps open are not being recorded.",
            suggested_action: "Restart it from the server." },
          { name: "Log viewer", state: "off", since: null, effect: null, suggested_action: null },
        ],
        tiers: [
          { tier: "namespace", available: true, reason: null, suggested_action: null },
          { tier: "gvisor", available: false, reason: "gVisor is not installed.",
            suggested_action: "Install gVisor from your system's package manager." },
          { tier: "microvm", available: false, reason: "This machine has no hardware virtualisation.",
            suggested_action: "Use a server that offers it, if you run code you do not trust." },
        ],
        retention: { record_hours: 24, size_cap_bytes: 500 * 1024 * 1024 },
      },
    };
  }

  if (typeof module === "object" && module.exports) module.exports = sampleData;
  else (window.glassbox = window.glassbox || {}).sampleData = sampleData;
})();
