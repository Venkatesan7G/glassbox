// Browser start-up. The only place that chooses where data comes from: when the
// core API exists, a client for its Unix socket replaces the sample one here.
"use strict";
(function () {
  const crash = document.getElementById("crash");

  // FAIL-1: if the interface itself breaks, say so. textContent only.
  function report(detail) {
    crash.textContent = "The glassbox page had an error and may be out of date. " +
      "What to do: reload the page. Detail: " + String(detail);
  }
  window.addEventListener("error", (e) => report(e.message));
  window.addEventListener("unhandledrejection", (e) =>
    report(e.reason && e.reason.message ? e.reason.message : e.reason));

  const { app, createSampleClient, sampleData } = window.glassbox || {};
  if (!app || !createSampleClient || !sampleData) {
    report("a part of the page did not load");
    return;
  }
  const instance = app.createApp({
    client: createSampleClient(sampleData()),
    root: document.getElementById("app"),
    document,
  });
  const show = () => instance.show(window.location.hash).catch((e) => report(e.message));
  window.addEventListener("hashchange", () => {
    crash.textContent = "";
    show();
  });
  show();
})();
