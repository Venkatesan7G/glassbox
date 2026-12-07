// The only way this package builds page content.
//
// Box names, log lines, reasons and everything else coming from a box or the
// core is untrusted. It can only ever become a text node or the value of a
// harmless attribute: there is no HTML string anywhere in the package.
"use strict";
(function () {
  const TAGS = new Set([
    "a", "button", "code", "dd", "div", "dl", "dt", "h1", "h2", "h3", "header",
    "input", "label", "li", "main", "nav", "ol", "p", "pre", "section", "small",
    "span", "strong", "table", "tbody", "td", "th", "thead", "tr", "ul",
  ]);
  const ATTRIBUTES = new Set([
    "aria-current", "aria-label", "autocomplete", "class", "disabled", "href",
    "role", "type",
  ]);
  const EVENTS = new Set(["click", "input"]);
  const TEXT_LIMIT = 4000;

  // Only objects made by h() count as elements, so data read from outside can
  // never pass itself off as one.
  const made = new WeakSet();

  // Control characters, line separators, invisible and direction-changing
  // characters, and lone surrogates. Newline and tab are kept.
  const HIDDEN =
    /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

  // Makes hidden characters visible and says how much was cut off.
  function cleanText(value) {
    let text = String(value);
    let rest = 0;
    if (text.length > TEXT_LIMIT) {
      rest = text.length - TEXT_LIMIT;
      text = text.slice(0, TEXT_LIMIT);
    }
    text = text.replace(HIDDEN, (c) =>
      "[U+" + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0") + "]");
    return rest ? text + " ... (" + rest + " more characters not shown)" : text;
  }

  function h(tag, props, ...children) {
    if (!TAGS.has(tag)) throw new Error("element not allowed: " + tag);
    const attributes = {};
    const handlers = {};
    for (const [name, value] of Object.entries(props || {})) {
      if (name === "on") {
        for (const [event, handler] of Object.entries(value)) {
          if (!EVENTS.has(event) || typeof handler !== "function") {
            throw new Error("event handler not allowed: " + event);
          }
          handlers[event] = handler;
        }
        continue;
      }
      if (!ATTRIBUTES.has(name)) throw new Error("attribute not allowed: " + name);
      if (value === undefined || value === null || value === false) continue;
      const text = value === true ? "" : String(value);
      // links stay inside this page
      if (name === "href" && !text.startsWith("#/")) {
        throw new Error("link target not allowed");
      }
      if (name === "type" && !["button", "text"].includes(text)) {
        throw new Error("type not allowed");
      }
      attributes[name] = cleanText(text);
    }
    const list = [];
    const add = (child) => {
      if (child === undefined || child === null || child === false) return;
      if (Array.isArray(child)) child.forEach(add);
      else if (typeof child === "string" || typeof child === "number") {
        list.push(cleanText(child));
      } else if (made.has(child)) list.push(child);
      else throw new Error("unexpected value where text was expected");
    };
    children.forEach(add);
    const node = Object.freeze({ tag, attributes, handlers, children: list });
    made.add(node);
    return node;
  }

  function build(node, document) {
    if (typeof node === "string") return document.createTextNode(node);
    if (!made.has(node)) throw new Error("not an element");
    const element = document.createElement(node.tag);
    for (const [name, value] of Object.entries(node.attributes)) {
      element.setAttribute(name, value);
    }
    for (const [event, handler] of Object.entries(node.handlers)) {
      element.addEventListener(event, handler);
    }
    for (const child of node.children) element.appendChild(build(child, document));
    return element;
  }

  function mount(root, node, document) {
    const element = build(node, document);
    while (root.firstChild) root.removeChild(root.firstChild);
    root.appendChild(element);
  }

  // A path segment for a "#/..." link.
  function segment(value) {
    return encodeURIComponent(String(value).replace(
      /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "\uFFFD"));
  }

  const api = Object.freeze({ h, mount, cleanText, segment });
  if (typeof module === "object" && module.exports) module.exports = api;
  else (window.glassbox = window.glassbox || {}).safeDom = api;
})();
