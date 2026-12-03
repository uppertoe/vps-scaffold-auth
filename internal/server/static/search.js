// search.js: live results under the admin search boxes (admin_search.go).
//
// Written by hand, with no framework. Without it each box is a plain GET
// form to /admin/search, which always works; this script only adds to it:
// results from /admin/search.json as the administrator types, the arrow
// keys and Enter to move through and open them, Escape to close them, and
// Cmd-K or Ctrl-K to reach the search from anywhere.
//
// The results are untrusted text. Every element is made with createElement
// and every text set with textContent; nothing is parsed as HTML. A
// result's address is used only if it is a path under /admin/.
(function () {
  "use strict";
  var script = document.currentScript;
  var words = (script && script.dataset) || {};
  var SVG = "http://www.w3.org/2000/svg";
  var ICONS = {
    card: [["rect", { x: "3", y: "5", width: "18", height: "14", rx: "2" }], ["path", { d: "M7 10h4v4H7zM14 10h3M14 14h3" }]],
    domain: [["circle", { cx: "12", cy: "12", r: "4" }], ["path", { d: "M16 8v5a3 3 0 0 0 6 0v-1a10 10 0 1 0-4 8" }]],
    group: [["path", { d: "M4 6h16M4 12h16M4 18h10" }]]
  };
  var TYPING = /^(text|search|email|url|tel|password|number|date|datetime-local|month|week|time)$/;
  var boxes = 0;

  // safeHref is h when it is a path under /admin/, and null otherwise: it
  // must start with /admin/, and hold no backslash, no whitespace or control
  // character, no "//", and no "." or ".." segment in its path, written
  // plainly or as %2e, which a browser would resolve to somewhere else. A
  // query or fragment after the path is kept. testdata/safehref_test.js runs
  // this function as written here.
  function safeHref(h) {
    if (typeof h !== "string" || h.indexOf("/admin/") !== 0) return null;
    if (/[\\\s\u0000-\u001f\u007f]/.test(h) || h.indexOf("//") !== -1) return null;
    var path = h.split(/[?#]/)[0].split("/");
    for (var i = 0; i < path.length; i++) {
      if (/^(\.|%2e){1,2}$/i.test(path[i])) return null;
    }
    return h;
  }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function hidden(e) {
    e.setAttribute("aria-hidden", "true");
    return e;
  }

  // icon is a result's tile: an app's letters on its colour, a person's
  // initials, or the icon of a group, domain group or card.
  function icon(item) {
    var kind = String(item.kind || "");
    if (kind === "app") {
      var tile = /^tile-[0-7]$/.test(item.tile) ? item.tile : "tile-0";
      return hidden(el("span", "sx-ic apptile " + tile, item.letters || ""));
    }
    if (kind === "person") return hidden(el("span", "sx-ic person", item.letters || ""));
    var k = ICONS.hasOwnProperty(kind) ? kind : "group";
    var span = hidden(el("span", "sx-ic " + k));
    var svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    ICONS[k].forEach(function (part) {
      var c = document.createElementNS(SVG, part[0]);
      Object.keys(part[1]).forEach(function (a) { c.setAttribute(a, part[1][a]); });
      svg.appendChild(c);
    });
    span.appendChild(svg);
    return span;
  }

  function countText(n) {
    if (n === 0) return words.count0 || "";
    if (n === 1) return words.count1 || "";
    return (words.countn || "%d").replace("%d", String(n));
  }

  function enhance(form) {
    var input = form.querySelector('input[name="q"]');
    if (!input) return;
    var id = "sx-list-" + (++boxes);
    // The panel holds the listbox, or the line that says nothing matched.
    var panel = el("div", "sx-pop");
    panel.hidden = true;
    var list = el("div");
    list.id = id;
    list.setAttribute("role", "listbox");
    list.setAttribute("aria-label", words.listbox || "");
    var none = el("div", "sx-none");
    panel.appendChild(list);
    panel.appendChild(none);
    var live = el("div", "vh");
    live.setAttribute("role", "status");
    form.appendChild(panel);
    form.appendChild(live);
    input.setAttribute("role", "combobox");
    input.setAttribute("aria-autocomplete", "list");
    input.setAttribute("aria-expanded", "false");
    input.setAttribute("aria-controls", id);
    input.setAttribute("aria-keyshortcuts", "Meta+K Control+K");

    var opts = [], active = -1, timer = 0, ctl = null, seq = 0, shown = null;

    // The sidebar's panel is fixed, to escape the sidebar's scrolling, and
    // placed under its box.
    function place() {
      if (window.getComputedStyle(panel).position !== "fixed") return;
      var r = form.getBoundingClientRect();
      panel.style.top = Math.round(r.bottom + 10) + "px";
      panel.style.left = Math.round(r.left) + "px";
    }
    function open() {
      if (shown === null) return;
      panel.hidden = false;
      input.setAttribute("aria-expanded", opts.length ? "true" : "false");
      place();
    }
    function close() {
      panel.hidden = true;
      input.setAttribute("aria-expanded", "false");
      select(-1);
    }
    function select(i) {
      if (active >= 0 && opts[active]) opts[active].setAttribute("aria-selected", "false");
      active = i;
      if (i < 0 || !opts[i]) {
        active = -1;
        input.removeAttribute("aria-activedescendant");
        return;
      }
      opts[i].setAttribute("aria-selected", "true");
      input.setAttribute("aria-activedescendant", opts[i].id);
      if (opts[i].scrollIntoView) opts[i].scrollIntoView({ block: "nearest" });
    }
    function option(item, cls) {
      var href = safeHref(item && item.href);
      if (!href) return null;
      var a = el("a", "sx-opt" + (cls ? " " + cls : ""));
      a.id = id + "-" + opts.length;
      a.setAttribute("role", "option");
      a.setAttribute("aria-selected", "false");
      a.tabIndex = -1;
      a.setAttribute("href", href);
      opts.push(a);
      return a;
    }
    function row(item) {
      var a = option(item);
      if (!a) return null;
      var txt = el("span", "sx-txt");
      txt.appendChild(el("b", null, item.name || ""));
      if (item.context) txt.appendChild(el("span", null, item.context));
      a.appendChild(icon(item));
      a.appendChild(txt);
      return a;
    }
    function render(d) {
      while (list.firstChild) list.removeChild(list.firstChild);
      opts = [];
      active = -1;
      input.removeAttribute("aria-activedescendant");
      var n = 0;
      if (d.open) {
        var o = row(d.open);
        if (o) { list.appendChild(o); n++; }
      }
      (Array.isArray(d.groups) ? d.groups : []).forEach(function (g, gi) {
        var items = Array.isArray(g.items) ? g.items : [];
        if (!items.length) return;
        var group = el("div");
        var hid = id + "-g" + gi;
        group.setAttribute("role", "group");
        group.setAttribute("aria-labelledby", hid);
        var head = el("div", "sx-gh", g.head || "");
        head.id = hid;
        head.setAttribute("role", "presentation");
        group.appendChild(head);
        items.forEach(function (item) {
          var r = row(item);
          if (r) { group.appendChild(r); n++; }
        });
        list.appendChild(group);
      });
      if (n > 0 && d.all) {
        var all = option({ href: d.all }, "sx-all");
        if (all) {
          all.textContent = d.allText || "";
          var foot = el("div", "sx-foot");
          foot.setAttribute("role", "presentation");
          foot.appendChild(all);
          list.appendChild(foot);
        }
      }
      list.hidden = n === 0;
      none.hidden = n > 0;
      none.textContent = n === 0 ? countText(0) : "";
      live.textContent = countText(n);
    }

    function lookup() {
      var q = input.value.trim();
      if (ctl) ctl.abort();
      ctl = null;
      if (q === "") {
        seq++;
        shown = null;
        live.textContent = "";
        close();
        return;
      }
      var mine = ++seq;
      ctl = typeof AbortController === "function" ? new AbortController() : null;
      fetch("/admin/search.json?q=" + encodeURIComponent(q), {
        credentials: "same-origin",
        redirect: "error",
        headers: { Accept: "application/json" },
        signal: ctl ? ctl.signal : undefined
      }).then(function (r) {
        var type = r.headers.get("Content-Type") || "";
        if (!r.ok || type.indexOf("application/json") !== 0) throw new Error("search");
        return r.json();
      }).then(function (d) {
        if (mine !== seq || !d || typeof d !== "object" || Array.isArray(d)) return;
        shown = q;
        render(d);
        if (document.activeElement === input) open();
      }).catch(function () { /* the form still submits */ });
    }

    input.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(lookup, 150);
    });
    input.addEventListener("focus", function () {
      if (shown !== null && shown === input.value.trim()) open();
    });
    input.addEventListener("keydown", function (e) {
      if (e.isComposing) return;
      switch (e.key) {
        case "ArrowDown":
          if (!opts.length) return;
          e.preventDefault();
          if (panel.hidden) open();
          select(active + 1 < opts.length ? active + 1 : 0);
          break;
        case "ArrowUp":
          if (!opts.length) return;
          e.preventDefault();
          if (panel.hidden) open();
          select(active > 0 ? active - 1 : opts.length - 1);
          break;
        case "Enter":
          if (panel.hidden || active < 0) return;
          var href = safeHref(opts[active].getAttribute("href"));
          if (!href) return;
          e.preventDefault();
          window.location.assign(href);
          break;
        case "Escape":
          if (panel.hidden) return;
          e.preventDefault();
          close();
          break;
        case "Tab":
          close();
          break;
      }
    });
    // A press in the panel keeps the focus in the box; the link opens.
    panel.addEventListener("mousedown", function (e) { e.preventDefault(); });
    form.addEventListener("focusout", function () {
      setTimeout(function () {
        if (!form.contains(document.activeElement)) close();
      }, 0);
    });
    window.addEventListener("resize", function () { if (!panel.hidden) place(); });
    window.addEventListener("scroll", function () { if (!panel.hidden) place(); }, { passive: true });
  }

  var forms = Array.prototype.slice.call(document.querySelectorAll("form[data-sx]"));
  forms.forEach(enhance);

  // The sidebar shows the shortcut once the script can answer it.
  var mac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || "");
  Array.prototype.forEach.call(document.querySelectorAll(".sx-key"), function (k) {
    k.textContent = mac ? "⌘K" : "Ctrl K";
    k.setAttribute("aria-hidden", "true");
    k.hidden = false;
  });

  // Cmd-K or Ctrl-K: the first search box on show, or the search page
  // where none is. Not while typing in another field.
  document.addEventListener("keydown", function (e) {
    if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey || (e.key !== "k" && e.key !== "K")) return;
    var t = e.target;
    var ours = t && t.form && t.form.hasAttribute && t.form.hasAttribute("data-sx");
    if (t && !ours && (t.isContentEditable || t.tagName === "TEXTAREA" || t.tagName === "SELECT" ||
        (t.tagName === "INPUT" && TYPING.test(t.type)))) return;
    e.preventDefault();
    for (var i = 0; i < forms.length; i++) {
      var box = forms[i].querySelector('input[name="q"]');
      if (box && box.getClientRects().length) {
        box.focus();
        box.select();
        return;
      }
    }
    window.location.assign("/admin/search");
  });
})();
