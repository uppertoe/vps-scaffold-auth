// code.js draws the sign-in code as a row of boxes over the page's one code
// field, and makes the field easier to fill. It is the second of the two
// scripts the sign-in pages use (passkey.js is the other), served from this
// host and allowed by the page's script-src, which names it exactly.
//
// The design follows the input-otp library and the guidance of web.dev and
// GOV.UK: one real <input> stays in the page and does all the work, so the
// phone's code autofill (autocomplete="one-time-code"), pasting, password
// managers, screen readers and the browser's own editing keys keep working.
// The boxes are drawn beside it, aria-hidden, and only show what the field
// holds. Without this script the page shows the plain field and works as
// before.
//
// Behaviour:
//   - The caret always sits after the last digit, so a digit can never land
//     in the middle. Backspace removes the last digit. A whole or partial
//     selection (select all, double-click, Shift and an arrow) is kept, and
//     typing replaces it, as in any text field.
//   - Anything typed, pasted or filled that is not a digit is dropped:
//     "123 456", "123-456" and "123456 is your sign-in code" all give 123456.
//     Text is not rewritten while a phone keyboard is composing.
//   - Once the field holds the whole code, the form is sent, once for each
//     code: a second press, or the same code again, sends nothing.
//   - After a refused code the page comes back with the same digits
//     selected, so typing the right code replaces them.
//   - "Send a new code" counts down the minute before it can be pressed.
//   - While the site's budget of wrong codes is spent, the page's forms
//     carry a proof-of-work challenge (a hidden field named pow). It is
//     solved in /pow-worker.js as soon as the page loads, usually before the
//     code has been typed, and the counter is appended to the field. A form
//     sent before then waits for it, with the button already showing
//     "Verifying…". When the page's code was held for the pause, "Send a new
//     code" is sent with the proof as soon as it is ready, marked auto=1 so
//     that the next page does not say a new code was sent. If the browser
//     cannot solve it, the forms are sent without it, as without this
//     script, and the page says that codes are paused.
(function () {
  "use strict";

  var STORE = "vps-code-retry";

  function digitsOf(s) { return (String(s).match(/\d/g) || []).join(""); }

  // A pasted line keeps its first run of exactly the code's length (so the
  // email's "123456 is your sign-in code" gives the code, not the date in
  // it); otherwise all its digits.
  function cleanPaste(s, len) {
    var m = String(s).match(new RegExp("(?:^|\\D)(\\d{" + len + "})(?:\\D|$)"));
    return (m ? m[1] : digitsOf(s)).slice(0, len);
  }

  // The refused code is kept for the one page load after it is sent, and
  // for at most a minute; any page that loads this script removes it.
  function readStore() {
    try {
      var v = sessionStorage.getItem(STORE);
      sessionStorage.removeItem(STORE);
      v = v ? JSON.parse(v) : null;
      return v && Date.now() - v.t < 60000 ? v : null;
    } catch (e) { return null; }
  }
  function writeStore(v) { try { sessionStorage.setItem(STORE, JSON.stringify(v)); } catch (e) { /* private mode */ } }

  function enhance(input) {
    var len = parseInt(input.getAttribute("data-length"), 10) || 6;
    if (len < 4 || len > 12) return;
    var form = input.form;
    if (!form) return;
    var button = form.querySelector('button[type="submit"], button:not([type])');

    // The boxes, in two groups for an even length of 6 or more.
    var wrap = document.createElement("div");
    wrap.className = "otp";
    var cellsRow = document.createElement("div");
    cellsRow.className = "otp-cells";
    cellsRow.setAttribute("aria-hidden", "true");
    var groups = (len >= 6 && len % 2 === 0) ? [len / 2, len / 2] : [len];
    var cells = [];
    groups.forEach(function (n) {
      var g = document.createElement("span");
      g.className = "grp";
      for (var i = 0; i < n; i++) { var c = document.createElement("i"); g.appendChild(c); cells.push(c); }
      cellsRow.appendChild(g);
    });
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    wrap.appendChild(cellsRow);

    // The field takes no maxlength: a phone that inserts "123 456" would
    // otherwise be cut to "123 45" before the spaces are dropped. The dots
    // stand in for the placeholder.
    input.removeAttribute("maxlength");
    input.removeAttribute("placeholder");
    input.setAttribute("spellcheck", "false");
    input.setAttribute("autocorrect", "off");
    input.setAttribute("autocapitalize", "off");

    var composing = false, sent = "", busy = false;
    var label = button ? button.textContent : "";
    var busyLabel = input.getAttribute("data-busy") || "";

    function focused() { return document.activeElement === input; }

    function draw() {
      var v = input.value, f = focused();
      var s = input.selectionStart, e = input.selectionEnd;
      var ranged = f && s !== null && e !== null && s !== e;
      for (var i = 0; i < cells.length; i++) {
        var c = cells[i];
        var d = v.charAt(i);
        if (c.textContent !== d) c.textContent = d;
        c.className = "";
        if (ranged && i >= s && i < e) c.className = "sel";
        else if (f && !ranged && !busy && v.length < len && i === v.length) c.className = "on";
      }
    }

    // The caret always sits after the last digit; a selection is kept.
    function pin() {
      if (!focused()) return;
      var n = input.value.length;
      if (input.selectionStart === input.selectionEnd && input.selectionStart !== n) {
        try { input.setSelectionRange(n, n); } catch (e) { /* not focusable yet */ }
      }
    }

    function sync() { pin(); draw(); }
    // Some browsers move the caret after the event that caused it, so the
    // field is read again a moment later, as input-otp does.
    function syncSoon() { sync(); setTimeout(sync, 0); setTimeout(sync, 30); }

    function setValue(v) {
      if (input.value !== v) input.value = v;
    }

    function clear(bad) {
      wrap.classList.toggle("bad", !!bad);
      if (!bad) {
        var err = document.getElementById(input.getAttribute("data-error-id") || "");
        if (err && input.getAttribute("aria-invalid") === "true") { err.hidden = true; input.removeAttribute("aria-invalid"); }
      }
    }

    function maybeSend() {
      var v = input.value;
      if (busy || composing || v.length !== len || !/^\d+$/.test(v) || v === sent) return;
      if (form.requestSubmit) form.requestSubmit(button || undefined);
      else if (button) button.click();
      else form.submit();
    }

    input.addEventListener("compositionstart", function () { composing = true; });
    input.addEventListener("compositionend", function () { composing = false; onInput(); });

    function onInput() {
      if (composing) { draw(); return; }
      var v = digitsOf(input.value).slice(0, len);
      setValue(v);
      if (wrap.classList.contains("bad") && v !== sent) clear(false);
      syncSoon();
      maybeSend();
    }
    input.addEventListener("input", onInput);

    input.addEventListener("paste", function (ev) {
      var data = ev.clipboardData || window.clipboardData;
      var text = data && data.getData ? data.getData("text") : "";
      if (!text) return; // let the browser paste; onInput cleans it
      ev.preventDefault();
      var s = input.selectionStart || 0, e = input.selectionEnd || 0, cur = input.value;
      var pasted = cleanPaste(text, len);
      // A paste of a whole code replaces what is there; a few digits are
      // added where the caret or selection is.
      var v = pasted.length === len ? pasted : (cur.slice(0, s) + pasted + cur.slice(e)).slice(0, len);
      setValue(v);
      onInput();
    });

    ["focus", "blur", "click", "keyup", "select", "mouseup", "touchend"].forEach(function (t) {
      input.addEventListener(t, syncSoon);
    });
    document.addEventListener("selectionchange", function () { if (focused()) syncSoon(); });

    form.addEventListener("submit", function (ev) {
      if (busy) { ev.preventDefault(); return; }
      var v = digitsOf(input.value);
      setValue(v);
      busy = true;
      sent = v;
      wrap.classList.add("busy");
      if (button) {
        button.setAttribute("aria-busy", "true");
        if (busyLabel) button.textContent = busyLabel;
      }
      // Kept for the one page load that follows, so a refused code comes back
      // selected. Only this tab sees it, and the next code page removes it.
      writeStore({ t: Date.now(), form: form.getAttribute("action"), code: v });
      draw();
    });

    // A page restored by Back from the browser's cache comes back as it was
    // left, mid-send: it is made ready again.
    window.addEventListener("pageshow", function (ev) {
      if (!ev.persisted) return;
      busy = false;
      wrap.classList.remove("busy");
      if (button) { button.removeAttribute("aria-busy"); button.textContent = label; }
      draw();
    });

    // A refused code: the same digits, selected, and the boxes marked.
    var before = readStore();
    var refused = input.getAttribute("aria-invalid") === "true";
    if (refused && before && before.form === form.getAttribute("action") && before.code && before.code.length === len) {
      setValue(before.code);
      sent = before.code;
      wrap.classList.add("bad", "shake");
      setTimeout(function () { wrap.classList.remove("shake"); }, 320);
      input.focus();
      try { input.setSelectionRange(0, len); } catch (e) { /* ignore */ }
    } else if (refused) {
      wrap.classList.add("bad");
    }
    if (input.hasAttribute("autofocus") && !focused()) input.focus();
    draw();
  }

  // "Send a new code": the button says how long is left, and is pressed only
  // once the wait is over.
  function countdown(btn) {
    var left = parseInt(btn.getAttribute("data-wait"), 10) || 0;
    var ready = btn.getAttribute("data-ready") || btn.textContent;
    var waiting = btn.getAttribute("data-waiting") || "";
    if (left <= 0 || waiting.indexOf("%d") < 0) return;
    var until = Date.now() + left * 1000;
    btn.disabled = true;
    function tick() {
      var s = Math.ceil((until - Date.now()) / 1000);
      if (s <= 0) { btn.disabled = false; btn.textContent = ready; return; }
      btn.textContent = waiting.replace("%d", String(s));
      setTimeout(tick, 1000 - ((until - Date.now()) % 1000 || 0) + 5);
    }
    tick();
  }

  // The proof of work: one solve for the page, shared by its forms, of
  // which the server accepts the first sent.
  function proofOfWork() {
    var fields = document.querySelectorAll('input[name="pow"][data-pow-salt]');
    if (!fields.length) return;
    var f0 = fields[0];
    var done = false, waiting = [];

    function finish(n) {
      if (done) return;
      done = true;
      var solved = typeof n === "number" && isFinite(n);
      for (var i = 0; i < fields.length; i++) {
        if (solved) fields[i].value = fields[i].value + "." + n;
      }
      var run = waiting;
      waiting = [];
      if (run.length) { run.forEach(function (fn) { fn(); }); return; }
      if (!solved) return;
      for (var j = 0; j < fields.length; j++) {
        if (fields[j].hasAttribute("data-pow-auto") && fields[j].form) {
          // Marked as sent by the page, so the response does not say that a
          // new code was sent: the page already says that one was emailed.
          var mark = document.createElement("input");
          mark.type = "hidden";
          mark.name = "auto";
          mark.value = "1";
          fields[j].form.appendChild(mark);
          fields[j].form.submit();
          return;
        }
      }
    }

    for (var k = 0; k < fields.length; k++) {
      (function (form) {
        if (!form) return;
        var queued = false;
        form.addEventListener("submit", function (ev) {
          if (done || ev.defaultPrevented) return;
          ev.preventDefault();
          if (queued) return;
          queued = true;
          waiting.push(function () { form.submit(); });
        });
      })(fields[k].form);
    }

    var worker;
    try {
      worker = new Worker("/pow-worker.js");
    } catch (e) {
      finish(null);
      return;
    }
    worker.onmessage = function (ev) {
      worker.terminate();
      finish(ev.data && typeof ev.data.n === "number" ? ev.data.n : null);
    };
    worker.onerror = function () { worker.terminate(); finish(null); };
    worker.postMessage({ salt: f0.getAttribute("data-pow-salt"), bits: parseInt(f0.getAttribute("data-pow-bits"), 10) || 0 });
  }

  function start() {
    var fields = document.querySelectorAll("input.code[data-length]");
    for (var i = 0; i < fields.length; i++) enhance(fields[i]);
    proofOfWork();
    if (!fields.length) readStore();
    var resend = document.querySelectorAll("button[data-wait]");
    for (var j = 0; j < resend.length; j++) countdown(resend[j]);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
