// The demonstration build's one message to the Front desk: that a sign-in
// is under way, with a fixed title. It names no path, address or code, is
// sent only to the Front desk's exact origin, and nothing listens for a
// reply. It does nothing outside a frame.
(function () {
  "use strict";
  var me = document.currentScript;
  if (!me || window.parent === window) {
    return;
  }
  var origin = me.getAttribute("data-origin");
  var title = me.getAttribute("data-title");
  if (!origin || origin === "*") {
    return;
  }
  window.parent.postMessage({ type: "signing-in", title: title }, origin);
})();
