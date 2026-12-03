// Runs safeHref from static/search.js, exactly as written there, against
// the addresses it must keep and those it must refuse. Run by
// TestSearchSafeHrefInNode (admin_search_test.go) with node:
//
//	node internal/server/testdata/safehref_test.js internal/server/static/search.js
//
// It prints one line for each failure and exits 1 if there is any.
"use strict";
const fs = require("fs");

const src = fs.readFileSync(process.argv[2], "utf8");
// The function, from its declaration to the closing brace at its own
// indent. If search.js is reformatted so that this no longer matches, the
// test fails rather than passing on nothing.
const m = src.match(/\n( *)function safeHref\(h\) \{\n[\s\S]*?\n\1\}\n/);
if (!m) {
  console.log("safeHref was not found in " + process.argv[2]);
  process.exit(1);
}
const safeHref = new Function(m[0] + "\nreturn safeHref;")();

const keep = [
  "/admin/",
  "/admin/people?email=amy%40example.com",
  "/admin/people?email=a.b%40example.com",
  "/admin/groups/rch-fellows",
  "/admin/apps/planka",
  "/admin/invitations#inv-12",
  "/admin/cards/3",
  "/admin/search?q=..",
  "/admin/people?email=x#a.b",
  "/admin/groups/v1.2",
];
const refuse = [
  null, undefined, 42, {}, [],
  "",
  "/admin",
  "admin/people",
  "https://evil.example/admin/",
  "//evil.example/admin/",
  "/admin//evil.example",
  "/admin/people?next=//evil.example",
  "/admin/../logout",
  "/admin/./people",
  "/admin/apps/..",
  "/admin/apps/.",
  "/admin/%2e%2e/logout",
  "/admin/%2E%2e/logout",
  "/admin/.%2e/logout",
  "/admin/%2e/people",
  "/admin/apps/%2e%2e?x=1",
  "/admin/\\evil.example",
  "/admin/\\..\\logout",
  "/admin/ people",
  "/admin/people\t",
  "/admin/people\n",
  "/admin/people\r",
  "/admin/peo\u0000ple",
  "/admin/peo\u007fple",
  "/admin/peo ple",
  "/admin/peo ple",
  "javascript:alert(1)//admin/",
  " /admin/",
];

let failed = 0;
for (const h of keep) {
  if (safeHref(h) !== h) {
    console.log("refused, should keep: " + JSON.stringify(h));
    failed++;
  }
}
for (const h of refuse) {
  if (safeHref(h) !== null) {
    console.log("kept, should refuse: " + JSON.stringify(h));
    failed++;
  }
}
console.log((keep.length + refuse.length - failed) + " of " + (keep.length + refuse.length) + " passed");
process.exit(failed ? 1 : 0);
