#!/usr/bin/env node
/* ═══════════════════════════════════════════════════════════════
   AzIP-Ranger · sync-version.js — propagate the app version from
   js/version.js into the ?v= cache-busting query strings on the
   <script>/<link> tags in index.html.

   js/version.js is the single source of truth. The browser must
   fetch each asset (including version.js itself) before it can read
   any value, so these ?v= strings can't be set at runtime — this
   script keeps them in sync at release time instead.

   Usage:
     node tools/sync-version.js          # rewrite index.html in place
     node tools/sync-version.js --check  # exit 1 if anything is stale
                                          # (no writes — for CI / hooks)
   ═══════════════════════════════════════════════════════════════ */
"use strict";
const fs = require("fs");
const path = require("path");
const V = require("../js/version.js");

const htmlPath = path.join(__dirname, "..", "index.html");
const checkOnly = process.argv.includes("--check");

const html = fs.readFileSync(htmlPath, "utf8");

/* match the ?v=… on every local css/ or js/ asset tag and pin it to V.app */
const re = /((?:src|href)="(?:js|css)\/[^"?]+)\?v=[^"]*"/g;
const stale = [];
const next = html.replace(re, (full, head) => {
  const fixed = `${head}?v=${V.app}"`;
  if (full !== fixed) stale.push(`${head.replace(/^(?:src|href)="/, "")}  →  ?v=${V.app}`);
  return fixed;
});

if (!stale.length) {
  console.log(`✓ index.html already in sync with js/version.js (app v${V.app})`);
  process.exit(0);
}

if (checkOnly) {
  console.error(`✗ index.html is out of sync with js/version.js (app v${V.app}). Stale tags:`);
  stale.forEach(s => console.error("   " + s));
  console.error("\nRun: node tools/sync-version.js");
  process.exit(1);
}

fs.writeFileSync(htmlPath, next);
console.log(`✓ Synced ${stale.length} tag(s) in index.html to app v${V.app}:`);
stale.forEach(s => console.log("   " + s));
