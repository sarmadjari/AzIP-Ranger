#!/usr/bin/env node
/* Regenerate AzIP-Ranger export artifacts headlessly from a saved
   design JSON — same engine + serializers as the web app.
   Usage: node tools/generate.js <design.json> <out-dir>            */
"use strict";
const fs = require("fs");
const path = require("path");
const E = require("../js/engine.js");
const X = require("../js/export.js");

const inFile = process.argv[2] || path.join(__dirname, "..", "Test", "azip-ranger-design.json");
const outDir = process.argv[3] || path.dirname(inFile);

const saved = JSON.parse(fs.readFileSync(inFile, "utf8"));
if (!saved || !saved.state || !saved.state.azure) {
  console.error("Not an azip-ranger design file:", inFile);
  process.exit(1);
}
const state = Object.assign(E.defaultState(), saved.state);
state.onprem = Array.isArray(saved.state.onprem) ? saved.state.onprem : [];

const plan = E.buildPlan(state);
if (!plan.ok || plan.hasErrors) {
  console.error("Plan has errors, nothing written:");
  plan.msgs.filter(m => m.level === "err").forEach(m => console.error("  ERR", m.title, "—", m.text));
  process.exit(2);
}

const write = (name, content) => {
  fs.writeFileSync(path.join(outDir, name), content);
  console.log("wrote", path.join(outDir, name));
};
write("azip-ranger-design.md", X.buildMarkdown(plan, state));
write("azip-ranger-all.csv", X.csvAll(plan));
write("azip-ranger-design.json", X.designJson(state));
plan.msgs.forEach(m => console.log(` ${m.level.toUpperCase().padEnd(4)} ${m.title}`));
