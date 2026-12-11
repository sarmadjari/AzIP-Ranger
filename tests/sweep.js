#!/usr/bin/env node
/* AzIP-Ranger design sweep. Builds every combination of the main options plus a few thousand
   random designs and checks, for each plan that builds without errors:
     · no overlap, everything inside its VNet, pool and supernet; reference addresses never move
     · the rules Azure sets for named subnets (sizes, no NSG or route table where none is allowed)
     · every route table and NSG a subnet names exists, and the other way round
     · routes: no duplicate prefix, next hop is an address something listens on, never inside
       the subnet the table is attached to; nothing forbidden on GatewaySubnet
     · NSGs: priorities 100 to 4096, unique per direction, no empty source, probes admitted
     · addresses: unique, in a live subnet, outside the five Azure reserves
     · flows: a packet is followed over effective routes (system, BGP, user-defined) from spokes,
       on-premises, platform and management subnets; every hop's NSG and the destination's must
       admit it, every chain element must be crossed, and the reply must retrace the hops
     · exports carry no undefined, NaN or [object Object]; CAF naming leaves no legacy name
   Run: node tests/sweep.js [randomCount] [seed] [--titles]      (about three minutes)
   AZIP_ROOT=<other checkout> runs the same checks against another copy of the engine.       */
"use strict";
const path = require("path");
const ROOT = process.env.AZIP_ROOT || path.join(__dirname, "..");
const ARGS = process.argv.slice(2).filter(a => !a.startsWith("--"));
const N_RANDOM = parseInt(ARGS[0] || "3000", 10);
const SEED = parseInt(ARGS[1] || "20261210", 10);
const C = require(path.join(ROOT, "js", "cidr.js"));
const E = require(path.join(ROOT, "js", "engine.js"));
const X = require(path.join(ROOT, "js", "export.js"));

/* ── bookkeeping ─────────────────────────────────────────────── */
const fails = new Map();           // check → { n, samples[] }
let nBuilt = 0, nValid = 0, nErr = 0, nThrow = 0, nFlowDesigns = 0, nFlows = 0;
const errTitles = new Map(), warnTitles = new Map();
const fail = (check, detail, tag) => {
  const f = fails.get(check) || { n: 0, samples: [] };
  f.n++; if (f.samples.length < 3) f.samples.push(`${detail}  ⟵ ${String(tag).slice(0, 420)}`);
  fails.set(check, f);
};
const bump = (m, k) => m.set(k, (m.get(k) || 0) + 1);

/* ── helpers ─────────────────────────────────────────────────── */
const parsed = new Map();
const P = (c) => { let v = parsed.get(c); if (!v) { v = C.parseCidr(c); parsed.set(c, v); } return v; };
const ipIn = (ip, cidr) => { const c = P(cidr), a = C.ipToInt(ip); return c.ok && a !== null && a >= c.base && a < c.base + c.size; };
const isCidr = (s) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(s);
const isIp = (s) => /^\d+\.\d+\.\d+\.\d+$/.test(s);
const ovl = (a, b) => { const x = P(a), y = P(b); return x.ok && y.ok && C.overlaps(x.base, x.prefix, y.base, y.prefix); };
const inside = (outer, inner) => { const x = P(outer), y = P(inner); return x.ok && y.ok && C.contains(x.base, x.prefix, y.base, y.prefix); };
const at = (cidr, off) => C.intToIp(P(cidr).base + off);
const idOf = (o) => o.id || o.name;
const strip = (s) => String(s || "").replace(/ \(required\)$/, "");
const isNone = (s) => /^(None|-|none)/.test(String(s || "-"));
const privIp = (ip) => ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"].some(c => ipIn(ip, c));

function lpm(routes, destIp) {
  const d = C.ipToInt(destIp);
  let best = null;
  routes.forEach(r => {
    const p = r.prefix === "0.0.0.0/0" ? { ok: true, base: 0, prefix: 0, size: 4294967296 } : P(r.prefix);
    if (!p.ok) return;
    if (Math.floor(d / p.size) * p.size !== p.base) return;
    if (!best || p.prefix > best.len || (p.prefix === best.len && r.src > best.src)) best = { len: p.prefix, via: r.via, src: r.src };
  });
  return best;
}
/* effective routes of a subnet: system routes (own VNet, peerings, Internet), the on-prem
   prefixes a gateway propagates unless the table turns that off, then the table's own routes.
   Longest prefix wins; at equal length user-defined beats BGP beats system.               */
function eff(p, k, table, loc) {
  const r = [{ prefix: "0.0.0.0/0", via: "internet", src: 0 }];
  const sys = (prefix) => r.push({ prefix, via: "direct", src: 0 });
  if (loc.kind === "hub") { p.hub.prefixes.forEach(sys); k.spokeCidrs.forEach(sys); p.platformVnets.forEach(v => sys(v.cidr)); }
  else { sys(loc.cidr); p.hub.prefixes.forEach(sys); }
  const hybrid = p.state.connectivity.expressRoute || p.state.connectivity.vpn;
  if (hybrid && (!table || table.bgp === "Enabled")) p.onprem.forEach(o => r.push({ prefix: o.cidr, via: "gateway", src: 1 }));
  if (table) table.routes.forEach(x => r.push({ prefix: x.prefix, src: 2, via: x.type === "Virtual Appliance" ? String(x.nextHop).split(" ")[0] : x.type === "Internet" ? "internet" : "drop" }));
  return r;
}

/* NSG evaluation. Service tags: Internet covers public addresses, nothing else is assumed. */
const covers = (field, ip) => /^(Any|\*)$/.test(field) || String(field).split(",").map(s => s.trim()).some(c =>
  (isCidr(c) && ipIn(ip, c)) || (c === "Internet" && !privIp(ip)));
const portOk = (spec, port) => /^(Any|\*)$/.test(spec) || String(spec).split(",").some(x => {
  const [a, b] = x.trim().split("-").map(Number); return b ? port >= a && port <= b : port === a; });
const verdict = (nsgObj, src, dst, port) => nsgObj.rules.filter(r => r.dir === "Inbound").sort((a, b) => a.prio - b.prio)
  .find(r => covers(r.src, src) && covers(r.dst, dst) && portOk(r.port, port)) || null;

function ctx(p) {
  const subs = [...p.hub.subnets, ...p.platformVnets.flatMap(v => v.subnets)];
  return {
    subs,
    rt: (id) => p.routeTables.find(r => idOf(r) === id),
    rtByName: (name) => p.routeTables.find(r => r.name === name),
    nsgOn: (s) => s && p.nsgs.find(n => n.name === strip(s.nsg)),
    spokeCidrs: p.pools.flatMap(q => q.allocs).map(a => a.cidr),
    peCidrs: subs.filter(s => (s.key === "pe" || s.key === "secpe") && !s.reserved).map(s => s.cidr),
  };
}

/* follow a packet from a subnet (its route table and where it sits) to `dst`, checking the NSG
   of every hop it is routed to and of the destination subnet. Returns the hops, the source the
   destination sees, and how the last leg is delivered (direct, gateway, internet).           */
const HUB = { kind: "hub" };
function walk(p, k, table, loc, src, dst, port, opts) {
  const steps = [], hops = [], trail = [];
  let seen = src, last = null;
  for (let guard = 0; guard < 16; guard++) {
    if (guard === 15) return { ok: false, steps, hops, why: "routing loop" };
    const hit = lpm(eff(p, k, table, loc), dst);
    last = hit ? hit.via : "none";
    if (!hit || !isIp(hit.via)) break;
    const subnet = k.subs.find(s => ipIn(hit.via, s.cidr));
    if (!subnet) return { ok: false, steps, hops, why: `next hop ${hit.via} is in no planned subnet` };
    if (subnet.reserved) return { ok: false, steps, hops, why: `next hop ${hit.via} is in reserved subnet ${subnet.name}` };
    const n = k.nsgOn(subnet);
    const v = n ? verdict(n, seen, dst, port) : { action: "Allow", name: "(no NSG)" };
    steps.push(`${subnet.name}:${v ? v.name : "no rule"}`);
    hops.push(hit.via);
    const before = seen, inTable = k.rtByName(subnet.rt) || null;
    if (!v || v.action !== "Allow") return { ok: false, steps, hops, why: `${n.name} drops ${seen} → ${dst}:${port} at ${subnet.name}` };
    const tier = p.nva.tiers.find(t => t.groups.some(g => g.hop && g.hop.ip === hit.via));
    if (tier) {
      const g = tier.groups.find(x => x.hop && x.hop.ip === hit.via);
      const fwdCidr = g.extName && /forward/i.test(g.extName) ? g.extSubnet : g.intSubnet;
      /* the Internet-side hop sends Internet-bound traffic out of its external NIC */
      const outCidr = g.egress && !privIp(dst) && g.extSubnet ? g.extSubnet : fwdCidr;
      const chained = tier.nChain + (p.azfw && p.azfw.chain === tier.key ? 1 : 0) > 1 || !!(opts && opts.inbound);
      if (chained || tier.key === "ns" || [...k.spokeCidrs, ...k.peCidrs].some(c => ipIn(dst, c))) seen = at(outCidr, 4);
      const fs = k.subs.find(s => s.cidr === outCidr);
      table = k.rtByName(fs.rt);
      if (!table && !isNone(fs.rt)) return { ok: false, steps, hops, why: `${fs.name} names route table ${fs.rt}, which is not planned` };
      loc = HUB;
    } else if (p.azfw && p.azfw.ip === hit.via) {
      const priv = ipIn(dst, p.masterRows[0].cidr) || p.onprem.some(o => ipIn(dst, o.cidr));
      /* forced tunnelling hides the client toward the Internet; toward private endpoints the
         plan asks for application rules or forced SNAT, so the endpoint sees the firewall    */
      /* in a lateral chain the plan requires always-SNAT on the firewall */
      if (p.azfw.chain === "ew" || p.azfw.chain === "fw" || (p.azfw.chain && !priv) || k.peCidrs.some(c => ipIn(dst, c))) seen = p.azfw.ip;
      table = k.rt("RT-AzureFirewallSubnet") || null;
      loc = HUB;
    } else return { ok: false, steps, hops, why: `next hop ${hit.via} is neither a load balancer, an NVA NIC nor the firewall` };
    trail.push({ ip: hit.via, name: subnet.name, inTable, before, after: seen });
  }
  const want = privIp(dst) && p.onprem.some(o => ipIn(dst, o.cidr)) ? "gateway" : ipIn(dst, p.masterRows[0].cidr) ? "direct" : "internet";
  if (last !== want) return { ok: false, steps, hops, why: `last leg to ${dst} is ${last}, expected ${want}` };
  const dSub = k.subs.find(s => !s.reserved && ipIn(dst, s.cidr));
  const dNsg = k.nsgOn(dSub);
  if (dNsg) {
    const v = verdict(dNsg, seen, dst, port);
    steps.push(`${dSub.name}:${v ? v.name : "no rule"}`);
    if (!v || v.action !== "Allow") return { ok: false, steps, hops, why: `${dNsg.name} drops ${seen} → ${dst}:${port} at the destination ${dSub.name}` };
  }
  return { ok: true, steps, hops, trail, seen, snat: seen !== src };
}

/* the reply, hop by hop backwards. A hop that translated is answered at its own address and
   must be reached directly; a hop that did not must be crossed again by routing. The last
   leg must reach the client, not re-enter the chain. Returns null or what goes wrong.      */
function replyFault(p, k, w, from, clientIp) {
  let pos = from, target = w.seen;
  const via = (q, ip) => lpm(eff(p, k, q.table, q.loc), ip).via;
  for (let i = w.trail.length - 1; i >= 0; i--) {
    const h = w.trail[i];
    if (h.after !== h.before) {
      if (pos) { const v = via(pos, target); if (v !== "direct") return `reply to ${h.name} (${target}) is not delivered directly: ${v}`; }
      target = h.before;
    } else if (pos) {
      const v = via(pos, target);
      if (v !== h.ip) return `reply goes around ${h.name}, which kept the source: ${v}`;
    }
    pos = { table: h.inTable, loc: HUB };
  }
  if (pos && w.trail.length) {
    const v = via(pos, clientIp);
    const want = p.onprem.some(o => ipIn(clientIp, o.cidr)) ? "gateway" : "direct";
    if (v !== want) return `reply to the client ${clientIp} leaves ${w.trail[0].name} via ${v}, expected ${want}`;
  }
  return null;
}

/* ── invariants ──────────────────────────────────────────────── */
function check(state, tag) {
  nBuilt++;
  let p;
  try { p = E.buildPlan(JSON.parse(JSON.stringify(state))); }
  catch (e) { nThrow++; fail("engine throws", e.stack.split("\n").slice(0, 3).join(" | "), tag); return null; }
  (p.msgs || []).forEach(m => {
    if (!m || typeof m.title !== "string" || typeof m.text !== "string" || !/^(err|warn|info)$/.test(m.level)) fail("finding shape", JSON.stringify(m), tag);
    else if (/undefined|NaN|\[object|null\b/.test(m.title + " " + m.text)) fail("finding text carries undefined/NaN/null", `${m.title}: ${m.text.slice(0, 160)}`, tag);
    if (m.level === "err") bump(errTitles, m.title.replace(/"[^"]*"/g, '"…"').replace(/\d+/g, "N").replace(/vnet-[a-z0-9-]+/g, "vnet-…"));
    if (m.level === "warn") bump(warnTitles, m.title.replace(/\([^)]*\)/g, "(…)").replace(/"[^"]*"/g, '"…"').replace(/\d+/g, "N").replace(/vnet-[a-z0-9-]+/g, "vnet-…"));
  });
  if (!p.ok || p.hasErrors) { nErr++; return p; }
  nValid++;
  const k = ctx(p);
  const master = p.masterRows[0].cidr;
  const caf = p.naming === "caf";

  /* S1 · containment and overlap */
  const hubLive = p.hub.subnets.filter(s => !s.reserved);
  hubLive.forEach(s => { if (!p.hub.prefixes.some(h => inside(h, s.cidr))) fail("hub subnet outside the declared hub prefixes", `${s.name} ${s.cidr} not in ${p.hub.prefixes.join("+")}`, tag); });
  const pairOverlap = (list, what) => { for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) if (ovl(list[i].cidr, list[j].cidr)) fail(`${what} overlap`, `${list[i].name} ${list[i].cidr} × ${list[j].name} ${list[j].cidr}`, tag); };
  pairOverlap(p.hub.subnets, "hub subnets");
  p.platformVnets.forEach(v => { v.subnets.forEach(s => { if (!inside(v.cidr, s.cidr)) fail("platform subnet outside its VNet", `${s.name} ${s.cidr} not in ${v.cidr}`, tag); }); pairOverlap(v.subnets, "platform subnets"); });
  const allocs = p.pools.flatMap(q => q.allocs);
  const vnets = [...p.hub.prefixes.map((c, i) => ({ name: `hub#${i}`, cidr: c })), ...p.platformVnets.map(v => ({ name: v.name, cidr: v.cidr })), ...allocs.map(a => ({ name: a.name, cidr: a.cidr }))];
  pairOverlap(vnets, "VNets");
  vnets.forEach(v => { if (!inside(master, v.cidr)) fail("VNet outside the supernet", `${v.name} ${v.cidr}`, tag); });
  p.pools.forEach(q => q.allocs.forEach(a => { if (!inside(q.cidr, a.cidr)) fail("spoke outside its pool", `${a.name} ${a.cidr} not in ${q.cidr}`, tag); }));
  p.pools.forEach(q => [...p.hub.prefixes, ...p.platformVnets.map(v => v.cidr)].forEach(c => { if (ovl(q.cidr, c)) fail("spoke pool overlaps hub or platform VNet", `${q.cidr} × ${c}`, tag); }));
  for (let i = 0; i < p.pools.length; i++) for (let j = i + 1; j < p.pools.length; j++) if (ovl(p.pools[i].cidr, p.pools[j].cidr)) fail("spoke pools overlap", `${p.pools[i].cidr} × ${p.pools[j].cidr}`, tag);
  p.onprem.forEach(o => { if (ovl(o.cidr, master)) fail("on-prem overlaps the supernet in a valid plan", o.cidr, tag); });
  if (p.region2) vnets.forEach(v => { if (ovl(p.region2.cidr, v.cidr)) fail("Region 2 reservation overlaps a Region 1 VNet", `${p.region2.cidr} × ${v.name} ${v.cidr}`, tag); });
  if (p.region2 && !inside(master, p.region2.cidr)) fail("Region 2 outside the supernet", p.region2.cidr, tag);
  if (p.sandbox) { if (ovl(p.sandbox.block, master) && !p.msgs.some(m => /No free non-routable block/.test(m.title))) fail("sandbox block overlaps the supernet silently", p.sandbox.block, tag); }

  /* S2/S3 · Azure rules for the named subnets */
  const need = { GatewaySubnet: 27, AzureFirewallSubnet: 26, AzureFirewallManagementSubnet: 26, AzureBastionSubnet: 26, RouteServerSubnet: 26 };
  hubLive.forEach(s => {
    if (need[s.name] && s.prefix > need[s.name]) fail("Azure-mandated subnet too small", `${s.name} /${s.prefix}`, tag);
    if (/^(dnsin|dnsout)$/.test(s.key) && s.prefix > 28) fail("DNS resolver subnet too small", `${s.name} /${s.prefix}`, tag);
    if (/^(GatewaySubnet|AzureFirewallSubnet|AzureFirewallManagementSubnet|RouteServerSubnet)$/.test(s.name) && !isNone(s.nsg)) fail("NSG on a subnet that takes none", `${s.name} ← ${s.nsg}`, tag);
    if (/^(AzureFirewallManagementSubnet|RouteServerSubnet|AzureBastionSubnet)$/.test(s.name) && !isNone(s.rt)) fail("route table on a subnet that takes none", `${s.name} ← ${s.rt}`, tag);
    if (s.name === "AzureBastionSubnet" && isNone(s.nsg)) fail("Bastion without its NSG", s.nsg, tag);
    if (/^(dnsin|dnsout)$/.test(s.key) && s.delegation !== "Microsoft.Network/dnsResolvers") fail("DNS resolver subnet not delegated", s.name, tag);
  });

  /* S4 · every reference resolves, both ways */
  k.subs.filter(s => !s.reserved).forEach(s => {
    if (!isNone(s.rt) && !k.rtByName(s.rt)) fail("subnet names a route table that is not planned", `${s.name} → ${s.rt}`, tag);
    if (!isNone(s.nsg) && !k.nsgOn(s)) fail("subnet names an NSG that is not planned", `${s.name} → ${s.nsg}`, tag);
    if (/undefined|null/.test(`${s.name}${s.cidr}${s.rt}${s.nsg}${s.purpose}`)) fail("subnet row carries undefined", s.name, tag);
  });
  const subNames = new Set(k.subs.filter(s => !s.reserved).map(s => s.name));
  p.routeTables.forEach(r => {
    if (r.name.startsWith("(")) return;
    const targets = String(r.appliesTo).split(",").map(x => x.trim()).filter(x => subNames.has(x));
    const generic = /spoke|every subnet of|Application Gateway/i.test(r.appliesTo);
    if (!targets.length && !generic) fail("route table applies to no planned subnet", `${r.name} → ${r.appliesTo}`, tag);
    targets.forEach(t => { const s = k.subs.find(x => x.name === t); if (s.rt !== r.name) fail("route table and subnet disagree", `${r.name} says ${t}, ${t} says ${s.rt}`, tag); });
  });
  p.nsgs.forEach(n => {
    const targets = String(n.appliesTo).split(",").map(x => x.trim()).filter(x => subNames.has(x));
    const generic = /spoke|tiers|Application Gateway/i.test(n.appliesTo);
    if (!targets.length && !generic) fail("NSG applies to no planned subnet", `${n.name} → ${n.appliesTo}`, tag);
    targets.forEach(t => { const s = k.subs.find(x => x.name === t); if (strip(s.nsg) !== n.name) fail("NSG and subnet disagree", `${n.name} says ${t}, ${t} says ${s.nsg}`, tag); });
  });

  /* S5/S6 · routes */
  const hopIps = new Set([...p.ilbs.map(l => l.vip), ...(p.azfw ? [p.azfw.ip] : []), ...p.nva.tiers.flatMap(t => t.groups.filter(g => g.hop && g.hop.kind === "nic").map(g => g.hop.ip))]);
  p.routeTables.forEach(r => {
    if (r.name.startsWith("(")) return;
    const seenP = new Set(), seenN = new Set();
    const own = String(r.appliesTo).split(",").map(x => x.trim()).map(t => k.subs.find(x => x.name === t)).filter(Boolean);
    r.routes.forEach(x => {
      if (seenP.has(x.prefix)) fail("duplicate prefix in one route table", `${r.name}: ${x.prefix}`, tag); seenP.add(x.prefix);
      if (seenN.has(x.name)) fail("duplicate route name in one route table", `${r.name}: ${x.name}`, tag); seenN.add(x.name);
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,78}[A-Za-z0-9_]$/.test(x.name)) fail("route name Azure would reject", `${r.name}: "${x.name}"`, tag);
      const pp = x.prefix === "0.0.0.0/0" ? { ok: true, exact: true } : P(x.prefix);
      if (!pp.ok || pp.exact === false) fail("route prefix invalid or unaligned", `${r.name}: ${x.prefix}`, tag);
      if (!["Virtual Appliance", "Internet", "None"].includes(x.type)) fail("unexpected next-hop type", `${r.name}: ${x.name} ${x.type}`, tag);
      if (x.type === "Virtual Appliance") {
        const ip = String(x.nextHop).split(" ")[0];
        if (!hopIps.has(ip)) fail("route points at an address nothing listens on", `${r.name}: ${x.name} → ${x.nextHop}`, tag);
        own.forEach(s => { if (ipIn(ip, s.cidr)) fail("route table sends a subnet's traffic to a next hop inside that subnet", `${r.name} on ${s.name}: ${x.name} → ${ip}`, tag); });
      }
    });
    if (idOf(r) === "RT-GatewaySubnet") {
      if (r.routes.some(x => x.prefix === "0.0.0.0/0")) fail("0.0.0.0/0 on GatewaySubnet", r.name, tag);
      if (r.bgp !== "Enabled") fail("gateway route propagation off on GatewaySubnet", r.bgp, tag);
      const gw = p.hub.subnets.find(s => s.name === "GatewaySubnet");
      r.routes.forEach(x => { if (gw && inside(x.prefix, gw.cidr)) fail("GatewaySubnet UDR covers the GatewaySubnet itself", `${x.name} ${x.prefix}`, tag); });
      p.hub.prefixes.forEach(h => r.routes.forEach(x => { if (x.prefix === h) fail("GatewaySubnet UDR equals a hub prefix", x.prefix, tag); }));
    }
    if (r.routes.length > 400 && !p.msgs.some(m => /Route tables need AVNM|Route-table limit/.test(m.title))) fail("more than 400 routes without a finding", `${r.name}: ${r.routes.length}`, tag);
  });

  /* S7 · NSG rules */
  p.nsgs.forEach(n => {
    ["Inbound", "Outbound"].forEach(dir => {
      const rs = n.rules.filter(r => r.dir === dir), pr = new Set(), nm = new Set();
      rs.forEach(r => {
        if (pr.has(r.prio)) fail("duplicate NSG priority", `${n.name} ${dir} ${r.prio}`, tag); pr.add(r.prio);
        if (nm.has(r.name)) fail("duplicate NSG rule name", `${n.name} ${r.name}`, tag); nm.add(r.name);
        if (!(r.prio >= 100 && r.prio <= 4096)) fail("NSG priority out of range", `${n.name} ${r.name} ${r.prio}`, tag);
        if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,78}[A-Za-z0-9_]$/.test(r.name)) fail("NSG rule name Azure would reject", `${n.name}: "${r.name}"`, tag);
        [r.src, r.dst].forEach(f => {
          if (f == null || f === "" || /undefined|null/.test(String(f))) fail("NSG rule with an empty source or destination", `${n.name} ${r.name}: ${f}`, tag);
          String(f).split(",").map(x => x.trim()).forEach(c => { if (/^\d/.test(c) && !(isCidr(c) && P(c).ok)) fail("NSG rule with a malformed range", `${n.name} ${r.name}: ${c}`, tag); });
        });
        if (!/^(Any|\*|[\d,\- ]+)$/.test(String(r.port))) fail("NSG rule with a malformed port", `${n.name} ${r.name}: ${r.port}`, tag);
        if (!/^(TCP|UDP|Any|ICMP)$/.test(r.proto)) fail("NSG rule with an unknown protocol", `${n.name} ${r.name}: ${r.proto}`, tag);
      });
      if (dir === "Inbound" && !rs.some(r => r.action === "Deny" && r.prio === 4096)) fail("NSG without the closing inbound deny", n.name, tag);
    });
  });
  /* a subnet that hosts load-balanced NICs must admit the probes */
  const lbSubs = new Set(p.nva.tiers.flatMap(t => t.groups.filter(g => g.ha && g.vip).map(g => g.intName)));
  if (p.publicLbs.length) p.publicLbs.forEach(l => lbSubs.add(l.subnet));
  lbSubs.forEach(name => {
    const s = k.subs.find(x => x.name === name), n = k.nsgOn(s);
    if (n && !n.rules.some(r => r.dir === "Inbound" && r.src === "AzureLoadBalancer" && r.action === "Allow")) fail("load-balanced subnet does not admit the health probe", `${name} (${n.name})`, tag);
  });

  /* S8 · addresses */
  const ipSeen = new Map();
  const claim = (ip, who) => {
    if (!ip) return;
    if (ipSeen.has(ip)) fail("address used twice", `${ip}: ${ipSeen.get(ip)} and ${who}`, tag); ipSeen.set(ip, who);
    const s = k.subs.find(x => ipIn(ip, x.cidr));
    if (!s) { fail("address in no planned subnet", `${who} ${ip}`, tag); return; }
    if (s.reserved) fail("address in a reserved subnet", `${who} ${ip} in ${s.name}`, tag);
    const off = C.ipToInt(ip) - P(s.cidr).base;
    if (off < 4 || off >= P(s.cidr).size - 1) fail("address Azure reserves", `${who} ${ip} in ${s.cidr}`, tag);
  };
  p.ilbs.forEach(l => claim(l.vip, l.name));
  if (p.azfw) claim(p.azfw.ip, "Azure Firewall");
  if (p.dns) { claim(p.dns.inbound, "DNS inbound"); claim(p.dns.outbound, "DNS outbound"); }
  p.nva.tiers.forEach(t => t.groups.forEach(g => g.instances.forEach(i => {
    claim(i.ext, `${i.name} ext`); claim(i.int, `${i.name} int`); claim(i.mgmt, `${i.name} mgmt`);
    if (g.extSubnet && i.ext && !ipIn(i.ext, g.extSubnet)) fail("NIC outside the subnet its group names", `${i.name} ext ${i.ext} vs ${g.extSubnet}`, tag);
    if (!ipIn(i.int, g.intSubnet)) fail("NIC outside the subnet its group names", `${i.name} int ${i.int} vs ${g.intSubnet}`, tag);
  })));
  const instNames = p.nva.tiers.flatMap(t => t.instances.map(i => i.name));
  if (new Set(instNames).size !== instNames.length) bump(warnTitles, "(harness) duplicate NVA instance names");
  const lbNames = [...p.ilbs, ...p.publicLbs].map(l => l.name);
  if (new Set(lbNames).size !== lbNames.length) fail("two load balancers share a name", lbNames.join(","), tag);
  const rtNames = p.routeTables.map(r => r.name), nsgNames = p.nsgs.map(n => n.name), snNames = p.hub.subnets.map(s => s.name);
  if (new Set(rtNames).size !== rtNames.length) fail("two route tables share a name", rtNames.join(","), tag);
  if (new Set(nsgNames).size !== nsgNames.length) fail("two NSGs share a name", nsgNames.join(","), tag);
  if (new Set(snNames).size !== snNames.length) fail("two hub subnets share a name", snNames.join(","), tag);

  /* S13 · CAF names */
  if (caf) {
    const mandated = /^(GatewaySubnet|AzureFirewallSubnet|AzureFirewallManagementSubnet|AzureBastionSubnet|RouteServerSubnet)$/;
    const names = [...rtNames.filter(n => !n.startsWith("(")), ...nsgNames, ...lbNames, ...k.subs.map(s => s.name)];
    names.forEach(n => { if (!mandated.test(n) && !/^[a-z0-9][a-z0-9-]{0,78}[a-z0-9]$/.test(n)) fail("name is not a CAF name", n, tag); });
  }

  /* S12 · exports */
  try {
    const md = X.buildMarkdown(p, state, "2026-01-01"), csv = X.csvAll(p);
    [["markdown", md], ["csv", csv]].forEach(([what, txt]) => {
      const m = /.{0,60}(undefined|NaN|\[object Object\]).{0,40}/.exec(txt);
      if (m) fail(`${what} export carries undefined/NaN/[object]`, m[0].replace(/\n/g, "⏎"), tag);
    });
    if (caf) { const m = /.{0,50}\b(RT|NSG|ILB|ELB|Subnet)-[A-Z][A-Za-z]+.{0,30}/.exec(md); if (m) fail("legacy name left in a CAF export", m[0].replace(/\n/g, "⏎"), tag); }
    JSON.parse(X.designJson(state));
  } catch (e) { fail("export throws", e.message, tag); }

  /* S9–S11 · flows */
  const arch = p.state.security.arch === "mixed" ? "dual" : p.state.security.arch;
  const hybrid = p.state.connectivity.expressRoute || p.state.connectivity.vpn;
  if (["dual", "single", "azfw"].includes(arch) && allocs.length >= 2) {
    nFlowDesigns++;
    const web = { ip: "8.8.8.8", name: "Internet" };
    const wl = k.rt("RT-Spoke-Workloads"), gwRt = k.rt("RT-GatewaySubnet");
    const sub = (key) => k.subs.find(s => s.key === key && !s.reserved);
    const A = { ip: at(allocs[0].cidr, 10), name: "spoke", table: wl, loc: { kind: "spoke", cidr: allocs[0].cidr } };
    const B = { ip: at(allocs[1].cidr, 10), name: "other spoke", table: wl, loc: { kind: "spoke", cidr: allocs[1].cidr } };
    const O = p.onprem.length && hybrid && gwRt ? { ip: at(p.onprem[0].cidr, 10), name: "on-premises", table: gwRt, loc: HUB } : null;
    const plat = (key) => { const s = sub(key); if (!s) return null; const v = p.platformVnets.find(x => x.subnets.includes(s));
      return { ip: at(s.cidr, 4), name: s.name, key, table: k.rtByName(s.rt) || null, loc: { kind: "plat", cidr: v.cidr }, noRt: isNone(s.rt) }; };
    const hubEp = (key) => { const s = sub(key); return s ? { ip: at(s.cidr, 4), name: s.name, key, table: k.rtByName(s.rt) || null, loc: HUB } : null; };
    const F = [];
    const add = (from, to, port) => { if (from && to) F.push({ from, to, port: port || 443 }); };
    add(A, web); add(A, B); add(A, O); add(O, A);
    ["dc", "mon", "jump", "auto", "backup", "sectools"].forEach(key => {
      const e = plat(key); if (!e) return;
      const port = key === "dc" ? 389 : key === "jump" ? 22 : key === "sectools" ? 514 : 443;
      if (/^(dc|mon|sectools)$/.test(key)) add(A, e, port);
      if (/^(dc|jump|sectools)$/.test(key)) add(O, e, port);
      add(e, A); add(e, web); add(e, O);
    });
    ["pe", "secpe"].forEach(key => { const e = plat(key); add(A, e); add(O, e); });
    ["nvam", "nvamew"].forEach(key => {
      const e = hubEp(key); if (!e || !e.table) return;
      add(O, e); add(e, O);
      if (e.table.routes.some(r => r.prefix === "0.0.0.0/0")) add(e, web);
      add(plat("jump"), e, 22);
    });
    F.forEach(f => {
      nFlows++;
      const label = `${f.from.name} → ${f.to.name}`.replace(/snet-|Subnet-/g, "").replace(/-/g, "").toLowerCase();
      const w = walk(p, k, f.from.table, f.from.loc, f.from.ip, f.to.ip, f.port);
      if (!w.ok) { fail(`flow dropped: ${label}`, `${w.why} [${w.steps.join(" > ")}]`, tag); return; }
      /* and the reply must retrace it */
      if (f.to.noRt && !w.snat && w.hops.length && arch !== "azfw") { fail(`reply bypasses the inspector: ${label}`, `out ${w.hops.join(">")}, ${f.to.name} has no route table and the source was not translated`, tag); return; }
      const fault = replyFault(p, k, w, f.to === web ? null : { table: f.to.table, loc: f.to.loc }, f.from.ip);
      if (fault) fail(`reply path broken: ${label}`, `${fault} [out ${w.steps.join(" > ")}]`, tag);
    });
    /* every chain element is crossed */
    [["ew", B.ip], ["ns", web.ip], ["fw", web.ip], ["fw", B.ip]].forEach(([key, dst]) => {
      const tier = p.nva.tiers.find(t => t.key === key); if (!tier) return;
      const want = tier.nChain + (p.azfw && p.azfw.chain === key ? 1 : 0);
      const w = walk(p, k, wl, A.loc, A.ip, dst, 443);
      if (w.ok && w.hops.length !== want) fail("chain not crossed element by element", `${tier.label} to ${dst}: crossed ${w.hops.length} of ${want} [${w.steps.join(" > ")}]`, tag);
    });
    /* inbound path: public load balancer → inbound hop 1 → … → workload */
    p.nva.tiers.filter(t => t.inbound && t.inbound.via === "nva").forEach(t => {
      const path = t.groups.filter(g => g.inMember).sort((a, b) => a.inIdx - b.inIdx), first = path[0];
      const ext = k.subs.find(s => s.cidr === first.extSubnet);
      if (!ext) { fail("inbound hop 1 has no external subnet", first.display, tag); return; }
      if (ext.key !== "nsext") fail("inbound hop 1 is not in the Internet-facing subnet", `${first.display} external NIC in ${ext.name}`, tag);
      const n = k.nsgOn(ext), nic = first.instances.length ? first.instances[0].ext : at(ext.cidr, 10);
      const v = n && verdict(n, web.ip, nic, 443);
      if (!v || v.action !== "Allow") fail("inbound: external NSG drops published traffic at the NIC", `${n && n.name} ${web.ip} → ${nic}:443`, tag);
      const vf = n && verdict(n, web.ip, "20.50.60.70", 443);
      if (!vf || vf.action !== "Allow") bump(warnTitles, "(harness) inbound with Floating IP on would be dropped by the external NSG");
      const fs = k.subs.find(s => s.cidr === first.intSubnet);
      const w = walk(p, k, k.rtByName(fs.rt) || null, HUB, at(first.intSubnet, 4), A.ip, 443, { inbound: true });
      if (!w.ok) fail("inbound path dropped", `${t.label}: ${w.why} [${w.steps.join(" > ")}]`, tag);
      else if (replyFault(p, k, w, { table: wl, loc: A.loc }, at(first.intSubnet, 4))) fail("inbound reply path broken", `${t.label}: ${replyFault(p, k, w, { table: wl, loc: A.loc }, at(first.intSubnet, 4))}`, tag);
      else if (w.hops.length !== path.length - 1) fail("inbound path not crossed hop by hop", `${t.label}: crossed ${w.hops.length} of ${path.length - 1} after hop 1 [${w.steps.join(" > ")}]`, tag);
    });
    /* what no route sends there stays out */
    const refused = (n, src, dst, port) => { const v = verdict(n, src, dst, port); return !v || v.action !== "Allow"; };
    ["ewint", "nsint"].forEach(key => { const s = sub(key), n = k.nsgOn(s); if (n && !refused(n, web.ip, A.ip, 443)) fail("inspector NSG admits an Internet source", n.name, tag); });
    ["nvam", "nvamew"].forEach(key => { const s = sub(key), n = k.nsgOn(s); if (n && !refused(n, A.ip, at(s.cidr, 4), 22)) fail("NVA management admits a spoke", n.name, tag); });
    ["dc", "jump", "mon"].forEach(key => { const s = sub(key), n = k.nsgOn(s); if (n && !refused(n, web.ip, at(s.cidr, 4), 443)) fail("platform subnet admits an Internet source", n.name, tag); });
  }
  return p;
}

/* ── reference-layout address stability ──────────────────────── */
const anchors = new Map();          // supernet|key → Set(cidr)
function noteAnchors(p, state) {
  if (!p || !p.ok || p.hasErrors || p.mode !== "reference") return;
  [...p.hub.subnets, ...p.platformVnets.flatMap(v => v.subnets)].forEach(s => {
    if (/^(nsint|ewint)\d|fwd$|^nsin\d/.test(s.key)) return;         // chain segments follow the chain
    const id = `${state.azure.cidr}|${s.key}`;
    if (!anchors.has(id)) anchors.set(id, new Set());
    anchors.get(id).add(s.cidr);
  });
}

/* ── 1 · the systematic sweep: every one of these is a legitimate design ── */
const grp = (role, kind) => Object.assign({ kind: kind || "vm", count: 2, min: 2, max: 4, name: "", names: [] }, role ? { role } : {});
const nsShapes = {
  "ns1": () => [grp("both")], "ns1-noin": () => [grp("chain")], "ns2": () => [grp("chain"), grp("both")], "ns3": () => [grp("chain"), grp("chain"), grp("both")],
  "ns2-noin": () => [grp("chain"), grp("chain")], "ns1+in": () => [grp("chain"), grp("inbound")], "ns2+in2": () => [grp("chain"), grp("both"), grp("inbound")],
  "ns1+px": () => [grp("both"), grp("proxy")], "ns1-vmss": () => [grp("both", "vmss")], "ns2+2in": () => [grp("chain"), grp("chain"), grp("inbound"), grp("inbound")],
};
const ewShapes = { "ew1": () => [grp()], "ew2": () => [grp(), grp()], "ew3": () => [grp(), grp(), grp()], "ew1+px": () => [grp(), grp("proxy")], "ew1-vmss": () => [grp(null, "vmss")] };
let sweep = 0, sweepErr = 0;
const sweepErrs = new Map();
["dual", "single", "azfw", "none"].forEach(arch => {
  const nsK = arch === "dual" || arch === "single" ? Object.keys(nsShapes) : ["ns1"];
  const ewK = arch === "dual" ? Object.keys(ewShapes) : ["ew1"];
  nsK.forEach(nk => ewK.forEach(ek => {
    const nsChain = nsShapes[nk]().filter(g => g.role === "chain" || g.role === "both").length, ewChain = ewShapes[ek]().filter(g => !g.role).length;
    const fwOpts = [null];
    if (arch === "dual") { for (let i = 1; i <= nsChain + 1; i++) fwOpts.push(["ns", i]); for (let i = 1; i <= ewChain + 1; i++) fwOpts.push(["ew", i]); }
    if (arch === "single") for (let i = 1; i <= nsChain + 1; i++) fwOpts.push(["ns", i]);
    fwOpts.forEach(fw => [0, 1, 2, 3, 4, 5, 6, 7].forEach(bits => ["reference", "auto"].forEach(mode => ["caf", "legacy"].forEach(naming => {
      if (arch !== "dual" && arch !== "single" && bits) return;
      if (arch === "single" && (bits & 3)) return;                       // single-arm and per-tier management need two tiers
      const s = E.defaultState();
      s.security.arch = arch; s.azure.mode = mode; s.azure.naming = naming;
      s.security.ns.groups = nsShapes[nk](); s.security.ew.groups = ewShapes[ek]();
      if (fw) { s.security.azfwAdd = true; s.security.azfwTier = fw[0]; s.security.azfwPos = fw[1]; }
      s.security.ewSingleArm = !!(bits & 1); s.security.nvaMgmtSplit = !!(bits & 2); s.security.nvaMgmtOob = !!(bits & 4);
      s.platform.security = !!(bits & 2);
      s.onprem.push({ id: 2, name: "Branch", cidr: "172.20.0.0/16" });
      s.spokes.push({ id: 9, name: "shop", env: "prod", size: "M", type: "online" });
      const tag = `sweep ${arch}/${nk}/${ek}/fw=${fw ? fw.join("@") : "-"}/bits=${bits}/${mode}/${naming}`;
      sweep++;
      const p = check(s, tag);
      noteAnchors(p, s);
      if (p && (!p.ok || p.hasErrors)) { sweepErr++; p.msgs.filter(m => m.level === "err").forEach(m => { const key = m.title; if (!sweepErrs.has(key)) sweepErrs.set(key, tag); }); }
    }))));
  }));
});

/* ── 2 · random designs ─────────────────────────────────────── */
let seed = SEED >>> 0;
const rnd = () => { seed |= 0; seed = seed + 0x6D2B79F5 | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };
const pick = (a) => a[Math.floor(rnd() * a.length)];
const coin = (pr) => rnd() < (pr == null ? 0.5 : pr);
for (let i = 0; i < N_RANDOM; i++) {
  const s = E.defaultState();
  s.azure.cidr = pick(["10.0.0.0/12", "10.0.0.0/12", "10.0.0.0/12", "10.0.0.0/8", "172.16.0.0/12", "10.64.0.0/13", "10.32.0.0/16", "10.8.0.0/14", "100.64.0.0/12"]);
  s.azure.mode = pick(["reference", "auto"]); s.azure.headroom = coin(); s.azure.hubTight = coin(0.3); s.azure.naming = pick(["caf", "legacy"]);
  s.azure.reserveRegion2 = coin(); s.azure.region = pick(["westeurope", "uaenorth", "East US 2", "swedencentral"]);
  s.onprem = [];
  const sites = ["192.168.0.0/16", "172.20.0.0/16", "172.30.0.0/20", "192.0.2.0/24", "10.200.0.0/16"];
  const nSites = pick([0, 1, 1, 1, 2, 3]);
  for (let j = 0; j < nSites; j++) s.onprem.push({ id: j + 1, name: `Site ${j + 1}`, cidr: sites[j] });
  s.connectivity = { expressRoute: coin(0.7), vpn: coin(0.6), routeServer: coin(0.3) };
  s.security.arch = pick(["dual", "dual", "dual", "single", "single", "azfw", "none"]);
  const rg = (roles) => { const g = grp(pick(roles), coin(0.2) ? "vmss" : "vm"); g.count = pick([1, 2, 2, 3]); g.min = pick([1, 2, 2]); g.max = pick([2, 4, 10]); if (coin(0.2)) g.name = pick(["Palo Alto", "fortigate", "IDS", "Check Point", "waf"]); if (coin(0.4)) g.inPos = pick([1, 2, 3]); return g; };
  s.security.ns.groups = Array.from({ length: pick([1, 1, 2, 2, 3, 4]) }, () => rg(["chain", "chain", "both", "both", "inbound", "proxy"]));
  s.security.ew.groups = Array.from({ length: pick([1, 1, 2, 3]) }, () => { const g = rg(["chain", "chain", "chain", "proxy"]); delete g.inPos; return g; });
  s.security.azfwAdd = coin(0.4); s.security.azfwTier = pick(["ns", "ew"]); s.security.azfwPos = pick([1, 1, 2, 3, 4, 5]);
  s.security.azfwReserve = coin(); s.security.azfwMgmt = coin(); s.security.nvaMgmtSplit = coin(0.3); s.security.ewSingleArm = coin(0.3); s.security.nvaMgmtOob = coin(0.3);
  s.platform = { identity: coin(0.8), management: coin(0.8), security: coin(0.4) };
  Object.keys(s.services).forEach(key => { s.services[key] = coin(0.75); });
  s.spokes = [];
  const nSp = pick([0, 1, 2, 3, 5, 8, 14]);
  for (let j = 0; j < nSp; j++) s.spokes.push({ id: j + 1, name: pick(["crm", "erp", "data", "shop", "hr", "iot"]), env: pick(["prod", "dev", "test", "sandbox"]), size: pick(["S", "S", "M", "M", "L"]), type: pick(["corp", "corp", "corp", "online", "sandbox"]) });
  const p = check(s, `random#${i} ${JSON.stringify({ a: s.azure, c: s.connectivity, sec: s.security, pl: s.platform, sv: s.services, on: s.onprem.map(o => o.cidr), sp: s.spokes.map(x => x.env + x.size + x.type[0]).join(",") })}`);
  noteAnchors(p, s);
}

/* ── report ──────────────────────────────────────────────────── */
console.log(`built ${nBuilt} designs (${sweep} systematic, ${N_RANDOM} random) · valid ${nValid} · with errors ${nErr} · threw ${nThrow}`);
console.log(`flow designs ${nFlowDesigns} · flows walked ${nFlows}`);
console.log(`systematic designs refused: ${sweepErr}`);
[...sweepErrs.entries()].forEach(([t, tag]) => console.log(`   ERR "${t}"  first: ${tag}`));
const moved = [...anchors.entries()].filter(([, v]) => v.size > 1);
console.log(`reference anchors that moved: ${moved.length}`);
moved.slice(0, 20).forEach(([id, v]) => console.log(`   ${id}: ${[...v].join(" | ")}`));
console.log(`\nFAILED CHECKS: ${fails.size}`);
[...fails.entries()].sort((a, b) => b[1].n - a[1].n).forEach(([c, f]) => { console.log(`\n✗ ${c} ×${f.n}`); f.samples.forEach(x => console.log(`    ${x.slice(0, 900)}`)); });
if (process.argv.includes("--titles")) {
  console.log("\nerror titles:"); [...errTitles.entries()].sort((a, b) => b[1] - a[1]).forEach(([t, n]) => console.log(`  ${String(n).padStart(6)}  ${t}`));
  console.log("\nwarning titles:"); [...warnTitles.entries()].sort((a, b) => b[1] - a[1]).forEach(([t, n]) => console.log(`  ${String(n).padStart(6)}  ${t}`));
}
process.exit(fails.size ? 1 : 0);
