#!/usr/bin/env node
/* AzIP-Ranger unit tests, validates routing/NSG correctness and
   reference-layout anchor preservation.
   Run: node tests/run.js                                            */
"use strict";
const fs = require("fs");
const path = require("path");
const C = require("../js/cidr.js");
const E = require("../js/engine.js");
const X = require("../js/export.js");

let pass = 0, fail = 0;
const ok = (cond, name, detail) => {
  if (cond) { pass++; console.log("  ✓", name); }
  else { fail++; console.log("  ✗", name, detail ? `, ${detail}` : ""); }
};
const section = (t) => console.log(`\n■ ${t}`);

/* ── tiny LPM simulator (mirrors Microsoft route selection: longest
   prefix first; at equal prefix User > BGP > System) ───────────── */
const PRIO = { UDR: 2, BGP: 1, SYS: 0 };
function lpm(routes, destIp) {
  const d = C.parseCidr(destIp + "/32").base;
  let best = null;
  routes.forEach(r => {
    const p = r.prefix === "0.0.0.0/0" ? { ok: true, base: 0, prefix: 0, size: 4294967296 } : C.parseCidr(r.prefix);
    if (!p.ok) return;
    if (Math.floor(d / p.size) * p.size !== p.base) return;
    if (!best || p.prefix > best.len || (p.prefix === best.len && PRIO[r.src] > PRIO[best.src])) {
      best = { len: p.prefix, src: r.src, via: r.via };
    }
  });
  return best;
}
const udrs = (rt) => rt.routes.map(r => ({
  prefix: r.prefix, src: "UDR",
  via: r.type === "Virtual Network" ? "direct" : (r.nextHop || "").split(" ")[0],
}));

/* ════════ scenario 1: pinned fixture (dual + EW-chained AzFW) ═══ */
section("Scenario 1, fixture (dual tier, 4×NS + 3×EW groups, AzFW chained EW pos 3, 5 spokes)");
const saved = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "dual-chained-5spokes.json"), "utf8"));
const st1 = Object.assign(E.defaultState(), saved.state);
const p1 = E.buildPlan(st1);
ok(p1.ok, "plan builds without blocking errors");
const rt = (n) => p1.routeTables.find(r => r.name === n);
const nsg = (n) => p1.nsgs.find(x => x.name === n);
const sub = (n) => p1.hub.subnets.find(s => s.name === n);

/* anchors preserved */
ok(sub("GatewaySubnet").cidr === "10.0.0.0/26" && sub("AzureBastionSubnet").cidr === "10.0.1.0/26" &&
   sub("Subnet-NS-Internal").cidr === "10.0.3.0/24" && sub("Subnet-EW-Internal").cidr === "10.0.5.0/24" &&
   sub("Subnet-NVA-Management").cidr === "10.0.7.0/24" && sub("Subnet-PrivateEndpoints-Hub").cidr === "10.0.8.0/24",
   "baseline subnet anchors unchanged");
ok(p1.ilbs.find(l => l.name === "ILB-NS-Outbound").vip === "10.0.3.100" &&
   p1.ilbs.find(l => l.name === "ILB-EW-Outbound").vip === "10.0.5.100", "entry VIP anchors unchanged (.100)");
ok(p1.azfw && p1.azfw.ip === "10.0.0.132", "Azure Firewall private IP = first usable of the /26");

/* chain segments have their own subnets + VIPs */
ok(sub("Subnet-NS-Internal-2") && sub("Subnet-NS-Internal-4") && sub("Subnet-EW-Internal-3") && sub("Subnet-EW-Forward"),
   "chain-segment + forward subnets exist");
ok(sub("Subnet-NS-Internal-2").cidr === "10.0.9.0/24", "chain subnets appended after the anchors (10.0.9.0+)");
ok(p1.ilbs.find(l => l.name === "lbi-ew-ew2").vip === "10.0.12.100", "chain group VIP = .100 of its OWN subnet");
const ewT = p1.nva.tiers.find(t => t.key === "ew");
ok(new Set(ewT.groups.map(g => g.intSubnet)).size === 3, "each chained EW group in a distinct internal subnet");

/* spoke routes: exact hub prefixes + direct-return exemptions */
const spokeRt = rt("RT-Spoke-Workloads");
const hasRoute = (table, prefix, viaContains) => table.routes.some(r =>
  r.prefix === prefix && (!viaContains || String(r.nextHop).includes(viaContains) || (viaContains === "direct" && r.type === "Virtual Network")));
ok(hasRoute(spokeRt, "10.0.0.0/19", "10.0.5.100") && hasRoute(spokeRt, "10.0.32.0/19", "10.0.5.100") &&
   hasRoute(spokeRt, "10.0.64.0/19", "10.0.5.100"), "spoke To-Hub uses the hub's EXACT /19 prefixes (ties beat peering)");
ok(hasRoute(spokeRt, "10.0.0.0/16", "10.0.5.100"), "inspected /16 black-hole kept for unassigned hub space");
ok(hasRoute(spokeRt, "10.0.1.0/26", "direct"), "To-Bastion-Direct exempts Bastion returns from inspection");
["10.0.5.0/24", "10.0.12.0/24", "10.0.13.0/24", "10.0.3.0/24", "10.0.9.0/24", "10.0.10.0/24", "10.0.11.0/24"].forEach(cidr =>
  ok(hasRoute(spokeRt, cidr, "direct"), `direct-return route for NVA subnet ${cidr}`));

/* hub-side per-spoke exact routes */
const spokeCidrs = p1.pools.flatMap(p => p.allocs).map(a => a.cidr);
["RT-GatewaySubnet", "RT-Platform-Workloads", "RT-Management", "RT-NVA-Mgmt", "RT-NS-External", "RT-AzureFirewallSubnet"].forEach(n => {
  const t = rt(n);
  ok(t && spokeCidrs.every(cs => t.routes.some(r => r.prefix === cs)), `${n} has one EXACT-prefix route per spoke`);
  ok(t && !t.routes.some(r => r.prefix === "10.4.0.0/14"), `${n} carries no /14 summary (would lose to peering routes)`);
});

/* RT-NS-Internal does not steer NS→spoke returns into the EW ILB */
ok(!rt("RT-NS-Internal").routes.some(r => spokeCidrs.includes(r.prefix) || r.prefix === "10.4.0.0/14"),
   "RT-NS-Internal has no To-Spokes route (one-sided EW flows eliminated)");

/* cascade wiring incl. the firewall slot */
ok(hasRoute(rt("RT-NS-Internal"), "0.0.0.0/0", "10.0.9.100"), "NS segment 1 → ns2");
ok(hasRoute(rt("RT-NS-Internal-3"), "0.0.0.0/0", "10.0.11.100"), "NS segment 3 → ns4");
ok(rt("RT-NS-Internal-4").routes.length === 0 && rt("RT-NS-Internal-4").bgp === "Disabled",
   "NS last segment: empty RT (egress via external NICs), BGP off");
ok(rt("RT-EW-Forward") && spokeCidrs.every(cs => hasRoute(rt("RT-EW-Forward"), cs, "10.0.12.100")),
   "EW group 1 forwards from its forward subnet → ew2");
ok(spokeCidrs.every(cs => hasRoute(rt("RT-EW-Internal-2"), cs, "10.0.0.132")), "EW segment 2 → Azure Firewall (hop 3)");
ok(spokeCidrs.every(cs => hasRoute(rt("RT-AzureFirewallSubnet"), cs, "10.0.13.100")), "Azure Firewall → ew3 (hop 4)");
ok(rt("RT-EW-Internal-3").bgp === "Enabled" && hasRoute(rt("RT-EW-Internal-3"), "10.0.0.0/16", "direct"),
   "EW last segment delivers via Virtual Network, BGP on");
ok(rt("RT-EW-Internal").bgp === "Enabled" && hasRoute(rt("RT-EW-Internal"), "10.4.0.0/14", "direct"),
   "RT-EW-Internal (group 1 client side) unchanged in chained mode");
ok(p1.msgs.some(m => m.level === "warn" && /chain depth/.test(m.title)), "depth > 3 produces a WARN (Section 19.3)");

/* ── effective-route simulation of the deployed design ── */
section("Scenario 1, effective-route simulation (LPM + source priority)");
const hubPeerings = spokeCidrs.map(cs => ({ prefix: cs, src: "SYS", via: "peering" }));
const hubOwn = ["10.0.0.0/19", "10.0.32.0/19", "10.0.64.0/19"].map(cp => ({ prefix: cp, src: "SYS", via: "intra-vnet" }));
const spokePeer = ["10.0.0.0/19", "10.0.32.0/19", "10.0.64.0/19"].map(cp => ({ prefix: cp, src: "SYS", via: "peering" }));

const spokeEff = [{ prefix: "10.4.0.0/22", src: "SYS", via: "intra-vnet" }, ...spokePeer, ...udrs(spokeRt)];
ok(lpm(spokeEff, "10.0.33.10").via === "10.0.5.100", "spoke→DC now inspected (was: peering bypass)");
ok(lpm(spokeEff, "10.0.8.10").via === "10.0.5.100", "spoke→hub PE now inspected + SNAT'd (was: denied at PE NSG)");
ok(lpm(spokeEff, "10.0.1.5").via === "direct", "spoke→Bastion returns stay direct (symmetric)");
ok(lpm(spokeEff, "10.0.13.4").via === "direct", "spoke→EW SNAT NIC direct (return path)");
ok(lpm(spokeEff, "10.4.0.77").via === "intra-vnet", "intra-spoke stays on the VNet system route");
ok(lpm(spokeEff, "10.4.4.10").via === "10.0.5.100", "spoke→spoke inspected");
ok(lpm(spokeEff, "8.8.8.8").via === "10.0.3.100", "spoke→internet → NS chain entry");
ok(lpm(spokeEff, "192.168.1.10").via === "10.0.5.100", "spoke→on-prem → EW chain entry");

const gwEff = [...hubOwn, ...hubPeerings, ...udrs(rt("RT-GatewaySubnet")), { prefix: "192.168.0.0/16", src: "BGP", via: "gateway" }];
ok(lpm(gwEff, "10.4.0.10").via === "10.0.5.100", "on-prem→spoke now inspected (was: peering bypass + stateful drop on return)");
ok(lpm(gwEff, "10.0.33.10").via === "10.0.5.100", "on-prem→shared services inspected (unchanged)");
const platEff = [...hubOwn, ...hubPeerings, ...udrs(rt("RT-Platform-Workloads"))];
ok(lpm(platEff, "10.4.0.10").via === "10.0.5.100", "platform→spoke now inspected, symmetric with spoke→platform");
const fwEff = [...hubOwn, ...hubPeerings, ...udrs(rt("RT-AzureFirewallSubnet"))];
ok(lpm(fwEff, "10.4.0.10").via === "10.0.13.100", "firewall→spoke continues the chain to ew3 (was: peering bypass)");
const ew2Eff = [...hubOwn, ...hubPeerings, ...udrs(rt("RT-EW-Internal-2"))];
ok(lpm(ew2Eff, "10.4.4.10").via === "10.0.0.132", "ew2→spokeB forwards to the firewall");
ok(lpm(ew2Eff, "10.0.5.4").via === "intra-vnet", "ew2 returns to the previous segment ride system routes");

/* NSG fixes */
section("Scenario 1, NSG fixes");
const pe = nsg("NSG-PrivateEndpoints");
ok(pe.rules.some(r => r.name === "AllowFromOwnSpoke" && r.prio === 90), "per-spoke PE NSG allows the spoke's own workloads");
ok(pe.rules.some(r => r.name === "AllowFromInspection-SNAT" && r.src === "10.0.13.0/24"),
   "PE SNAT rule tracks the LAST EW chain segment", JSON.stringify(pe.rules.find(r => r.prio === 100)));
const ss = nsg("NSG-SharedServices");
ok(ss.rules.some(r => r.name === "AllowKeyVaultPE" && r.dst === "10.0.35.0/24" && r.src.includes("10.0.13.0/24")),
   "Key Vault PE subnet reachable (post-SNAT + intra-hub sources)");
const nsInt = nsg("NSG-NS-Internal");
ok(nsInt.rules.some(r => r.name === "AllowFromChainSegments"), "NS chain hop-to-hop traffic allowed");
ok(nsInt.rules.find(r => r.name === "AllowFromChainSegments").src.includes("10.0.9.0/24"), "chain rule covers segment subnets");
const ewInt = nsg("NSG-EW-Internal");
ok(ewInt.rules.some(r => r.name === "AllowFromChainSegments") && ewInt.rules.some(r => r.name === "AllowFromAzureFirewall"),
   "EW chain segments + firewall sources allowed");
ok(ewInt.appliesTo.includes("Subnet-EW-Internal-3") && ewInt.appliesTo.includes("Subnet-EW-Forward"),
   "NSG-EW-Internal covers all EW chain subnets");
ok(!nsg("NSG-Spoke-App").rules.some(r => r.name === "AllowFromDataTier"), "no dead data→app 1433 rule");
ok(nsg("NSG-Management").rules.find(r => r.name === "AllowFromPlatform").src === p1.hub.prefixes.join(", "),
   "NSG-Management scoped to declared hub prefixes");
const bast = nsg("NSG-Bastion");
ok(["AllowBastionHostCommunication", "AllowSshRdpOutbound", "AllowBastionCommunication", "AllowHttpOutbound"]
   .every(n => bast.rules.find(r => r.name === n).proto === "Any"), "Bastion protocol split matches the MS summary table");

/* guardrails + overlap hygiene */
section("Scenario 1, guardrails & hygiene");
ok(p1.capacity.guardrails.some(g => g.name.startsWith("UDRs per route table")), "routes-per-table guardrail present");
ok(p1.capacity.guardrails.find(g => g.name === "VNet peerings on the hub").note.includes("Region-2"),
   "peering count explains the +1 Region-2 reservation");
const actives = p1.hub.subnets.map(s => C.parseCidr(s.cidr));
let overlaps = 0;
for (let i = 0; i < actives.length; i++) for (let j = i + 1; j < actives.length; j++) {
  if (C.overlaps(actives[i].base, actives[i].prefix, actives[j].base, actives[j].prefix)) overlaps++;
}
ok(overlaps === 0, "no hub subnet overlaps (incl. chain subnets)");
ok(p1.hub.subnets.filter(s => s.section === "conn").every(s => {
  const c2 = C.parseCidr(s.cidr);
  return C.contains(C.parseCidr("10.0.0.0/19").base, 19, c2.base, c2.prefix);
}), "all Connectivity subnets stay inside the /19");

/* exporter consistency */
const md = X.buildMarkdown(p1, st1, "2026-06-12");
ok(md.includes("RT-EW-Internal-2") && md.includes("AllowKeyVaultPE") && md.includes("To-Bastion-Direct"),
   "markdown export carries the fixes");
const csv = X.csvAll(p1);
ok(csv.includes("Subnet-EW-Forward") && csv.split("\r\n").some(l => l.includes("reserved") && l.includes("Reserved")),
   "CSV export includes chain subnets and reserved template rows");

/* ════════ scenario 2: default (single group per tier) ════════════ */
section("Scenario 2, default state (single-group tiers): backwards compatibility");
const st2 = E.defaultState();
const p2 = E.buildPlan(st2);
const rt2 = (n) => p2.routeTables.find(r => r.name === n);
ok(p2.ok, "default plan builds");
ok(!p2.hub.subnets.some(s => /Internal-\d|Forward/.test(s.name)), "no chain subnets for single-group tiers");
ok(rt2("RT-EW-Internal").bgp === "Enabled" && rt2("RT-EW-Internal").routes.length === 2, "RT-EW-Internal identical to reference layout");
ok(rt2("RT-NS-Internal").routes.length === 0, "RT-NS-Internal empty (no To-Spokes route)");
ok(rt2("RT-Spoke-Workloads").routes.some(r => r.prefix === "10.0.32.0/19"), "spoke To-Hub /19s present");
ok(p2.ilbs.length === 2 && p2.ilbs.every(l => /\.100$/.test(l.vip)), "two ILBs at .100, reference-layout parity");
ok(rt2("RT-GatewaySubnet").routes.filter(r => r.name.startsWith("To-")).some(r => r.prefix === "10.4.0.0/22"),
   "gateway per-spoke routes in default scenario");

/* ════════ scenario 3: auto mode + VMSS + standalone ══════════════ */
section("Scenario 3, auto mode, VMSS group, standalone proxy");
const st3 = E.defaultState();
st3.azure.mode = "auto";
st3.security.ew.groups = [
  { kind: "vm", count: 2 }, { kind: "vmss", min: 2, max: 4 }, { kind: "vm", count: 2, standalone: true, name: "proxy" },
];
const p3 = E.buildPlan(st3);
ok(p3.ok, "auto-mode plan builds");
const ewT3 = p3.nva.tiers.find(t => t.key === "ew");
ok(ewT3.groups.filter(g => !g.standalone).length === 2 && ewT3.groups.find(g => g.standalone), "groups parsed");
const solo = ewT3.groups.find(g => g.standalone);
const g1 = ewT3.groups.find(g => g.chainIdx === 1);
ok(solo.intSubnet === g1.intSubnet && solo.vip !== g1.vip, "standalone shares group 1's subnet on the VIP ladder");
const spokeRt3 = p3.routeTables.find(r => r.name === "RT-Spoke-Workloads");
ok(spokeRt3.routes.some(r => r.prefix === p3.hub.prefixes[0]), "auto mode: To-Hub matches the declared hub prefix exactly");

/* ════════ scenario 3b: every architecture path builds cleanly ════════ */
section("Scenario 3b, architecture matrix smoke tests");
const variants = [
  ["single 1-group", s => { s.security.arch = "single"; }],
  ["single 3-chain", s => { s.security.arch = "single"; s.security.ns.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }, { kind: "vmss", min: 2, max: 4 }]; }],
  ["single + AzFW pos2", s => { s.security.arch = "single"; s.security.azfwAdd = true; s.security.azfwPos = 2; s.security.ns.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }],
  ["legacy mixed NVA=NS (migrated)", s => { s.security.arch = "mixed"; s.security.mixedNvaRole = "ns"; }],
  ["legacy mixed NVA=EW chained (migrated)", s => { s.security.arch = "mixed"; s.security.mixedNvaRole = "ew"; s.security.ew.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }],
  ["azfw only", s => { s.security.arch = "azfw"; }],
  ["none", s => { s.security.arch = "none"; }],
  ["NS chain, AzFW entry", s => { s.security.azfwAdd = true; s.security.azfwTier = "ns"; s.security.azfwPos = 1; s.security.ns.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }],
  ["EW chain, AzFW last", s => { s.security.azfwAdd = true; s.security.azfwTier = "ew"; s.security.azfwPos = 3; s.security.ew.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }],
];
variants.forEach(([name, mut]) => {
  const s = E.defaultState();
  mut(s);
  try {
    const p = E.buildPlan(s);
    ok(p.ok && !p.msgs.some(m => m.level === "err"), `${name}: builds without errors`);
    if (p.ok && p.routeTables.length && s.security.arch !== "none") {
      const sr = p.routeTables.find(r => r.name === "RT-Spoke-Workloads");
      ok(sr && p.hub.prefixes.every(hp => sr.routes.some(r2 => r2.prefix === hp)),
        `${name}: spoke RT carries the declared hub prefixes`);
    }
  } catch (e) { ok(false, `${name}: crashed, ${e.message}`); }
});

/* ════════ scenario 4: GENERIC invariants over the current Test design ══ */
/* No hard-coded subnet numbers, every expectation is derived from the plan
   itself, so this scenario validates ANY design saved in Test/.            */
const testFile = path.join(__dirname, "..", "Test", "azip-ranger-design.json");
if (fs.existsSync(testFile)) {
  section("Scenario 4, current Test design (generic best-practice invariants)");
  const st4 = Object.assign(E.defaultState(), JSON.parse(fs.readFileSync(testFile, "utf8")).state);
  st4.onprem = Array.isArray(st4.onprem) ? st4.onprem : [];
  const p4 = E.buildPlan(st4);
  ok(p4.ok, "plan builds");
  if (p4.ok) {
    const rt4 = (n) => p4.routeTables.find(r => r.name === n);
    const allocs = p4.pools.flatMap(p => p.allocs);
    const sCidrs = allocs.map(a => a.cidr);
    const hubPrefixes = p4.hub.prefixes;
    const ref = p4.mode === "reference";

    /* per-spoke routing invariants */
    const spokeRt4 = rt4("RT-Spoke-Workloads");
    if (spokeRt4) {
      ok(hubPrefixes.every(hp => spokeRt4.routes.some(r => r.prefix === hp)),
        "spoke RT carries every declared hub prefix exactly");
      const steering = ["RT-GatewaySubnet", "RT-Platform-Workloads", "RT-Management", "RT-NVA-Mgmt", "RT-NS-External", "RT-FW-External", "RT-AzureFirewallSubnet"];
      steering.forEach(n => {
        const t = rt4(n);
        if (!t) return;
        ok(sCidrs.every(cs => t.routes.some(r => r.prefix === cs)), `${n}: exact route per spoke (${sCidrs.length})`);
        ok(!t.routes.some(r => r.prefix === "10.4.0.0/14"), `${n}: no spoke summary prefix`);
      });
      /* direct-return exemptions for every NVA internal subnet */
      const inSubs = (p4.nva ? p4.nva.tiers : []).flatMap(t => t.groups.map(g => g.intSubnet)).filter((v, i, a) => v && a.indexOf(v) === i);
      inSubs.forEach(cidr2 => ok(
        spokeRt4.routes.some(r => r.prefix === cidr2 && r.type === "Virtual Network"),
        `spoke RT direct-return for ${cidr2}`));
      const nsInt = rt4("RT-NS-Internal");
      if (nsInt) ok(!nsInt.routes.some(r => sCidrs.includes(r.prefix) || r.prefix === "10.4.0.0/14"),
        "RT-NS-Internal carries no spoke routes");
    }

    /* cascade wiring invariants, derived from the chain sequences */
    (p4.nva ? p4.nva.tiers : []).forEach(t => {
      const fwChain = p4.azfw && p4.azfw.chain ? (p4.azfw.chain === "fw" ? "fw" : p4.azfw.chain) : null;
      const els = t.groups.filter(g => !g.standalone).map(g => ({ kind: "nva", hop: g.hop, g }));
      if (fwChain === t.key && p4.azfw) els.splice(p4.azfw.chainPos - 1, 0, { kind: "fw", hop: { ip: p4.azfw.ip } });
      els.forEach((e2, i) => {
        const nxt = els[i + 1];
        if (!nxt) return;
        if (e2.kind === "fw") {
          const fwRt = rt4("RT-AzureFirewallSubnet");
          ok(fwRt && fwRt.routes.length > 0 && fwRt.routes.every(r => r.nextHop.includes(nxt.hop.ip)),
            `firewall RT forwards to next element ${nxt.hop.ip}`);
        } else {
          const ci = e2.g.chainIdx;
          const names = ci === 1
            ? [t.key === "ew" ? "RT-EW-Forward" : t.key === "fw" ? "RT-FW-Forward" : "RT-NS-Internal"]
            : [`RT-${t.key.toUpperCase()}-Internal-${ci}`, `RT-NS-Internal-${ci}`, `RT-EW-Internal-${ci}`, `RT-FW-Internal-${ci}`];
          const seg = names.map(rt4).find(Boolean);
          ok(seg && seg.routes.some(r => r.nextHop.includes(nxt.hop.ip)),
            `${t.label} segment ${i + 1} (${e2.g.display}) forwards to ${nxt.hop.ip}`);
        }
      });
      if (els.length > 3) ok(p4.msgs.some(m => m.level === "warn" && /chain depth/.test(m.title)),
        `${t.label}: depth ${els.length} > 3 raises WARN`);
    });

    /* effective-route LPM sims, derived dynamically */
    if (spokeRt4 && p4.ewHop && allocs.length) {
      const ewIp = p4.ewHop.ip;
      const own = allocs[0];
      const peerHub = hubPrefixes.map(hp => ({ prefix: hp, src: "SYS", via: "peer" }));
      const eff = [{ prefix: own.cidr, src: "SYS", via: "intra" }, ...peerHub, ...udrs(spokeRt4)];
      const dcIp = C.intToIp(C.parseCidr(hubPrefixes.length > 1 ? hubPrefixes[1] : hubPrefixes[0]).base + 260);
      ok(lpm(eff, dcIp).via === ewIp, "SIM spoke→shared-services inspected");
      ok(lpm(eff, "8.8.8.8") && lpm(eff, "8.8.8.8").via !== "direct", "SIM spoke→internet steered to egress hop");
      st4.onprem.forEach(o => {
        const opIp = C.intToIp(C.parseCidr(o.cidr).base + 10);
        ok(lpm(eff, opIp).via === ewIp, `SIM spoke→on-prem (${o.cidr}) via EW entry`);
      });
      const gwRt = rt4("RT-GatewaySubnet");
      if (gwRt) {
        const gwEff = [...hubPrefixes.map(hp => ({ prefix: hp, src: "SYS", via: "own" })),
          ...sCidrs.map(cs => ({ prefix: cs, src: "SYS", via: "peer" })), ...udrs(gwRt)];
        allocs.forEach(a => {
          const ip4 = C.intToIp(a.base + 10);
          ok(lpm(gwEff, ip4).via === ewIp, `SIM on-prem→${a.name} inspected`);
        });
      }
    }

    /* NSG invariants */
    const nsg4 = (n) => p4.nsgs.find(x => x.name === n);
    const pe4 = nsg4("NSG-PrivateEndpoints");
    if (pe4 && allocs.length) ok(pe4.rules.some(r => r.name === "AllowFromOwnSpoke"), "PE NSG own-spoke rule present");
    const ewTier4 = p4.nva ? p4.nva.tiers.find(t => t.key === "ew" || t.key === "fw") : null;
    const lastEw = ewTier4 ? ewTier4.groups.filter(g => !g.standalone).slice(-1)[0] : null;
    if (pe4 && lastEw) ok(pe4.rules.some(r => r.name === "AllowFromInspection-SNAT" && r.src === lastEw.intSubnet),
      `PE SNAT source = last EW segment (${lastEw ? lastEw.intSubnet : "-"})`);
    const ss4 = nsg4("NSG-SharedServices");
    if (ss4 && st4.services.kv) ok(ss4.rules.some(r => r.name === "AllowKeyVaultPE"), "KV PE allow present");
    const app4 = nsg4("NSG-Spoke-App");
    if (app4) ok(!app4.rules.some(r => r.name === "AllowFromDataTier"), "no dead data→app rule");
    ["NSG-NS-Internal", "NSG-EW-Internal", "NSG-FW-Internal"].forEach(n => {
      const x = nsg4(n);
      if (!x) return;
      const multi = x.appliesTo.includes(",");
      if (multi) ok(x.rules.some(r => r.name === "AllowFromChainSegments"), `${n}: chain-segment allow present`);
    });

    /* hygiene */
    const subs4 = p4.hub.subnets.map(s => C.parseCidr(s.cidr));
    let ov = 0;
    for (let i = 0; i < subs4.length; i++) for (let j = i + 1; j < subs4.length; j++)
      if (C.overlaps(subs4[i].base, subs4[i].prefix, subs4[j].base, subs4[j].prefix)) ov++;
    ok(ov === 0, "no hub subnet overlaps");
    if (ref) ok(p4.hub.subnets.some(s => s.cidr === "10.0.3.0/24") && p4.hub.subnets.some(s => s.cidr === "10.0.8.0/24"),
      "baseline anchors intact in reference mode");
    const maxR4 = Math.max(...p4.routeTables.map(r => r.routes.length));
    ok(p4.capacity.guardrails.some(g => g.name.startsWith("UDRs per route table")), "UDR-budget guardrail present");
    ok(maxR4 <= 1000, `max routes/table ${maxR4} within platform limits`);
  }
}

/* ════════ scenario 5: flow symmetry on hub-side platform paths ════════ */
/* Every flow must either be SNAT'd by the inspector or have BOTH directions
   cross the same inspection hop (IP Plan Section 6.7). These cases replay
   the forward and the return leg and compare the hop.                      */
section("Scenario 5, flow symmetry (forward + return leg through the same hop)");
{
  const hubOwn2 = p2.hub.prefixes.map(cp => ({ prefix: cp, src: "SYS", via: "intra-vnet" }));
  const peer2 = p2.pools.flatMap(p => p.allocs).map(a => ({ prefix: a.cidr, src: "SYS", via: "peering" }));
  const nvam = p2.hub.subnets.find(s => s.key === "nvam");
  const gw2 = [...hubOwn2, ...peer2, ...udrs(rt2("RT-GatewaySubnet")), { prefix: "192.168.0.0/16", src: "BGP", via: "gateway" }];
  const mgmt2 = [...hubOwn2, ...peer2, ...udrs(rt2("RT-NVA-Mgmt"))];   // BGP propagation disabled → no gateway route
  const nvamIp = C.intToIp(nvam.base + 10);
  ok(rt2("RT-GatewaySubnet").routes.some(r => r.name === "To-NVA-Mgmt" && r.prefix === nvam.cidr),
     "RT-GatewaySubnet carries To-NVA-Mgmt (exact subnet prefix)");
  const fwd = lpm(gw2, nvamIp).via, ret = lpm(mgmt2, "192.168.1.10").via;
  ok(fwd === "10.0.5.100" && ret === fwd, "on-prem ↔ NVA management: both legs via the East-West entry", `fwd=${fwd} ret=${ret}`);
  ok(lpm(gw2, "10.0.33.10").via === lpm([...hubOwn2, ...peer2, ...udrs(rt2("RT-Platform-Workloads"))], "192.168.1.10").via,
     "on-prem ↔ shared services: both legs via the same hop");
  ok(lpm(gw2, "10.0.8.10").via === "intra-vnet", "on-prem → hub PE stays direct (documented exception, PE returns bypass UDRs)");
  ok(lpm(gw2, "10.0.0.10").via === "intra-vnet", "GatewaySubnet's own range is never captured by a UDR");
  ok(lpm(gw2, "10.0.1.10").via === "intra-vnet" && lpm(gw2, "10.0.5.10").via === "intra-vnet",
     "gateway → Bastion / inspector subnets stay on system routes");
  /* chained tiers: the management subnet is part of every lateral set */
  ok(hasRoute(rt("RT-EW-Forward"), "10.0.7.0/24", "10.0.12.100") && hasRoute(rt("RT-EW-Internal-2"), "10.0.7.0/24", "10.0.0.132"),
     "chained East-West segments forward NVA-management traffic hop by hop");
}

/* ════════ scenario 6: Azure Firewall, no whole-hub capture of firewall replies ══ */
section("Scenario 6, Azure Firewall direct-return exemption");
["reference", "auto"].forEach(m => {
  const s = E.defaultState(); s.security.arch = "azfw"; s.azure.mode = m;
  const p = E.buildPlan(s);
  const sr = p.routeTables.find(r => r.name === "RT-Spoke-Workloads");
  const fw = p.hub.subnets.find(x => x.key === "azfw");
  ok(sr.routes.some(r => r.name === "To-AzureFirewall-Direct" && r.prefix === fw.cidr && r.type === "Virtual Network"),
     `${m}: spoke RT exempts AzureFirewallSubnet (${fw.cidr})`);
  const own = p.pools.flatMap(x => x.allocs)[0];
  const eff = [{ prefix: own.cidr, src: "SYS", via: "intra-vnet" }, ...p.hub.prefixes.map(hp => ({ prefix: hp, src: "SYS", via: "peering" })), ...udrs(sr)];
  ok(lpm(eff, C.intToIp(fw.base + 5)).via === "direct", `${m}: replies to a firewall instance IP go direct, not to the firewall VIP`);
  const dc = p.hub.subnets.find(x => x.key === "dc");
  ok(lpm(eff, C.intToIp(dc.base + 10)).via === p.azfw.ip, `${m}: spoke → hub workloads still inspected by the firewall`);
});
ok(spokeRt.routes.some(r => r.name === "To-AzureFirewall-Direct" && r.prefix === "10.0.0.128/26"),
   "chained Azure Firewall (fixture) gets the same exemption");
ok(!rt2("RT-Spoke-Workloads").routes.some(r => r.name === "To-AzureFirewall-Direct"),
   "no firewall exemption when no Azure Firewall is deployed");

/* ════════ scenario 7: auto mode never routes the whole hub prefix hub-side ══════ */
section("Scenario 7, auto mode platform routes + packing");
{
  const variantsAuto = [
    ["dual", s => {}],
    ["dual + EW chain", s => { s.security.ew.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }],
    ["single", s => { s.security.arch = "single"; }],
    ["single + AzFW pos2", s => { s.security.arch = "single"; s.security.azfwAdd = true; s.security.azfwPos = 2; s.security.ns.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }],
    ["azfw", s => { s.security.arch = "azfw"; }],
  ];
  variantsAuto.forEach(([name, mut]) => {
    const s = E.defaultState(); s.azure.mode = "auto"; mut(s);
    const p = E.buildPlan(s);
    const hubP = C.parseCidr(p.hub.prefixes[0]);
    const gwS = p.hub.subnets.find(x => x.key === "gw");
    const hubSide = p.routeTables.filter(r => r.name !== "RT-Spoke-Workloads");
    const applied = hubSide.flatMap(r => r.routes.filter(x => x.type === "Virtual Appliance").map(x => ({ t: r.name, x })));
    ok(!applied.some(({ x }) => x.prefix === p.hub.prefixes[0]),
       `${name}: no hub-side table steers the whole hub prefix (${p.hub.prefixes[0]})`);
    const gwRt = p.routeTables.find(r => r.name === "RT-GatewaySubnet");
    ok(!gwRt.routes.some(x => { const q = C.parseCidr(x.prefix); return q.ok && C.overlaps(q.base, q.prefix, gwS.base, gwS.prefix); }),
       `${name}: no RT-GatewaySubnet route overlaps the GatewaySubnet range`);
    /* every platform subnet is still steered from the gateway, exactly */
    const gwEffA = [{ prefix: p.hub.prefixes[0], src: "SYS", via: "intra-vnet" }, ...udrs(gwRt)];
    ["dc", "mon", "kv", "jump", "dnsin", "dnsout", "auto", "backup", "update"].forEach(k => {
      const sn = p.hub.subnets.find(x => x.key === k);
      if (sn) ok(lpm(gwEffA, C.intToIp(sn.base + 4)).via === p.ewHop.ip, `${name}: on-prem → ${sn.name} inspected`);
    });
    ["bastion", "pe", "azfw", "ewint", "nsint"].forEach(k => {
      const sn = p.hub.subnets.find(x => x.key === k);
      if (sn) ok(lpm(gwEffA, C.intToIp(sn.base + 4)).via === "intra-vnet", `${name}: on-prem → ${sn.name} not captured`);
    });
    /* largest-first packing: contiguous, address-ordered, inside the declared prefix */
    const subs = p.hub.subnets;
    const span = subs[subs.length - 1].base + C.sizeOf(subs[subs.length - 1].prefix) - subs[0].base;
    ok(span === p.hub.subnetted, `${name}: hub packed with zero alignment gaps (${C.fmt(p.hub.subnetted)} addresses)`);
    ok(subs.every((x, i) => i === 0 || subs[i - 1].base + C.sizeOf(subs[i - 1].prefix) === x.base), `${name}: hub subnets listed in address order, no overlap`);
    ok(subs.every(x => C.contains(hubP.base, hubP.prefix, x.base, x.prefix)), `${name}: every subnet inside the declared hub prefix`);
  });
}

/* ════════ scenario 8: validation, error gate, legacy migration ═════════ */
section("Scenario 8, validation + error gate + legacy shapes");
{
  const withCidr = (cidr) => { const s = E.defaultState(); s.azure.cidr = cidr; return E.buildPlan(s); };
  ok(p2.hasErrors === false, "default plan: hasErrors = false");
  const small = withCidr("10.10.0.0/20");
  ok(small.hasErrors === true && small.msgs.some(m => m.level === "err" && /too small/.test(m.title)),
     "supernet too small: plan carries hasErrors (exports must be blocked)");
  ok(small.mode === "auto", "supernet below /13: effective mode reported as auto");
  const bad = withCidr("not-a-cidr");
  ok(bad.ok === false && bad.hasErrors === true, "invalid supernet: ok = false and hasErrors = true");
  ok(withCidr("224.0.0.0/8").ok === false && withCidr("169.254.0.0/16").ok === false, "Azure-prohibited ranges are blocking errors");
  const cg = withCidr("100.64.0.0/10");
  ok(!cg.msgs.some(m => m.level === "warn" && /RFC 1918/.test(m.title)) && cg.msgs.some(m => m.level === "info" && /RFC 6598/.test(m.title)),
     "RFC 6598 (100.64.0.0/10) is accepted as private space (info, not warning)");
  ok(withCidr("240.0.0.0/8").msgs.some(m => m.level === "warn" && /IETF-reserved/.test(m.title)), "Class E supernet raises a specific warning");
  ok(withCidr("8.0.0.0/12").msgs.some(m => m.level === "warn" && /Non-RFC 1918/.test(m.title)), "public supernet keeps the non-RFC 1918 warning");

  const legacy = E.defaultState(); legacy.security.arch = "mixed"; legacy.security.mixedNvaRole = "ns";
  const pl = E.buildPlan(legacy);
  ok(legacy.security.arch === "mixed" && !legacy.security.azfwAdd, "buildPlan does not mutate the caller's state");
  ok(pl.azfw && pl.azfw.chain === "ew" && pl.nva.tiers.length === 2, "legacy mixed (NVA=N-S) → dual tier + firewall chained into East-West");

  /* exact aggregation helper */
  const agg = (list) => C.aggregate(list.map(c => C.parseCidr(c))).map(b => b.cidr).join(",");
  ok(agg(["10.0.6.0/24", "10.0.7.0/24"]) === "10.0.6.0/23", "aggregate merges aligned buddies");
  ok(agg(["10.0.7.0/24", "10.0.8.0/24"]) === "10.0.7.0/24,10.0.8.0/24", "aggregate never merges unaligned neighbours");
  ok(agg(["10.0.4.0/24", "10.0.5.0/24", "10.0.6.0/24", "10.0.7.0/24"]) === "10.0.4.0/22", "aggregate cascades to the widest exact block");
  ok(agg(["10.0.0.0/23", "10.0.1.0/24", "10.0.14.0/28", "10.0.14.16/28"]) === "10.0.0.0/23,10.0.14.0/27", "aggregate drops contained blocks");

  /* user-facing text hygiene */
  const allText = [p1, p2, p3].flatMap(p => [...p.msgs.map(m => m.title + " " + m.text), ...p.routeTables.map(r => r.note || ""), ...p.nsgs.map(n => n.note || "")]).join("\n");
  ok(!/\bF\d\b/.test(allText), "no internal finding codes (F1…F5) in user-facing notes");
  const cited = [...new Set((allText.match(/Section \d+(?:\.\d+)*/g) || []).map(x => x.replace("Section ", "")))];
  const docDir = path.join(__dirname, "..", "docs");
  const docText = fs.readdirSync(docDir).filter(f => /^azure-landing-zone-ip-plan.*\.md$/.test(f))
    .map(f => fs.readFileSync(path.join(docDir, f), "utf8")).join("\n");
  const headings = new Set((docText.match(/^#{2,4} \d+(?:\.\d+)*/gm) || []).map(h => h.replace(/^#+ /, "")));
  const missing = cited.filter(n => !headings.has(n));
  ok(missing.length === 0, "every Section cited by the engine exists as a heading in the IP Plan docs", "missing: " + missing.join(", "));
}

/* ════════ scenario 9: every finding names the input it is about ══════ */
/* The UI links each finding to an input ("Show input"); a finding with no
   field is a dead end, and a wrong field sends the user to the wrong step. */
section("Scenario 9, findings point at their input");
{
  const FIELDS = new Set(["az-cidr", "az-mode", "onprem", "conn", "security", "services", "spokes"]);
  const valid = (f) => FIELDS.has(f) || /^onprem:\d+$/.test(f) || /^spoke:.+$/.test(f);
  const cases = [
    ["default", s => {}],
    ["small supernet", s => { s.azure.cidr = "10.10.0.0/20"; }],
    ["invalid supernet", s => { s.azure.cidr = "nope"; }],
    ["on-prem overlap + bad row", s => { s.onprem = [{ name: "ok", cidr: "192.168.0.0/16" }, { name: "clash", cidr: "10.4.0.0/16" }, { name: "bad", cidr: "1.2.3/99" }]; }],
    ["no gateway", s => { s.connectivity.expressRoute = false; s.connectivity.vpn = false; }],
    ["single NVA + chain of 4 + VMSS floor 1", s => { s.security.ns.groups = [{ kind: "vm", count: 1 }, { kind: "vm", count: 2 }, { kind: "vm", count: 2 }, { kind: "vmss", min: 1, max: 3 }]; }],
    ["azfw", s => { s.security.arch = "azfw"; }],
    ["none", s => { s.security.arch = "none"; }],
    ["duplicate + too many spokes", s => { s.spokes = Array.from({ length: 420 }, (_, i) => ({ id: i, name: i < 2 ? "dup" : "app" + i, env: "prod", size: "S" })); }],
    ["auto, empty hub", s => { s.azure.mode = "auto"; Object.keys(s.services).forEach(k => { s.services[k] = false; }); s.security.arch = "none"; s.onprem = []; s.connectivity.expressRoute = s.connectivity.vpn = false; }],
  ];
  let total = 0;
  const orphans = [];
  cases.forEach(([name, mut]) => {
    const s = E.defaultState(); mut(s);
    E.buildPlan(s).msgs.forEach(m => { total++; if (!valid(m.field)) orphans.push(`${name}: "${m.title}" → ${m.field}`); });
  });
  ok(orphans.length === 0, `all ${total} findings across ${cases.length} designs carry a known field`, orphans.slice(0, 4).join(" | "));

  const sOn = E.defaultState();
  sOn.onprem = [{ name: "ok", cidr: "192.168.0.0/16" }, { name: "clash", cidr: "10.4.0.0/16" }];
  const mOn = E.buildPlan(sOn).msgs.find(m => /overlaps Azure/.test(m.title));
  ok(mOn && mOn.field === "onprem:1", "an on-prem error names the exact row (onprem:<index>)");
  const fieldOf = (mut, re) => { const s = E.defaultState(); mut(s); const m = E.buildPlan(s).msgs.find(x => re.test(x.title)); return m && m.field; };
  ok(fieldOf(s => { s.azure.cidr = "10.10.0.0/20"; }, /too small/) === "az-cidr", "supernet findings → supernet input");
  ok(fieldOf(s => { s.azure.cidr = "10.10.0.0/16"; }, /Reference layout needs/) === "az-mode", "forced Auto → layout mode");
  ok(fieldOf(s => {}, /FastPath/) === "conn", "FastPath warning → hybrid connectivity");
  ok(fieldOf(s => { s.security.ns.groups = [{ kind: "vm", count: 1 }]; }, /Single-instance/) === "security", "single-instance NVA → inspection");
  ok(fieldOf(s => { s.spokes = [{ id: 1, name: "a", env: "prod", size: "M" }, { id: 2, name: "a", env: "prod", size: "M" }]; }, /Duplicate/) === "spokes", "duplicate spoke names → spokes");
}

/* ════════ scenario 10: locked spokes never move ══════════════════════ */
/* A locked spoke keeps its range through every other change. Unlocked
   spokes are re-packed around the locked ones; an unusable lock is an
   error on that spoke, never a silent renumbering.                      */
section("Scenario 10, locked spokes");
{
  const cidrs = (p) => Object.fromEntries(p.pools.flatMap(x => x.allocs).map(a => [a.id, a.cidr]));
  const allocList = (p) => p.pools.flatMap(x => x.allocs);
  const errTitles = (p) => p.msgs.filter(m => m.level === "err").map(m => m.title);
  const lockAll = (s) => { const m = cidrs(E.buildPlan(s)); s.spokes.forEach(x => { x.locked = true; x.cidr = m[x.id]; }); return m; };
  /* generic hygiene for any plan: no overlap between spokes or with hub subnets, all inside the supernet */
  const hygiene = (p, s) => {
    const M = C.parseCidr(s.azure.cidr);
    const blocks = [...allocList(p).map(a => ({ n: a.name, ...C.parseCidr(a.cidr) })),
                    ...p.hub.subnets.map(h => ({ n: h.name, ...C.parseCidr(h.cidr) }))];
    const bad = [];
    for (let i = 0; i < blocks.length; i++) {
      if (!C.contains(M.base, M.prefix, blocks[i].base, blocks[i].prefix)) bad.push(`${blocks[i].n} outside supernet`);
      for (let j = i + 1; j < blocks.length; j++) {
        if (C.overlaps(blocks[i].base, blocks[i].prefix, blocks[j].base, blocks[j].prefix)) bad.push(`${blocks[i].n} x ${blocks[j].n}`);
      }
    }
    allocList(p).forEach(a => {
      if (!p.pools.some(pl => C.contains(pl.base, pl.prefix, a.base, a.prefix))) bad.push(`${a.name} outside every pool`);
    });
    return bad;
  };

  /* no locks → byte-for-byte the pre-lock allocation */
  const ref0 = E.defaultState();
  ok(JSON.stringify(Object.values(cidrs(E.buildPlan(ref0)))) === JSON.stringify(["10.4.0.0/22", "10.4.4.0/22", "10.5.240.0/20", "10.6.0.0/24", "10.6.1.0/24"]),
     "reference, no locks: allocation unchanged");
  const auto0 = E.defaultState(); auto0.azure.mode = "auto";
  ok(JSON.stringify(Object.values(cidrs(E.buildPlan(auto0)))) === JSON.stringify(["10.0.64.0/22", "10.0.68.0/22", "10.0.112.0/20", "10.0.128.0/24", "10.0.130.0/24"]),
     "auto, no locks: allocation unchanged");
  ok(allocList(E.buildPlan(ref0)).every(a => a.locked === false) && E.buildPlan(ref0).summary.lockedSpokes === 0, "unlocked spokes are flagged locked = false");

  /* reference: delete a neighbour, the locked spoke stays, the new one fills the hole */
  {
    const s = E.defaultState();
    s.spokes[1].locked = true; s.spokes[1].cidr = "10.4.4.0/22";            // erp
    s.spokes = s.spokes.filter(x => x.id !== 1);                            // remove crm-prod
    let p = E.buildPlan(s);
    ok(cidrs(p)[2] === "10.4.4.0/22" && allocList(p).find(a => a.id === 2).locked, "locked spoke keeps its range when the spoke before it is removed");
    s.spokes.push({ id: 9, name: "new", env: "prod", size: "M" });
    p = E.buildPlan(s);
    ok(cidrs(p)[9] === "10.4.0.0/22" && cidrs(p)[2] === "10.4.4.0/22", "a new spoke takes the first free slot around the locked one");
    ok(!p.hasErrors && hygiene(p, s).length === 0, "plan stays valid and overlap-free", hygiene(p, s).join("; "));
    ok(p.summary.lockedSpokes === 1, "summary counts locked spokes");
  }
  /* reference: lock everything, then churn */
  {
    const s = E.defaultState();
    const before = lockAll(s);
    s.spokes.splice(0, 1);                                                    // drop crm-prod
    s.spokes.unshift({ id: 20, name: "first", env: "prod", size: "L" });      // new spokes at the front
    s.spokes.push({ id: 21, name: "last", env: "dev", size: "S" }, { id: 22, name: "mid", env: "prod", size: "M" });
    const p = E.buildPlan(s);
    const now = cidrs(p);
    ok([2, 3, 4, 5].every(id => now[id] === before[id]), "lock all: no locked spoke moves after add / remove / reorder");
    ok(now[20] === "10.5.224.0/20" && now[22] === "10.4.0.0/22" && now[21] === "10.6.2.0/24", "new spokes use the free slots (Large top-down, Medium bottom-up, Small next)");
    ok(!p.hasErrors && hygiene(p, s).length === 0, "churned plan is valid and overlap-free", errTitles(p).concat(hygiene(p, s)).join("; "));
  }
  /* reference: a hand-entered range (existing VNet) is honoured, others flow around it */
  {
    const s = E.defaultState();
    s.spokes.push({ id: 9, name: "legacy", env: "prod", size: "M", locked: true, cidr: "10.5.244.0/22" });   // inside the top /20
    const p = E.buildPlan(s);
    ok(cidrs(p)[9] === "10.5.244.0/22" && cidrs(p)[3] === "10.5.224.0/20", "hand-entered locked range is kept; the Large spoke moves down to the next free /20");
    ok(!p.hasErrors && hygiene(p, s).length === 0, "brownfield pin: valid and overlap-free", hygiene(p, s).join("; "));
  }
  /* unusable locks are errors on their own spoke, and nothing else is disturbed */
  {
    const bad = (mut) => { const s = E.defaultState(); mut(s); const p = E.buildPlan(s); return { p, s, m: p.msgs.filter(x => x.level === "err") }; };
    let r = bad(s => { s.spokes[1].locked = true; s.spokes[1].cidr = "10.4.4.0/24"; });
    ok(r.m.length === 1 && /does not match its size/.test(r.m[0].title) && r.m[0].field === "spoke:2" && r.p.hasErrors, "wrong prefix for the size → error on that spoke");
    ok(cidrs(r.p)[2] === undefined && cidrs(r.p)[1] === "10.4.0.0/22", "the spoke with the bad lock is left unallocated; neighbours unaffected");
    r = bad(s => { s.spokes[0].locked = true; s.spokes[0].cidr = "10.6.0.0/22"; });
    ok(r.m.length === 1 && /outside its pool/.test(r.m[0].title) && r.m[0].field === "spoke:1", "Medium locked into the Small pool → outside its pool");
    r = bad(s => { s.spokes[0].locked = true; s.spokes[0].cidr = "10.4.0.0/22"; s.spokes[1].locked = true; s.spokes[1].cidr = "10.4.0.0/22"; });
    ok(r.m.length === 1 && /overlaps/.test(r.m[0].title) && r.m[0].field === "spoke:2" && cidrs(r.p)[1] === "10.4.0.0/22", "two locks on one range → error on the second only");
    r = bad(s => { s.spokes[0].locked = true; s.spokes[0].cidr = "10.4.1.0/22"; });
    ok(r.m.length === 1 && /not aligned/.test(r.m[0].title), "misaligned locked range → error");
    r = bad(s => { s.spokes[0].locked = true; s.spokes[0].cidr = ""; });
    ok(r.m.length === 1 && /is invalid/.test(r.m[0].title), "locked without a range → error");
    r = bad(s => { s.spokes[0].locked = true; s.spokes[0].cidr = "172.16.0.0/22"; });
    ok(r.m.length === 1 && /outside the supernet/.test(r.m[0].title), "locked range outside the supernet → error");
    r = bad(s => { s.spokes[3].locked = true; s.spokes[3].cidr = "10.6.1.0/24"; });     // crm-dev locked onto crm-test's usual slot
    ok(r.m.length === 0 && cidrs(r.p)[4] === "10.6.1.0/24" && cidrs(r.p)[5] === "10.6.0.0/24", "locking onto a slot an unlocked spoke used simply moves the unlocked one");
  }
  /* reference: locked Mediums can fragment the pool for a Large → explicit error, not an overlap */
  {
    const s = E.defaultState();
    s.spokes = Array.from({ length: 32 }, (_, i) => ({ id: i + 1, name: "pin" + i, env: "prod", size: "M", locked: true, cidr: C.cidr(C.parseCidr("10.4.0.0/15").base + i * 4096, 22) }));
    s.spokes.push({ id: 99, name: "big", env: "prod", size: "L" });
    const p = E.buildPlan(s);
    ok(p.msgs.some(m => m.level === "err" && /No free \/20 slot/.test(m.title) && m.field === "spoke:99"), "fragmented pool: the spoke that cannot fit gets its own error");
    ok(hygiene(p, s).length === 0, "fragmented pool: still no overlaps", hygiene(p, s).join("; "));
  }
  /* auto mode: locks anchor their environment's pool */
  {
    const s = E.defaultState(); s.azure.mode = "auto";
    const before = lockAll(s);
    s.spokes.push({ id: 9, name: "n1", env: "prod", size: "L" }, { id: 10, name: "n2", env: "prod", size: "L" }, { id: 11, name: "n3", env: "prod", size: "L" }, { id: 12, name: "n4", env: "dev", size: "S" });
    const p = E.buildPlan(s);
    const now = cidrs(p);
    ok([1, 2, 3, 4, 5].every(id => now[id] === before[id]), "auto: locked spokes keep their ranges while their environments grow");
    ok([9, 10, 11, 12].every(id => now[id]), "auto: every new spoke is allocated (extra pool when the anchored one is full)");
    ok(p.pools.some(pl => /\(2\)/.test(pl.name)), "auto: overflow goes to a second pool for that environment");
    ok(!p.hasErrors && hygiene(p, s).length === 0, "auto: valid and overlap-free", errTitles(p).concat(hygiene(p, s)).join("; "));
    const sr = p.routeTables.find(r => r.name === "RT-Spoke-Workloads");
    ok(p.pools.every(pl => sr.routes.some(r => r.prefix === pl.cidr)), "auto: every pool, including the extra one, is steered from the spoke route table");
  }
  {
    const s = E.defaultState(); s.azure.mode = "auto";
    s.spokes[0].locked = true; s.spokes[0].cidr = "10.0.64.0/22";
    const hubBefore = E.buildPlan(s).hub.subnets.map(h => h.cidr).join();
    s.services.jump = false; s.services.mgmt = false; s.security.arch = "azfw";           // hub changes shape
    const p = E.buildPlan(s);
    ok(p.hub.subnets.map(h => h.cidr).join() !== hubBefore && cidrs(p)[1] === "10.0.64.0/22", "auto: hub re-packs, the locked spoke does not move");
    ok(!p.hasErrors && hygiene(p, s).length === 0, "auto: still valid and overlap-free after the hub changed", errTitles(p).concat(hygiene(p, s)).join("; "));
    const s2 = E.defaultState(); s2.azure.mode = "auto"; s2.spokes[0].locked = true; s2.spokes[0].cidr = "10.0.4.0/22";
    const p2 = E.buildPlan(s2);
    ok(p2.msgs.some(m => m.level === "err" && /inside the hub block/.test(m.title) && m.field === "spoke:1"), "auto: a lock inside the hub block is an error");
  }
  /* auto: scattered locked ranges of one environment become separate pools, never one block swallowing the hub */
  {
    const s = E.defaultState(); s.azure.mode = "auto";
    s.spokes = [
      { id: 1, name: "a", env: "prod", size: "M", locked: true, cidr: "10.0.16.0/22" },
      { id: 2, name: "b", env: "prod", size: "M", locked: true, cidr: "10.0.200.0/22" },
      { id: 3, name: "c", env: "dev", size: "S", locked: true, cidr: "10.0.100.0/24" },
      { id: 4, name: "d", env: "prod", size: "M" }, { id: 5, name: "e", env: "dev", size: "S" },
    ];
    const p = E.buildPlan(s);
    const hubP = C.parseCidr(p.hub.prefixes[0]);
    ok(!p.hasErrors && hygiene(p, s).length === 0, "auto, scattered locks: valid and overlap-free", errTitles(p).concat(hygiene(p, s)).join("; "));
    ok(p.pools.every(pl => !C.overlaps(pl.base, pl.prefix, hubP.base, hubP.prefix)), "auto, scattered locks: no pool overlaps the hub");
    let poolClash = 0;
    for (let i = 0; i < p.pools.length; i++) for (let j = i + 1; j < p.pools.length; j++) if (C.overlaps(p.pools[i].base, p.pools[i].prefix, p.pools[j].base, p.pools[j].prefix)) poolClash++;
    ok(poolClash === 0, "auto, scattered locks: pools do not overlap each other");
    ok(cidrs(p)[1] === "10.0.16.0/22" && cidrs(p)[2] === "10.0.200.0/22" && cidrs(p)[3] === "10.0.100.0/24", "auto, scattered locks: every locked range honoured");
  }
  /* deterministic churn: lock a random subset, mutate, locked ones never move, plan never overlaps */
  {
    let seed = 7; const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
    let moved = 0, dirtyPlans = 0, runs = 0;
    ["reference", "auto"].forEach(mode => {
      for (let round = 0; round < 25; round++) {
        const s = E.defaultState(); s.azure.mode = mode;
        s.spokes = Array.from({ length: 12 }, (_, i) => ({ id: i + 1, name: "w" + i, env: ["prod", "dev", "test"][rnd(3)], size: ["S", "M", "L"][rnd(3)] }));
        const m0 = cidrs(E.buildPlan(s));
        const lockedIds = s.spokes.filter(() => rnd(2) === 0).map(x => { x.locked = true; x.cidr = m0[x.id]; return x.id; });
        for (let step = 0; step < 6; step++) {
          const op = rnd(4);
          const unl = s.spokes.filter(x => !x.locked);
          if (op === 0 && unl.length) s.spokes = s.spokes.filter(x => x !== unl[rnd(unl.length)]);
          else if (op === 1) s.spokes.splice(rnd(s.spokes.length + 1), 0, { id: 100 + round * 10 + step, name: "n" + step, env: ["prod", "dev", "test", "uat"][rnd(4)], size: ["S", "M", "L"][rnd(3)] });
          else if (op === 2 && unl.length) unl[rnd(unl.length)].size = ["S", "M", "L"][rnd(3)];
          else if (mode === "auto") s.services[["jump", "mgmt", "kv", "mon"][rnd(4)]] = rnd(2) === 0;
          const p = E.buildPlan(s);
          const m = cidrs(p);
          runs++;
          if (lockedIds.some(id => m[id] !== m0[id])) moved++;
          if (hygiene(p, s).length) dirtyPlans++;
        }
      }
    });
    ok(moved === 0, `churn: locked spokes never moved (${runs} rebuilt plans)`);
    ok(dirtyPlans === 0, `churn: no overlapping or out-of-pool allocation in ${runs} plans`);
  }
  /* exports carry the lock */
  {
    const s = E.defaultState(); s.spokes[1].locked = true; s.spokes[1].cidr = "10.4.4.0/22";
    const p = E.buildPlan(s);
    ok(/\| vnet-erp-prod-westeurope \|[^\n]*\| yes \|/.test(X.buildMarkdown(p, s, "2026-12-10")), "markdown report marks locked spokes");
    ok(X.csvVnets(p).split("\r\n").some(l => l.startsWith("vnet-erp-prod-westeurope") && l.endsWith(",yes")), "VNet CSV has a Locked column");
    const saved2 = JSON.parse(X.designJson(s, "x"));
    ok(saved2.version === 3 && saved2.state.spokes[1].locked === true && saved2.state.spokes[1].cidr === "10.4.4.0/22", "design file (schema 3) stores the lock and its range");
    const reloaded = E.buildPlan(Object.assign(E.defaultState(), saved2.state));
    ok(cidrs(reloaded)[2] === "10.4.4.0/22" && allocList(reloaded).find(a => a.id === 2).locked, "a saved design reloads with the lock intact");
  }
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
