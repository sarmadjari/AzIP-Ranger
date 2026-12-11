#!/usr/bin/env node
/* AzIP-Ranger unit tests, validates routing/NSG correctness and
   reference-layout anchor preservation.
   Run: node tests/run.js                                            */
"use strict";
const fs = require("fs");
const path = require("path");
const C = require("../js/cidr.js");
const E6 = require("../js/engine.js");
const E = Object.assign({}, E6, { defaultState: () => { const s = E6.defaultState(); s.azure.naming = "legacy"; s.security.arch = "dual"; return s; } });
/* 3.1 changed the defaults of NEW designs (Azure Firewall, CAF names). Scenarios 1-12 keep
   the dual-NVA architecture and the descriptive names they were written for; scenario 13
   covers the new defaults and the 3.1 options.                                          */
const pre31 = (s) => { s.azure.naming = "legacy"; s.security.arch = "dual"; return s; };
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
   sub("Subnet-NVA-Management").cidr === "10.0.7.0/24" && sub("Subnet-DNS-Inbound").cidr === "10.0.1.64/28" && !sub("Subnet-PrivateEndpoints-Hub"),
   "baseline subnet anchors unchanged");
ok(p1.ilbs.find(l => l.name === "ILB-NS-Outbound").vip === "10.0.3.100" &&
   p1.ilbs.find(l => l.name === "ILB-EW-Inspection").vip === "10.0.5.100", "entry VIP anchors unchanged (.100)");
ok(p1.azfw && p1.azfw.ip === "10.0.0.132", "Azure Firewall private IP = first usable of the /26");

/* chain segments have their own subnets + VIPs */
ok(sub("Subnet-NS-Internal-2") && sub("Subnet-NS-Internal-4") && sub("Subnet-EW-Internal-3") && sub("Subnet-EW-Forward"),
   "chain-segment + forward subnets exist");
ok(sub("Subnet-NS-Internal-2").cidr === "10.0.8.0/24", "chain subnets appended after the anchors (10.0.8.0+)");
ok(p1.ilbs.find(l => l.name === "ILB-EW-Hop2").vip === "10.0.11.100", "chain group VIP = .100 of its OWN subnet");
const ewT = p1.nva.tiers.find(t => t.key === "ew");
ok(new Set(ewT.groups.map(g => g.intSubnet)).size === 3, "each chained EW group in a distinct internal subnet");

/* spoke routes: exact hub prefixes + direct-return exemptions */
const spokeRt = rt("RT-Spoke-Workloads");
const hasRoute = (table, prefix, viaContains) => table.routes.some(r =>
  r.prefix === prefix && (!viaContains || String(r.nextHop).includes(viaContains) || (viaContains === "direct" && r.type === "Virtual Network")));
ok(hasRoute(spokeRt, "10.1.0.0/24", "10.0.5.100") && hasRoute(spokeRt, "10.1.2.0/23", "10.0.5.100"), "spoke reaches the platform VNets (exact prefixes) through the East-West entry");
ok(!spokeRt.routes.some(r => /^To-Hub|Direct/.test(r.name)) && !spokeRt.routes.some(r => /^10\.0\./.test(r.prefix)), "spoke table carries no hub route and no direct-return exemption");
ok(p1.msgs.some(m => m.level === "warn" && /Platform services now have their own VNets/.test(m.title)), "a design saved with hub-hosted services is flagged: its platform addresses changed");

/* hub-side per-spoke exact routes */
const spokeCidrs = p1.pools.flatMap(p => p.allocs).map(a => a.cidr);
["RT-GatewaySubnet", "RT-NVA-Mgmt", "RT-NS-External", "RT-AzureFirewallSubnet"].forEach(n => {
  const t = rt(n);
  ok(t && spokeCidrs.every(cs => t.routes.some(r => r.prefix === cs)), `${n} has one EXACT-prefix route per spoke`);
  ok(t && !t.routes.some(r => r.prefix === "10.4.0.0/14"), `${n} carries no /14 summary (would lose to peering routes)`);
});

/* RT-NS-Internal does not steer NS→spoke returns into the EW ILB */
ok(!rt("RT-NS-Internal").routes.some(r => spokeCidrs.includes(r.prefix) || r.prefix === "10.4.0.0/14"),
   "RT-NS-Internal has no To-Spokes route (one-sided EW flows eliminated)");

/* cascade wiring incl. the firewall slot */
ok(hasRoute(rt("RT-NS-Internal"), "0.0.0.0/0", "10.0.8.100"), "NS segment 1 → ns2");
ok(hasRoute(rt("RT-NS-Internal-3"), "0.0.0.0/0", "10.0.10.100"), "NS segment 3 → ns4");
ok(rt("RT-NS-Internal-4").routes.length === 0 && rt("RT-NS-Internal-4").bgp === "Disabled",
   "NS last segment: empty RT (egress via external NICs), BGP off");
ok(rt("RT-EW-Forward") && spokeCidrs.every(cs => hasRoute(rt("RT-EW-Forward"), cs, "10.0.11.100")),
   "EW group 1 forwards from its forward subnet → ew2");
ok(spokeCidrs.every(cs => hasRoute(rt("RT-EW-Internal-2"), cs, "10.0.0.132")), "EW segment 2 → Azure Firewall (hop 3)");
ok(spokeCidrs.every(cs => hasRoute(rt("RT-AzureFirewallSubnet"), cs, "10.0.12.100")), "Azure Firewall → ew3 (hop 4)");
ok(rt("RT-EW-Internal-3").bgp === "Enabled" && rt("RT-EW-Internal-3").routes.length === 0,
   "EW last segment delivers over the peering system routes: no route, BGP on");
ok(rt("RT-EW-Internal").bgp === "Enabled" && rt("RT-EW-Internal").routes.length === 0,
   "RT-EW-Internal (group 1 client side): no route, BGP on, also in chained mode");
ok(!p1.routeTables.some(t => t.routes.some(r => r.type === "Virtual Network")),
   "no user route names a peered VNet with next hop Virtual Network (peering cannot be a UDR next hop)");
ok(p1.msgs.some(m => m.level === "warn" && /chain depth/.test(m.title)), "depth > 3 produces a WARN (Section 19.3)");

/* ── effective-route simulation of the deployed design ── */
section("Scenario 1, effective-route simulation (LPM + source priority)");
const hubPeerings = spokeCidrs.map(cs => ({ prefix: cs, src: "SYS", via: "peering" }));
const hubOwn = ["10.0.0.0/19"].map(cp => ({ prefix: cp, src: "SYS", via: "intra-vnet" }));
const spokePeer = ["10.0.0.0/19"].map(cp => ({ prefix: cp, src: "SYS", via: "peering" }));

const spokeEff = [{ prefix: "10.4.0.0/22", src: "SYS", via: "intra-vnet" }, ...spokePeer, ...udrs(spokeRt)];
ok(lpm(spokeEff, "10.1.0.4").via === "10.0.5.100", "spoke→domain controller (identity VNet) inspected");
ok(lpm(spokeEff, "10.1.2.10").via === "10.0.5.100", "spoke→platform private endpoints inspected + SNAT'd");
ok(lpm(spokeEff, "10.0.1.5").via === "peering", "spoke→Bastion returns stay direct over peering (symmetric)");
ok(lpm(spokeEff, "10.0.12.4").via === "peering" && lpm(spokeEff, "10.0.1.68").via === "peering", "spoke→EW SNAT NIC and spoke→DNS endpoint direct over peering");
ok(lpm(spokeEff, "10.4.0.77").via === "intra-vnet", "intra-spoke stays on the VNet system route");
ok(lpm(spokeEff, "10.4.4.10").via === "10.0.5.100", "spoke→spoke inspected");
ok(lpm(spokeEff, "8.8.8.8").via === "10.0.3.100", "spoke→internet → NS chain entry");
ok(lpm(spokeEff, "192.168.1.10").via === "10.0.5.100", "spoke→on-prem → EW chain entry");

const gwEff = [...hubOwn, ...hubPeerings, ...udrs(rt("RT-GatewaySubnet")), { prefix: "192.168.0.0/16", src: "BGP", via: "gateway" }];
ok(lpm(gwEff, "10.4.0.10").via === "10.0.5.100", "on-prem→spoke now inspected (was: peering bypass + stateful drop on return)");
ok(lpm(gwEff, "10.1.0.4").via === "10.0.5.100" && lpm(gwEff, "10.1.3.4").via === "10.0.5.100", "on-prem→platform VNets inspected");
const platEff = [{ prefix: "10.1.0.0/24", src: "SYS", via: "intra-vnet" }, ...spokePeer, ...udrs(rt("RT-Platform-Identity"))];
ok(lpm(platEff, "10.4.0.10").via === "10.0.5.100", "platform→spoke now inspected, symmetric with spoke→platform");
const fwEff = [...hubOwn, ...hubPeerings, ...udrs(rt("RT-AzureFirewallSubnet"))];
ok(lpm(fwEff, "10.4.0.10").via === "10.0.12.100", "firewall→spoke continues the chain to ew3 (was: peering bypass)");
const ew2Eff = [...hubOwn, ...hubPeerings, ...udrs(rt("RT-EW-Internal-2"))];
ok(lpm(ew2Eff, "10.4.4.10").via === "10.0.0.132", "ew2→spokeB forwards to the firewall");
ok(lpm(ew2Eff, "10.0.5.4").via === "intra-vnet", "ew2 returns to the previous segment ride system routes");

/* NSG fixes */
section("Scenario 1, NSG fixes");
const pe = nsg("NSG-Spoke-PE"), pePlat = nsg("NSG-PrivateEndpoints-Platform");
ok(pe.rules.some(r => r.name === "AllowFromOwnSpoke" && r.prio === 105) && !pePlat.rules.some(r => r.name === "AllowFromOwnSpoke"),
   "per-spoke PE NSG allows the spoke's own workloads; the platform one has no such rule");
ok(pe.rules.some(r => r.name === "AllowFromInspection-SNAT" && r.src === "10.0.12.0/24"),
   "PE SNAT rule tracks the LAST EW chain segment", JSON.stringify(pe.rules.find(r => r.prio === 100)));
const ss = nsg("NSG-DomainControllers");
ok(!nsg("NSG-SharedServices") && !nsg("NSG-PrivateEndpoints") && nsg("NSG-Monitoring").appliesTo === "Subnet-Monitoring" && ss.appliesTo === "Subnet-DomainControllers" &&
   pePlat.rules.find(r => r.name === "AllowFromInspection-SNAT").dst === "10.1.2.0/25",
   "one NSG per VNet: domain controllers, monitoring and the platform private endpoints each have their own");
ok(!ss.rules.some(r => r.name === "AllowKeyVaultPE") && pePlat.rules.some(r => r.name === "AllowFromSharedServices" && r.port === "443") && !pe.rules.some(r => r.name === "AllowFromSharedServices") &&
   !p1.platformVnets.some(v => v.subnets.some(x => /KeyVault|UpdateManagement|BackupVault|AzureAutomation/.test(x.name))),
   "Key Vault endpoints use the platform private-endpoint subnet: no own subnet, no own rule");
const nsInt = nsg("NSG-NS-Internal");
ok(nsInt.rules.some(r => r.name === "AllowFromChainSegments"), "NS chain hop-to-hop traffic allowed");
ok(nsInt.rules.find(r => r.name === "AllowFromChainSegments").src.includes("10.0.8.0/24"), "chain rule covers segment subnets");
const ewInt = nsg("NSG-EW-Internal");
ok(ewInt.rules.some(r => r.name === "AllowFromChainSegments") && ewInt.rules.some(r => r.name === "AllowFromAzureFirewall"),
   "EW chain segments + firewall sources allowed");
ok(ewInt.appliesTo.includes("Subnet-EW-Internal-3") && ewInt.appliesTo.includes("Subnet-EW-Forward"),
   "NSG-EW-Internal covers all EW chain subnets");
ok(!nsg("NSG-Spoke-App").rules.some(r => r.name === "AllowFromDataTier"), "no dead data→app 1433 rule");
ok(nsg("NSG-Management").rules.find(r => r.name === "AllowFromPlatform").src === [...p1.hub.prefixes, ...p1.platformVnets.map(v => v.cidr)].join(", "),
   "NSG-Management scoped to the declared prefixes of the hub and the platform VNets");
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
ok(md.includes("RT-EW-Internal-2") && md.includes("AllowFromInspection-SNAT") && md.includes("To-identity-westeurope"),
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
ok(rt2("RT-EW-Internal").bgp === "Enabled" && rt2("RT-EW-Internal").routes.length === 0 && rt2("RT-EW-External").routes.map(r => r.prefix).join() === "0.0.0.0/0",
   "RT-EW-Internal carries no route and keeps BGP on; RT-EW-External keeps only its default route (IP Plan 6.5)");
ok(rt2("RT-NS-Internal").routes.length === 0, "RT-NS-Internal empty (no To-Spokes route)");
ok(rt2("RT-Spoke-Workloads").routes.map(r => r.name).join() === "To-Internet,To-identity-westeurope,To-management-westeurope,To-OtherSpokes,To-OnPremises", "spoke table: Internet, platform VNets, other spokes, on-premises");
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
ok(!spokeRt3.routes.some(r => r.prefix === p3.hub.prefixes[0] || /^To-Hub/.test(r.name)), "auto mode: the spoke table carries no hub route");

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
      ok(sr && !p.hub.prefixes.some(hp => sr.routes.some(r2 => r2.prefix === hp)) && p.platformVnets.every(v => sr.routes.some(r2 => r2.prefix === v.cidr)),
        `${name}: spoke RT targets each platform VNet exactly and never the hub`);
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
      ok(!hubPrefixes.some(hp => spokeRt4.routes.some(r => r.prefix === hp)) && p4.platformVnets.every(v => spokeRt4.routes.some(r => r.prefix === v.cidr)),
        "spoke RT targets each platform VNet exactly and never the hub");
      const steering = ["RT-GatewaySubnet", "RT-NVA-Mgmt", "RT-NS-External", "RT-FW-External", "RT-AzureFirewallSubnet"];
      steering.forEach(n => {
        const t = rt4(n);
        if (!t) return;
        ok(sCidrs.every(cs => t.routes.some(r => r.prefix === cs)), `${n}: exact route per spoke (${sCidrs.length})`);
        ok(!t.routes.some(r => r.prefix === "10.4.0.0/14"), `${n}: no spoke summary prefix`);
      });
      /* no hub route, so no direct-return exemption is needed */
      ok(!spokeRt4.routes.some(r => r.type === "Virtual Network"), "spoke RT carries no direct-return exemption");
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
      const dcSub = p4.platformVnets.flatMap(v => v.subnets).find(x => x.key === "dc" && !x.reserved);
      if (dcSub) ok(lpm(eff, C.intToIp(dcSub.base + 4)).via === ewIp, "SIM spoke→identity VNet inspected");
      ok(lpm(eff, C.intToIp(C.parseCidr(hubPrefixes[0]).base + 70)).via === "peer", "SIM spoke→hub (DNS, Bastion) direct over peering");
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
    const pe4 = nsg4("NSG-Spoke-PE");
    if (pe4 && allocs.length) ok(pe4.rules.some(r => r.name === "AllowFromOwnSpoke"), "PE NSG own-spoke rule present");
    const ewTier4 = p4.nva ? p4.nva.tiers.find(t => t.key === "ew" || t.key === "fw") : null;
    const lastEw = ewTier4 ? ewTier4.groups.filter(g => !g.standalone).slice(-1)[0] : null;
    if (pe4 && lastEw) ok(pe4.rules.some(r => r.name === "AllowFromInspection-SNAT" && r.src === lastEw.intSubnet),
      `PE SNAT source = last EW segment (${lastEw ? lastEw.intSubnet : "-"})`);
    const ss4 = nsg4("NSG-DomainControllers");
    if (ss4) ok(!ss4.rules.some(r => r.name === "AllowKeyVaultPE"), "no Key Vault rule outside the private-endpoint NSG");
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
    if (ref) ok(p4.hub.subnets.some(s => s.cidr === "10.0.3.0/24") && p4.hub.subnets.some(s => s.cidr === "10.0.7.0/24"),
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
  const idEff2 = [{ prefix: "10.1.0.0/24", src: "SYS", via: "intra-vnet" }, ...p2.hub.prefixes.map(cp => ({ prefix: cp, src: "SYS", via: "peering" })), ...udrs(rt2("RT-Platform-Identity"))];
  ok(lpm(gw2, "10.1.0.4").via === "10.0.5.100" && lpm(idEff2, "192.168.1.10").via === "10.0.5.100", "on-prem ↔ identity VNet: both legs via the same hop");
  ok(lpm(gw2, "10.1.2.10").via === "10.0.5.100", "on-prem → platform private endpoints is inspected (and SNAT'd): no direct exception");
  ok(lpm(gw2, "10.0.1.68").via === "intra-vnet", "on-prem → DNS endpoint stays on the system route");
  ok(lpm(gw2, "10.0.0.10").via === "intra-vnet", "GatewaySubnet's own range is never captured by a UDR");
  ok(lpm(gw2, "10.0.1.10").via === "intra-vnet" && lpm(gw2, "10.0.5.10").via === "intra-vnet",
     "gateway → Bastion / inspector subnets stay on system routes");
  /* chained tiers: the management subnet is part of every lateral set */
  ok(hasRoute(rt("RT-EW-Forward"), "10.0.7.0/24", "10.0.11.100") && hasRoute(rt("RT-EW-Internal-2"), "10.0.7.0/24", "10.0.0.132"),
     "chained East-West segments forward NVA-management traffic hop by hop");
}

/* ════════ scenario 6: Azure Firewall, replies to the firewall never loop back to its VIP ══ */
section("Scenario 6, Azure Firewall: no hub route, no exemption");
["reference", "auto"].forEach(m => {
  const s = E.defaultState(); s.security.arch = "azfw"; s.azure.mode = m;
  const p = E.buildPlan(s);
  const sr = p.routeTables.find(r => r.name === "RT-Spoke-Workloads");
  const fw = p.hub.subnets.find(x => x.key === "azfw");
  ok(!sr.routes.some(r => /Direct/.test(r.name)) && !sr.routes.some(r => { const q = C.parseCidr(r.prefix); return r.prefix !== "0.0.0.0/0" && q.ok && C.overlaps(q.base, q.prefix, fw.base, fw.prefix); }),
     `${m}: no spoke route covers AzureFirewallSubnet (${fw.cidr}), so no exemption is needed`);
  const own = p.pools.flatMap(x => x.allocs)[0];
  const eff = [{ prefix: own.cidr, src: "SYS", via: "intra-vnet" }, ...p.hub.prefixes.map(hp => ({ prefix: hp, src: "SYS", via: "peering" })), ...udrs(sr)];
  ok(lpm(eff, C.intToIp(fw.base + 5)).via === "peering", `${m}: replies to a firewall instance IP go direct, not to the firewall VIP`);
  const dc = p.platformVnets.flatMap(v => v.subnets).find(x => x.key === "dc");
  ok(lpm(eff, C.intToIp(dc.base + 4)).via === p.azfw.ip, `${m}: spoke → platform workloads inspected by the firewall`);
});
ok(!spokeRt.routes.some(r => /Direct/.test(r.name)) && !rt2("RT-Spoke-Workloads").routes.some(r => /Direct/.test(r.name)),
   "no direct-return exemption in any design (fixture with a chained firewall, default dual NVA)");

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
    /* every platform VNet is steered from the gateway by its exact prefix; nothing inside the hub is */
    const gwEffA = [{ prefix: p.hub.prefixes[0], src: "SYS", via: "intra-vnet" }, ...p.platformVnets.map(v => ({ prefix: v.cidr, src: "SYS", via: "peering" })), ...udrs(gwRt)];
    p.platformVnets.forEach(v => v.subnets.forEach(sn => ok(lpm(gwEffA, C.intToIp(sn.base + 4)).via === p.ewHop.ip, `${name}: on-prem → ${sn.name} (${v.name}) inspected`)));
    ["bastion", "dnsin", "dnsout", "azfw", "ewint", "nsint"].forEach(k => {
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
          else if (mode === "auto") s.services[["jump", "mgmt", "backup", "mon"][rnd(4)]] = rnd(2) === 0;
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
    ok(X.csvVnets(p).split("\r\n").some(l => l.startsWith("vnet-erp-prod-westeurope") && l.endsWith(",yes,Corp")), "VNet CSV has Locked and Archetype columns");
    const saved2 = JSON.parse(X.designJson(s, "x"));
    ok(saved2.version === 3 && saved2.state.spokes[1].locked === true && saved2.state.spokes[1].cidr === "10.4.4.0/22", "design file (schema 3) stores the lock and its range");
    const reloaded = E.buildPlan(Object.assign(E.defaultState(), saved2.state));
    ok(cidrs(reloaded)[2] === "10.4.4.0/22" && allocList(reloaded).find(a => a.id === 2).locked, "a saved design reloads with the lock intact");
  }
}

/* ════════ scenario 11: spoke archetypes (Corp · Online · Sandbox) ═════ */
section("Scenario 11, spoke archetypes");
{
  const allocsOf = (p) => p.pools.flatMap(x => x.allocs);
  const nsgOf = (p, n) => p.nsgs.find(x => x.name === n);
  const rtOf = (p, n) => p.routeTables.find(x => x.name === n);
  const build = (mut) => { const s = E.defaultState(); if (mut) mut(s); return { s, p: E.buildPlan(s) }; };

  /* Corp is the default and behaves as before */
  {
    const { p } = build();
    ok(allocsOf(p).every(a => a.type === "corp") && !p.sandbox && p.summary.onlineSpokes === 0 && p.summary.sandboxVnets === 0, "default: every spoke is Corp, no sandbox, no Online objects");
    ok(!rtOf(p, "RT-Spoke-AppGateway") && !nsgOf(p, "NSG-Spoke-AppGateway") && !nsgOf(p, "NSG-Spoke-Web-Online"), "default: no Application Gateway route table or NSG");
    const web = nsgOf(p, "NSG-Spoke-Web").rules;
    const https = web.find(r => r.name === "AllowHTTPS");
    ok(https.src !== "Any" && https.src.includes("10.0.5.0/24") && https.src.includes("10.0.3.0/24"), "Corp web tier admits the inspectors' ranges, not Any", https.src);
    ok(web.some(r => r.name === "AllowFromOwnSpoke" && r.src === "<own spoke VNet CIDR>"), "Corp web tier admits its own spoke");
    ok(!p.nsgs.some(n => n.rules.some(r => r.action === "Allow" && r.dir === "Inbound" && r.src === "Any" && /^(80|443|80,443)$/.test(r.port))), "no NSG admits web ports from Any");
    ok(["NSG-DomainControllers", "NSG-Monitoring"].every(n => nsgOf(p, n).rules.every(r => r.dir === "Inbound")), "the identity and monitoring NSGs carry no no-op outbound allow rules");
  }
  ok(nsgOf(build(s => { s.security.arch = "none"; }).p, "NSG-Spoke-Web").rules.find(r => r.name === "AllowHTTPS").src === "VirtualNetwork", "no inspection: web tier source is the VirtualNetwork tag");
  {
    /* Azure Firewall does not SNAT toward private ranges by default: an NSG that admitted only
       AzureFirewallSubnet would drop every network-rule flow from other spokes and on-prem   */
    const { s, p } = build(st => { st.security.arch = "azfw"; });
    const w = nsgOf(p, "NSG-Spoke-Web").rules, src = w.find(r => r.name === "AllowHTTPS").src;
    const M = C.parseCidr(s.azure.cidr), fw = p.hub.subnets.find(x => x.key === "azfw");
    ok(src !== "Any" && src.split(", ")[0] === M.normalized && p.onprem.every(o => src.includes(o.cidr)),
       "Azure Firewall: web tier admits the supernet and on-prem (un-SNAT'd clients), not Any", src);
    ok(C.overlaps(M.base, M.prefix, fw.base, fw.prefix) && !w.some(r => r.name === "AllowFromOwnSpoke"),
       "Azure Firewall: that source already covers AzureFirewallSubnet and the spoke itself");
  }
  ok(allocsOf(build(s => { s.spokes[0].type = "nonsense"; }).p)[0].type === "corp", "unknown type falls back to Corp");

  /* Online: same routed spoke plus its own Application Gateway subnet, route table and NSG */
  {
    const { s, p } = build(st => { st.spokes[0].type = "online"; st.spokes[3].type = "Online"; st.spokes[2].type = "online"; });
    const a = allocsOf(p);
    const m = a.find(x => x.id === 1), sm = a.find(x => x.id === 4), lg = a.find(x => x.id === 3);
    ok(m.type === "online" && m.template === "std22-online" && sm.template === "std24-online" && lg.template === "large20-online", "Online spokes use the Online templates (type is case-insensitive)");
    ok(m.cidr === "10.4.0.0/22" && sm.cidr === "10.6.0.0/24", "Online does not change the allocation");
    const agM = p.templates["std22-online"].find(t => t.tier === "appgw"), agS = p.templates["std24-online"].find(t => t.tier === "appgw");
    ok(agM.prefix === 24 && agM.off === 512 && agM.rt === "appgw", "Medium Online: Application Gateway gets the recommended /24");
    ok(agS.prefix === 26 && agS.off === 192 && /below the recommended/.test(agS.purpose), "Small Online: /26 with an explicit below-recommendation note");
    const rtA = rtOf(p, "RT-Spoke-AppGateway"), rtW = rtOf(p, "RT-Spoke-Workloads");
    const dflA = rtA.routes.filter(r => r.prefix === "0.0.0.0/0");
    ok(rtA.bgp === "Disabled" && dflA.length === 1 && dflA[0].type === "Internet",
       "RT-Spoke-AppGateway: 0.0.0.0/0 → Internet, BGP propagation off (v2 management plane)");
    const lat = (t) => t.routes.filter(r => r.prefix !== "0.0.0.0/0").map(r => [r.name, r.prefix, r.type, r.nextHop].join("|")).join("\n");
    ok(lat(rtA) === lat(rtW) && rtA.routes.length === rtW.routes.length, "RT-Spoke-AppGateway: every other route is the one RT-Spoke-Workloads carries");
    /* forward leg (gateway subnet → hub) and return leg (hub → gateway subnet) must cross the same hop */
    {
      const viaOf = (r) => r.type === "Internet" ? "internet" : r.type === "Virtual Network" ? "direct" : (r.nextHop || "").split(" ")[0];
      const effA = [{ prefix: m.cidr, src: "SYS", via: "intra-vnet" }, ...p.hub.prefixes.map(hp => ({ prefix: hp, src: "SYS", via: "peering" })),
                    ...rtA.routes.map(r => ({ prefix: r.prefix, src: "UDR", via: viaOf(r) }))];
      const idV = p.platformVnets.find(v => v.key === "identity"), dcSn = idV.subnets.find(x => x.key === "dc");
      const effId = [{ prefix: idV.cidr, src: "SYS", via: "intra-vnet" }, ...p.hub.prefixes.map(hp => ({ prefix: hp, src: "SYS", via: "peering" })), ...udrs(rtOf(p, "RT-Platform-Identity"))];
      const agIp = C.intToIp(m.base + agM.off + 10);
      const fwd = lpm(effA, C.intToIp(dcSn.base + 4)).via, ret = lpm(effId, agIp).via;
      ok(fwd === p.ewHop.ip && ret === fwd, "Application Gateway ↔ identity VNet: both legs through the same inspection hop", `fwd=${fwd} ret=${ret}`);
      ok(lpm(effA, p.dns.inbound).via === "peering", "Application Gateway → DNS endpoint: direct over peering (the endpoint has no route table)");
      ok(lpm(effA, "20.50.1.1").via === "internet", "Application Gateway management-plane traffic leaves directly to the Internet");
      ok(lpm(effA, C.intToIp(m.base + 10)).via === "intra-vnet", "Application Gateway → backends in its own spoke stay on the VNet system route");
    }
    const ag = nsgOf(p, "NSG-Spoke-AppGateway").rules;
    ok(ag.some(r => r.src === "GatewayManager" && r.port === "65200-65535" && r.proto === "TCP") && ag.some(r => r.src === "AzureLoadBalancer") &&
       ag.some(r => r.name === "AllowClients" && r.port === "80,443"), "NSG-Spoke-AppGateway carries the rules v2 requires");
    ok(!ag.some(r => r.dir === "Outbound" && r.action === "Deny"), "NSG-Spoke-AppGateway never denies outbound (Internet must stay reachable)");
    const wo = nsgOf(p, "NSG-Spoke-Web-Online").rules.filter(r => r.action === "Allow" && /80|443/.test(r.port) && r.name !== "AllowFromAppTier");
    ok(wo.length === 1 && wo[0].src === "<own Application Gateway subnet>", "Online web tier admits only its own Application Gateway subnet");
    ok(["RT-GatewaySubnet", "RT-NVA-Mgmt"].every(n => rtOf(p, n).routes.some(r => r.prefix === m.cidr)) && p.capacity.guardrails[0].value.startsWith("8 /"),
       "Online spokes stay peered and routed like Corp (per-spoke routes, peering count)");
    ok(X.csvSubnets(p).split("\r\n").some(l => l.includes("snet-appgw-crm-prod-westeurope") && l.includes("10.4.2.0/24") && l.includes("rt-appgw-crm-prod-westeurope") && l.includes("nsg-appgw-crm-prod-westeurope")),
       "subnet CSV: Application Gateway subnet with its own route table and NSG names");
    ok(/\| vnet-crm-prod-westeurope \|[^\n]*\| Online \|/.test(X.buildMarkdown(p, s, "2026-12-10")), "markdown report shows the spoke type");
    ok(X.csvVnets(p).split("\r\n").some(l => l.startsWith("vnet-crm-prod-westeurope") && l.endsWith(",Online")), "VNet CSV shows the archetype");
    ok(!p.hasErrors, "Online design has no errors");
  }
  {
    const tN = rtOf(build(st => { st.security.arch = "none"; st.spokes[0].type = "online"; }).p, "RT-Spoke-AppGateway");
    ok(tN.routes.length === 1 && tN.routes[0].type === "Internet", "no inspection: the gateway table is just 0.0.0.0/0 → Internet");
    const tF = rtOf(build(st => { st.security.arch = "azfw"; st.spokes[0].type = "online"; }).p, "RT-Spoke-AppGateway");
    ok(!tF.routes.some(r => /Direct|^To-Hub/.test(r.name)) && tF.routes.filter(r => r.prefix === "0.0.0.0/0").every(r => r.type === "Internet") &&
       !tF.routes.some(r => r.prefix === "0.0.0.0/0" && r.type === "Virtual Appliance"),
       "Azure Firewall: gateway table has an Internet default, no hub route and no exemption");
  }
  /* every template: subnets stay inside the spoke and never overlap */
  {
    const sizeOfTpl = { std22: 22, std24: 24, large20: 20 };
    let bad = 0;
    const { p } = build();
    Object.entries(p.templates).forEach(([k, rows]) => {
      const span = C.sizeOf(sizeOfTpl[k.replace("-online", "")]);
      rows.forEach((r, i) => {
        if (r.off % C.sizeOf(r.prefix) !== 0 || r.off + C.sizeOf(r.prefix) > span) bad++;
        rows.forEach((q, j) => { if (j > i && r.off < q.off + C.sizeOf(q.prefix) && q.off < r.off + C.sizeOf(r.prefix)) bad++; });
      });
    });
    ok(bad === 0, "every spoke template is aligned, inside its spoke and overlap-free");
  }

  /* Sandbox: isolated, outside the plan */
  {
    const { s, p } = build(st => {
      st.spokes.push({ id: 9, name: "lab", env: "sandbox", size: "S", type: "sandbox" }, { id: 10, name: "poc", env: "sandbox", size: "M", type: "sandbox", locked: true, cidr: "10.4.200.0/22" });
    });
    ok(p.sandbox && p.sandbox.vnets.length === 2 && allocsOf(p).length === 5 && !allocsOf(p).some(a => a.id === 9 || a.id === 10), "sandbox VNets are not allocated from the pools");
    const M = C.parseCidr(s.azure.cidr), B = C.parseCidr(p.sandbox.block);
    ok(!C.overlaps(M.base, M.prefix, B.base, B.prefix) && !p.onprem.some(o => C.overlaps(o.base, o.prefix, B.base, B.prefix)), "sandbox block is outside the supernet and every on-prem prefix", p.sandbox.block);
    ok(p.sandbox.vnets[0].cidr === "100.64.0.0/24" && p.sandbox.vnets[1].cidr === "100.64.0.0/22", "every sandbox reuses the same non-routable block (a lock on a sandbox is ignored)");
    const everyRoute = p.routeTables.flatMap(r => r.routes.map(x => x.name + " " + x.prefix)).join("|");
    ok(!/lab-sandbox|poc-sandbox|100\.64\./.test(everyRoute), "no route table mentions a sandbox VNet or its range");
    ok(!p.nsgs.some(n => n.rules.some(r => /100\.64\./.test(r.src + r.dst))), "no NSG rule admits the sandbox range");
    ok(p.capacity.guardrails[0].value.startsWith("8 /") && p.summary.totalSpokes === 5 && p.summary.sandboxVnets === 2, "sandboxes do not count against the peering limit or the spoke total");
    ok(p.msgs.some(m => m.level === "info" && /sandbox VNets kept isolated/.test(m.title) && m.field === "spokes") && !p.hasErrors, "isolation is explained in a finding, without errors");
    const md = X.buildMarkdown(p, s, "2026-12-10");
    ok(/Sandbox VNets, isolated/.test(md) && /vnet-lab-sandbox-westeurope/.test(md), "markdown report lists sandbox VNets separately");
    ok(X.csvVnets(p).split("\r\n").some(l => l.startsWith("vnet-lab-sandbox-westeurope,Sandbox (isolated),") && l.endsWith(",Sandbox")), "VNet CSV marks sandbox VNets as isolated");
    ok(X.csvSubnets(p).split("\r\n").filter(l => l.startsWith("Sandbox,vnet-lab")).every(l => !/rt-lab/.test(l)), "sandbox subnets carry no route table");
  }
  {
    const { p } = build(st => { st.onprem = [{ name: "cgnat", cidr: "100.64.0.0/12" }]; st.spokes.push({ id: 9, name: "lab", env: "sandbox", size: "S", type: "sandbox" }); });
    ok(p.sandbox.block !== "100.64.0.0/16" && !C.overlaps(C.parseCidr(p.sandbox.block).base, 16, C.parseCidr("100.64.0.0/12").base, 12), "sandbox block moves when on-prem already uses 100.64.0.0/16", p.sandbox.block);
  }
  {
    const { p } = build(st => {
      st.azure.mode = "auto"; st.azure.cidr = "100.64.0.0/10";
      st.onprem = [{ name: "a", cidr: "10.0.0.0/8" }, { name: "b", cidr: "172.16.0.0/12" }, { name: "c", cidr: "192.168.0.0/16" }];
      st.spokes.push({ id: 9, name: "lab", env: "sandbox", size: "S", type: "sandbox" });
    });
    ok(p.msgs.some(m => m.level === "warn" && /No free non-routable block/.test(m.title)) &&
       !p.msgs.some(m => /sandbox VNet.* kept isolated/.test(m.title) && /outside the supernet/.test(m.text)),
       "sandbox: a warning replaces the 'outside the supernet' claim when every candidate block is taken");
  }
  {
    const { p } = build(st => { st.spokes.push({ id: 9, name: "lab", env: "sandbox", size: "S" }); });
    ok(p.msgs.some(m => m.level === "warn" && /Sandbox environment planned as a connected spoke/.test(m.title) && m.field === "spokes"), "environment 'sandbox' on a connected spoke raises a warning");
    const { p: p2 } = build(st => { st.spokes = st.spokes.map(x => Object.assign({}, x, { type: "sandbox" })); });
    ok(p2.ok && !p2.hasErrors && p2.summary.totalSpokes === 0 && p2.sandbox.vnets.length === 5, "a design with only sandbox VNets still builds (no routed spokes)");
  }
  /* the type is part of the saved design */
  {
    const { s } = build(st => { st.spokes[0].type = "online"; st.spokes[4].type = "sandbox"; });
    const saved = JSON.parse(X.designJson(s, "x"));
    const again = E.buildPlan(Object.assign(E.defaultState(), saved.state));
    ok(saved.state.spokes[0].type === "online" && allocsOf(again).find(a => a.id === s.spokes[0].id).type === "online" &&
       again.sandbox.vnets.length === 1 && again.sandbox.vnets[0].id === s.spokes[4].id,
       "a saved design reloads with its spoke types");
  }
  /* archetypes compose with locks and with Auto mode */
  {
    const { p } = build(st => { st.azure.mode = "auto"; st.spokes[0].type = "online"; st.spokes[0].locked = true; st.spokes[0].cidr = "10.0.64.0/22"; st.spokes[4].type = "sandbox"; });
    const a = allocsOf(p).find(x => x.id === 1);
    ok(a.cidr === "10.0.64.0/22" && a.locked && a.type === "online" && p.sandbox.vnets.length === 1 && !p.hasErrors, "auto mode: locked Online spoke and a sandbox coexist");
    ok(!p.pools.some(pl => /test/.test(pl.name)), "auto mode: a sandbox does not create an environment pool");
  }
}

/* ════════ scenario 12: platform landing zone, hub + optional platform VNets ═════ */
section("Scenario 12, platform landing zone: hub + optional platform VNets");
{
  const build6 = (mut) => { const s = pre31(E6.defaultState()); if (mut) mut(s); return { s, p: E6.buildPlan(s) }; };
  const rtOf = (p, n) => p.routeTables.find(x => x.name === n);
  const nsgOf = (p, n) => p.nsgs.find(x => x.name === n);
  const hubSub = (p, k) => p.hub.subnets.find(x => x.key === k);
  const pv = (p, k) => p.platformVnets.find(v => v.key === k);
  const pvSub = (p, k) => p.platformVnets.flatMap(v => v.subnets).find(x => x.key === k);
  const allocsOf = (p) => p.pools.flatMap(q => q.allocs);
  const ip = (b, n) => C.intToIp(b + n);
  /* effective routes of a subnet: own VNet (system), peered VNets (system), its route table (UDR) */
  const eff = (own, peers, table) => [...own.map(c => ({ prefix: c, src: "SYS", via: "intra-vnet" })),
    ...peers.map(c => ({ prefix: c, src: "SYS", via: "peering" })), ...(table ? udrs(table) : [])];
  const hitsHub = (p, t) => t.routes.some(r => r.prefix !== "0.0.0.0/0" && p.hub.prefixes.some(h => {
    const a = C.parseCidr(h), b = C.parseCidr(r.prefix); return b.ok && C.overlaps(a.base, a.prefix, b.base, b.prefix); }));

  /* defaults and backward compatibility */
  ok(E6.defaultState().azure.layout === "minimal", "new designs default to the connectivity-only hub");
  {
    const s0 = pre31(E6.defaultState()); delete s0.azure.layout; delete s0.platform;
    const p0 = E6.buildPlan(s0);
    ok(p0.platformVnets.map(v => v.key).join() === "identity,management" && p0.hub.prefixes.length === 1 && !p0.hub.subnets.some(x => x.key === "dc"),
       "a design saved with hub-hosted services is re-planned with an identity and a management VNet");
    ok(p0.msgs.some(m => m.level === "warn" && /Platform services now have their own VNets/.test(m.title) && m.field === "services"), "the changed addresses are flagged with a warning");
  }

  const { s, p } = build6();
  ok(!p.hasErrors && !p.msgs.some(m => /own VNets/.test(m.title)), "a current design builds without errors and without the migration warning");

  /* hub = connectivity only */
  ok(p.hub.prefixes.join() === "10.0.0.0/19" && p.hub.declared === 8192 && p.hub.sections.length === 1, "reference: the hub declares one /19");
  ok(!["dc", "mon", "kv", "jump", "auto", "backup", "update", "pe"].some(k => hubSub(p, k)), "the hub holds no identity, shared-services, management or private-endpoint subnet");
  ok(hubSub(p, "gw").cidr === "10.0.0.0/26" && hubSub(p, "bastion").cidr === "10.0.1.0/26" && hubSub(p, "nsint").cidr === "10.0.3.0/24" &&
     hubSub(p, "ewint").cidr === "10.0.5.0/24" && hubSub(p, "nvam").cidr === "10.0.7.0/24" &&
     p.ilbs.find(l => l.name === "ILB-EW-Inspection").vip === "10.0.5.100" && p.ilbs.find(l => l.name === "ILB-NS-Outbound").vip === "10.0.3.100",
     "connectivity anchors and inspection VIPs at their reference addresses");
  ok(hubSub(p, "dnsin").cidr === "10.0.1.64/28" && hubSub(p, "dnsout").cidr === "10.0.1.80/28" && p.dns.inbound === "10.0.1.68" && /^None/.test(hubSub(p, "dnsin").rt),
     "DNS resolver endpoints sit in the hub after Bastion, without a route table");
  ok(build6(st => { st.security.ew.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }).p.dns.inbound === "10.0.1.68",
     "the DNS endpoint address does not move when chain subnets are added");

  /* platform VNets */
  ok(p.platformVnets.map(v => `${v.name} ${v.cidr}`).join("|") === "vnet-identity-westeurope 10.1.0.0/24|vnet-management-westeurope 10.1.2.0/23",
     "reference: identity 10.1.0.0/24 and shared services 10.1.2.0/23 in the platform block");
  ok(pvSub(p, "dc").cidr === "10.1.0.0/26" && pvSub(p, "pe").cidr === "10.1.2.0/25" && pvSub(p, "jump").cidr === "10.1.3.0/26", "platform subnets are right-sized and placed largest first");
  {
    let bad = 0;
    [p, build6(st => { st.azure.mode = "auto"; }).p].forEach(q => {
      q.platformVnets.forEach(v => v.subnets.forEach((a, i) => {
        if (a.base < v.base || a.base + C.sizeOf(a.prefix) > v.base + C.sizeOf(v.prefix)) bad++;
        v.subnets.forEach((b, j) => { if (j > i && C.overlaps(a.base, a.prefix, b.base, b.prefix)) bad++; });
      }));
      const all = [...q.hub.prefixes.map(c => C.parseCidr(c)), ...q.platformVnets.map(v => ({ base: v.base, prefix: v.prefix })), ...allocsOf(q).map(a => ({ base: a.base, prefix: a.prefix }))];
      all.forEach((a, i) => all.forEach((b, j) => { if (j > i && C.overlaps(a.base, a.prefix, b.base, b.prefix)) bad++; }));
    });
    ok(bad === 0, "platform subnets stay inside their VNet; hub, platform VNets and spokes never overlap (reference + auto)");
  }
  {
    const off = build6(st => { st.services.dc = false; }).p;
    ok(!pv(off, "identity") && pv(off, "management").cidr === "10.1.2.0/23", "a platform VNet without an active service is not created; the other keeps its anchor");
    const noJump = build6(st => { st.services.jump = false; }).p;
    ok(pvSub(noJump, "jump").reserved && pvSub(noJump, "jump").cidr === "10.1.3.0/26" && pvSub(noJump, "auto").cidr === pvSub(p, "auto").cidr,
       "reference: switching a service off reserves its subnet, nothing moves");
    ok(!rtOf(noJump, "RT-Platform-Management").routes.some(r => r.name === "To-NVA-Mgmt") && rtOf(p, "RT-Platform-Management").routes.some(r => r.name === "To-NVA-Mgmt") &&
       !rtOf(p, "RT-Platform-Identity").routes.some(r => r.name === "To-NVA-Mgmt"), "To-NVA-Mgmt exists only on the VNet that hosts the jump servers");
  }
  {
    const a = build6(st => { st.azure.mode = "auto"; }).p;
    const h = C.parseCidr(a.hub.prefixes[0]), platEnd = Math.max(...a.platformVnets.map(v => v.base + C.sizeOf(v.prefix)));
    ok(a.platformVnets.every(v => v.base >= h.base + h.size) && a.pools.every(q => C.parseCidr(q.cidr).base >= platEnd), "auto: platform VNets follow the hub, spoke pools follow the platform VNets");
    ok(pv(a, "identity").prefix === 26 && pv(a, "identity").subnets.length === 1 && !a.hasErrors, "auto: the identity VNet is right-sized to its one subnet");
  }

  /* spoke route table */
  const sr = rtOf(p, "RT-Spoke-Workloads");
  ok(sr.routes.map(r => r.name).join() === "To-Internet,To-identity-westeurope,To-management-westeurope,To-OtherSpokes,To-OnPremises",
     "spoke route table: Internet, platform VNets, other spokes, on-premises", sr.routes.map(r => r.name).join());
  ok(!sr.routes.some(r => /^To-Hub|Direct/.test(r.name)) && !hitsHub(p, sr), "no spoke route targets the hub, so no direct-return exemption is needed");
  ok(!rtOf(p, "RT-Platform-Workloads") && !rtOf(p, "RT-Management") && rtOf(p, "RT-Platform-Identity") && rtOf(p, "RT-Platform-Management"),
     "one route table per platform VNet, no hub-wide platform table");

  /* flow symmetry replay (Section 6.7): forward and return leg must use the same hop */
  {
    const spoke = allocsOf(p)[0], idV = pv(p, "identity"), shV = pv(p, "management"), hubP = p.hub.prefixes;
    const peersOfHub = [...p.platformVnets.map(v => v.cidr), ...allocsOf(p).map(a => a.cidr)];
    const bgp = p.onprem.map(o => ({ prefix: o.cidr, src: "BGP", via: "gateway" }));
    const eSpoke = eff([spoke.cidr], hubP, sr);
    const eId = eff([idV.cidr], hubP, rtOf(p, "RT-Platform-Identity"));
    const eSh = eff([shV.cidr], hubP, rtOf(p, "RT-Platform-Management"));
    const eGw = [...eff(hubP, peersOfHub, rtOf(p, "RT-GatewaySubnet")), ...bgp];
    const eDns = [...eff(hubP, peersOfHub, null), ...bgp];                       // resolver subnets: no route table
    const eNvam = eff(hubP, peersOfHub, rtOf(p, "RT-NVA-Mgmt"));
    const ew = p.ewHop.ip, ns = p.nsHop.ip;
    const dcIp = ip(pvSub(p, "dc").base, 4), jumpIp = ip(pvSub(p, "jump").base, 4), monIp = ip(pvSub(p, "mon").base, 4);
    const spIp = ip(spoke.base, 10), onIp = ip(p.onprem[0].base, 10), nvamIp = ip(hubSub(p, "nvam").base, 10), dnsIp = p.dns.inbound;
    ok(lpm(eSpoke, dcIp).via === ew && lpm(eId, spIp).via === ew, "spoke ↔ identity: both legs through the East-West hop");
    ok(lpm(eSpoke, monIp).via === ew && lpm(eSh, spIp).via === ew, "spoke ↔ shared services: both legs through the East-West hop");
    ok(lpm(eGw, dcIp).via === ew && lpm(eId, onIp).via === ew && lpm(eGw, jumpIp).via === ew && lpm(eSh, onIp).via === ew, "on-prem ↔ platform VNets: both legs through the East-West hop");
    ok(lpm(eId, jumpIp).via === ew && lpm(eSh, dcIp).via === ew, "identity ↔ shared services: both legs through the East-West hop");
    ok(lpm(eSh, monIp).via === "intra-vnet" && lpm(eId, dcIp).via === "intra-vnet", "traffic inside a platform VNet stays local");
    ok(lpm(eSpoke, dnsIp).via === "peering" && lpm(eDns, spIp).via === "peering", "spoke ↔ DNS endpoint: direct both ways");
    ok(lpm(eId, dnsIp).via === "peering" && lpm(eDns, dcIp).via === "peering", "platform VNet ↔ DNS endpoint: direct both ways");
    ok(lpm(eGw, dnsIp).via === "intra-vnet" && lpm(eDns, onIp).via === "gateway", "on-prem ↔ DNS endpoint: direct both ways");
    ok(lpm(eSh, nvamIp).via === ew && lpm(eNvam, jumpIp).via === ew, "jump servers ↔ NVA management: both legs through the East-West hop");
    ok(lpm(eGw, nvamIp).via === ew && lpm(eNvam, onIp).via === ew, "on-prem ↔ NVA management: both legs through the East-West hop");
    ok(lpm(eSpoke, ip(hubSub(p, "ewint").base, 5)).via === "peering" && lpm(eSpoke, ip(hubSub(p, "nsint").base, 5)).via === "peering" &&
       lpm(eSpoke, ip(hubSub(p, "bastion").base, 5)).via === "peering" && lpm(eId, ip(hubSub(p, "ewint").base, 5)).via === "peering",
       "replies to inspector instances and to Bastion go direct, without exemption routes");
    ok(lpm(eSpoke, "8.8.8.8").via === ns && lpm(eId, "8.8.8.8").via === ns && lpm(eSh, "8.8.8.8").via === ns, "Internet egress from spokes and platform VNets through the North-South hop");
    ok(lpm(eGw, ip(hubSub(p, "gw").base, 5)).via === "intra-vnet" && lpm(eGw, ip(hubSub(p, "bastion").base, 5)).via === "intra-vnet",
       "RT-GatewaySubnet captures neither its own range nor Bastion");
    ok(["RT-GatewaySubnet", "RT-NVA-Mgmt", "RT-NS-External"].every(n => [idV, shV].every(v => rtOf(p, n).routes.some(r => r.prefix === v.cidr))),
       "hub-side tables carry each platform VNet's exact prefix (overrides the peering route)");
    ok(!rtOf(p, "RT-GatewaySubnet").routes.some(r => /SharedServices|To-Management|HubPE/.test(r.name)), "RT-GatewaySubnet has no hub block routes left");
  }

  /* every architecture: no errors, spokes never route to the hub, spoke ↔ identity symmetric */
  [
    ["single", st => { st.security.arch = "single"; }],
    ["azfw", st => { st.security.arch = "azfw"; }],
    ["dual + EW chain", st => { st.security.ew.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }],
    ["dual + AzFW in N-S", st => { st.security.azfwAdd = true; st.security.azfwTier = "ns"; }],
    ["single + AzFW pos 2", st => { st.security.arch = "single"; st.security.azfwAdd = true; st.security.azfwPos = 2; st.security.ns.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }],
    ["auto dual", st => { st.azure.mode = "auto"; }],
    ["auto azfw", st => { st.azure.mode = "auto"; st.security.arch = "azfw"; }],
  ].forEach(([name, mut]) => {
    const q = build6(mut).p, t = rtOf(q, "RT-Spoke-Workloads"), sp = allocsOf(q)[0], idV = pv(q, "identity");
    const fwd = lpm(eff([sp.cidr], q.hub.prefixes, t), ip(pvSub(q, "dc").base, 4)).via;
    const ret = lpm(eff([idV.cidr], q.hub.prefixes, rtOf(q, "RT-Platform-Identity")), ip(sp.base, 10)).via;
    ok(!q.msgs.some(m => m.level === "err") && !hitsHub(q, t) && !t.routes.some(r => /Direct/.test(r.name)), `${name}: builds without errors, spoke table never targets the hub`);
    ok(fwd === q.ewHop.ip && ret === fwd, `${name}: spoke ↔ identity uses the same hop both ways`, `fwd=${fwd} ret=${ret}`);
    ok(!q.routeTables.some(x => x.routes.some(r => r.name === "To-HubPE")), `${name}: no To-HubPE route (the hub has no private-endpoint subnet)`);
  });

  /* Online spoke: gateway subnet resolves DNS directly, both ways */
  {
    const q = build6(st => { st.spokes[0].type = "online"; }).p, a = allocsOf(q)[0], tA = rtOf(q, "RT-Spoke-AppGateway");
    const viaOf = (r) => r.type === "Internet" ? "internet" : r.type === "Virtual Network" ? "direct" : (r.nextHop || "").split(" ")[0];
    const effA = [{ prefix: a.cidr, src: "SYS", via: "intra-vnet" }, ...q.hub.prefixes.map(h => ({ prefix: h, src: "SYS", via: "peering" })), ...tA.routes.map(r => ({ prefix: r.prefix, src: "UDR", via: viaOf(r) }))];
    ok(lpm(effA, q.dns.inbound).via === "peering" && lpm(effA, "20.50.1.1").via === "internet" && lpm(effA, ip(pvSub(q, "pe").base, 4)).via === q.ewHop.ip,
       "Online: Application Gateway reaches DNS directly, Internet directly, platform private endpoints through the inspector");
  }

  /* NSGs follow the move */
  {
    const peN = nsgOf(p, "NSG-PrivateEndpoints-Platform").rules, idV = pv(p, "identity"), shV = pv(p, "management");
    ok(!peN.some(r => /AllowFromOnPrem/.test(r.name)) && peN.some(r => r.name === "AllowFromInspection-SNAT"), "PE NSG: on-prem arrives post-SNAT, no direct on-prem rule");
    { const none6 = build6(st => { st.security.arch = "none"; }).p;
      ok(["NSG-PrivateEndpoints-Platform", "NSG-Spoke-PE"].every(n => nsgOf(none6, n).rules.some(r => /AllowFromOnPrem/.test(r.name))) && nsgOf(none6, "NSG-Spoke-PE").rules.some(r => r.name === "AllowFromSharedServices"),
         "PE NSGs without an inspector keep the on-prem rule, and the spoke one the platform rule"); }
    ok(nsgOf(p, "NSG-NVA-Mgmt").rules.find(r => r.name === "AllowNVAMgmt").src.split(", ")[0] === pvSub(p, "jump").cidr, "NVA management admits the jump subnet at its new address");
    ok(nsgOf(p, "NSG-EW-Internal").rules.find(r => r.name === "AllowFromSharedServices").src === `${idV.cidr}, ${shV.cidr}`, "inspector NSG admits the platform VNets");
    ok(nsgOf(p, "NSG-DomainControllers").rules.find(r => r.name === "AllowAD-TCP").dst === pvSub(p, "dc").cidr, "AD rules follow the domain controllers into the identity VNet");
  }

  /* landing-zone inventory: every part is listed with its VNet, or with the reason it has none */
  {
    const lz = p.landingZones, by = (a, list) => (list || lz).find(r => r.area === a);
    ok(lz.map(r => r.area).join() === "Connectivity,Identity,Management,Security,Corp,Online,Sandbox", "landing-zone inventory lists every CAF part");
    ok(by("Connectivity").vnet === "vnet-hub-westeurope" && by("Identity").vnet === "vnet-identity-westeurope" && by("Identity").cidr === "10.1.0.0/24" &&
       by("Management").vnet === "vnet-management-westeurope" && by("Management").cidr === "10.1.2.0/23" && by("Security").kind === "none",
       "platform parts map to the hub, identity and management VNets; Security has none");
    ok(p.platformVnets.map(v => v.subscription).join() === "Identity,Management", "each platform VNet names its CAF subscription");
    ok(by("Corp").vnet === "5 spoke VNets" && by("Corp").kind === "vnets" && by("Online").kind === "none" && by("Sandbox").kind === "none", "application and sandbox parts are counted");
    /* Identity, Management and Security are optional; Connectivity is always planned */
    ok(!pv(p, "security") && by("Security").kind === "none" && /No VNet selected/.test(by("Security").note), "Security has no VNet unless it is ticked");
    const sec = build6(st => { st.platform.security = true; }).p, sv = pv(sec, "security");
    ok(sv && sv.name === "vnet-security-westeurope" && sv.cidr === "10.1.4.0/24" && sv.subscription === "Security" && sv.subnets.map(x => x.cidr).join() === "10.1.4.0/26,10.1.4.64/26",
       "Security VNet when ticked: 10.1.4.0/24 with a tooling subnet and a private-endpoint subnet");
    ok(rtOf(sec, "RT-Platform-Security") && rtOf(sec, "RT-Spoke-Workloads").routes.some(r => r.prefix === "10.1.4.0/24") && rtOf(sec, "RT-GatewaySubnet").routes.some(r => r.prefix === "10.1.4.0/24") &&
       nsgOf(sec, "NSG-Security") && sec.capacity.guardrails[0].value.startsWith("9 /") && by("Security", sec.landingZones).vnet === "vnet-security-westeurope" && !sec.hasErrors,
       "the Security VNet is routed, secured, counted and listed like the other platform VNets");
    ok(pv(sec, "identity").cidr === "10.1.0.0/24" && pv(sec, "management").cidr === "10.1.2.0/23", "ticking Security moves no other platform VNet");
    const none = build6(st => { st.platform = { identity: false, management: false, security: false }; }).p;
    ok(none.platformVnets.length === 0 && none.hub.prefixes.join() === "10.0.0.0/19" && !none.hasErrors && !rtOf(none, "RT-Platform-Identity") && !nsgOf(none, "NSG-JumpServers") && !nsgOf(none, "NSG-DomainControllers") && !nsgOf(none, "NSG-Monitoring") && !nsgOf(none, "NSG-PrivateEndpoints-Platform") &&
       rtOf(none, "RT-Spoke-Workloads").routes.map(r => r.name).join() === "To-Internet,To-OtherSpokes,To-OnPremises" && none.capacity.guardrails[0].value.startsWith("6 /"),
       "no platform VNet ticked: hub and spokes only, no platform route, NSG or peering");
    const idOnly = build6(st => { st.platform.management = false; }).p;
    ok(idOnly.platformVnets.map(v => v.key).join() === "identity" && pv(idOnly, "identity").cidr === "10.1.0.0/24" && !nsgOf(idOnly, "NSG-Management") && nsgOf(idOnly, "NSG-DomainControllers") && !nsgOf(idOnly, "NSG-Monitoring") &&
       by("Management", idOnly.landingZones).kind === "none" && !idOnly.hasErrors, "Management unticked: only the identity VNet, at the same address");
    ok(build6(st => { delete st.platform; }).p.platformVnets.map(v => v.key).join() === "identity,management", "a design without the platform field plans Identity and Management, not Security");
    const autoSec = build6(st => { st.azure.mode = "auto"; st.platform.security = true; }).p;
    ok(autoSec.platformVnets.length === 3 && !autoSec.hasErrors && autoSec.platformVnets.every((a, i) => autoSec.platformVnets.every((b, j) => i === j || !C.overlaps(a.base, a.prefix, b.base, b.prefix))),
       "Auto mode packs all three platform VNets without overlap");
    ok(by("Identity", build6(st => { st.services.dc = false; }).p.landingZones).kind === "none", "a part with no enabled service shows no VNet");
    const mix = build6(st => { st.spokes[0].type = "online"; st.spokes[4].type = "sandbox"; }).p.landingZones;
    ok(by("Online", mix).vnet === "1 spoke VNet" && by("Corp", mix).vnet === "3 spoke VNets" && by("Sandbox", mix).kind === "isolated", "Online and Sandbox spokes appear under their own part");
  }
  /* exports */
  {
    const md = X.buildMarkdown(p, s, "2026-12-10");
    ok(/### VNets by landing zone/.test(md) && /\| Platform \| Management \| vnet-management-westeurope \| 10\.1\.2\.0\/23 \|/.test(md), "markdown report lists the VNets by landing zone");
    ok(/### Identity VNet, `vnet-identity-westeurope` \(`10\.1\.0\.0\/24`\)/.test(md) && /### Management VNet, `vnet-management-westeurope`/.test(md) && /\| Subnet-DomainControllers \| 10\.1\.0\.0\/26 \|/.test(md),
       "markdown report has a section per platform VNet");
    ok(/\| Platform VNets \| vnet-identity-westeurope, vnet-management-westeurope \|/.test(md), "markdown report names the platform VNets in its summary");
    const vn = X.csvVnets(p).split("\r\n"), sn = X.csvSubnets(p).split("\r\n");
    ok(vn.some(l => l.startsWith("vnet-identity-westeurope,Platform,") && l.includes("10.1.0.0/24")) && vn.some(l => l.startsWith("vnet-management-westeurope,Platform,Management,")), "VNet CSV lists the platform VNets");
    ok(sn.some(l => l.startsWith("Platform,vnet-identity-westeurope,Identity,Subnet-DomainControllers,10.1.0.0/26") && l.includes("RT-Platform-Identity")) &&
       !sn.some(l => l.startsWith("Hub,") && /DomainControllers|JumpServers|Monitoring/.test(l)), "subnet CSV places platform subnets under their VNet, not the hub");
    const cols = sn[0].split(",").length;
    ok(sn.filter(l => l.startsWith("Platform,")).every(l => l.split(",").length >= cols), "platform CSV rows have every column");
  }
  /* limits, warnings, persistence */
  ok(p.capacity.guardrails[0].value.startsWith("8 /") && /2 platform VNets/.test(p.capacity.guardrails[0].note) && p.summary.platformVnets === 2,
     "peering count includes the platform VNets (5 spokes + 2 + Region 2)", p.capacity.guardrails[0].value);
  ok(build6(st => { st.security.arch = "none"; }).p.msgs.some(m => m.level === "warn" && /Platform VNets need a transit hop/.test(m.title) && m.field === "security"),
     "no inspection: warns that spokes cannot reach platform VNets through the hub");
  ok(p.peering.notes.some(n => /vnet-identity-westeurope/.test(n) && /never peered to spokes/.test(n)), "peering notes cover the platform VNets");
  {
    const savedD = JSON.parse(X.designJson(s, "x"));
    const reD = E6.buildPlan(Object.assign(E6.defaultState(), savedD.state));
    ok(savedD.state.azure.layout === "minimal" && JSON.stringify(savedD.state.platform) === JSON.stringify({ identity: true, management: true, security: false }) && !reD.msgs.some(m => /own VNets/.test(m.title)),
       "a saved design records its platform VNets and reloads without the migration warning");
  }
}

/* ════════ scenario 13: 3.1 defaults, CAF names, NVA and hub options ═════ */
section("Scenario 13, defaults and options (app 3.1)");
{
  const mk = (mut) => { const s = E6.defaultState(); if (mut) mut(s); return { s, p: E6.buildPlan(s) }; };
  const dualLegacy = (mut) => mk(st => { pre31(st); if (mut) mut(st); });
  const rtBy = (p, id) => p.routeTables.find(x => (x.id || x.name) === id);
  const nsgBy = (p, id) => p.nsgs.find(x => (x.id || x.name) === id);
  const hubSub = (p, k) => p.hub.subnets.find(x => x.key === k);
  const allStrings = (p) => JSON.stringify(Object.assign({}, p, { state: undefined }), (k, v) => (k === "id" || k === "cfg" ? undefined : v));

  /* ── defaults of a new design ── */
  {
    const d = E6.defaultState();
    ok(d.security.arch === "azfw" && d.azure.naming === "caf" && d.azure.layout === "minimal", "new designs: Azure Firewall, CAF names, connectivity-only hub");
    const { p } = mk();
    ok(!p.hasErrors && p.summary.arch === "Azure Firewall Premium" && p.azfw && p.azfw.ip === "10.0.0.132" && p.nva.tiers.length === 0, "default design builds: Azure Firewall at 10.0.0.132, no NVA tier");
    ok(rtBy(p, "RT-Spoke-Workloads").routes.every(r => r.type !== "Virtual Appliance" || r.nextHop.startsWith("10.0.0.132")), "default design: every spoke route points at the firewall");
    const s0 = E6.defaultState(); delete s0.azure.naming; delete s0.azure.layout; s0.security.arch = "dual";
    const old = E6.buildPlan(s0);
    ok(old.naming === "legacy" && old.summary.arch.startsWith("Dual-tier") && old.routeTables.some(r => r.name === "RT-GatewaySubnet"), "a design saved without a naming field keeps its architecture and its descriptive names");
  }

  /* ── CAF names ── */
  {
    const { p } = mk(st => { st.security.arch = "dual"; st.spokes[0].type = "online"; });
    const leg = dualLegacy(st => { st.spokes[0].type = "online"; }).p;
    ok(p.naming === "caf" && !/\b(RT|NSG|ILB|ASG|Subnet)-[A-Za-z0-9]/.test(allStrings(p)), "CAF naming: no descriptive RT-/NSG-/ILB-/ASG-/Subnet- name is left anywhere in the plan",
       (allStrings(p).match(/\b(RT|NSG|ILB|ASG|Subnet)-[A-Za-z0-9-]+/) || [])[0]);
    ok(rtBy(p, "RT-GatewaySubnet").name === "rt-gateway-subnet-westeurope" && rtBy(p, "RT-NVA-Mgmt").name === "rt-nva-mgmt-westeurope" &&
       nsgBy(p, "NSG-Bastion").name === "nsg-bastion-westeurope" && p.ilbs.find(l => l.id === "ILB-EW-Inspection").name === "lbi-ew-inspection-westeurope",
       "hub route tables, NSGs and load balancers get rt-/nsg-/lbi- names with the region");
    ok(rtBy(p, "RT-Platform-Identity").name === "rt-identity-westeurope" && rtBy(p, "RT-Platform-Management").name === "rt-management-westeurope", "platform route tables take the name they are deployed under");
    ok(rtBy(p, "RT-Spoke-Workloads").name === "rt-spoke-workloads" && nsgBy(p, "NSG-Spoke-Web-Online").name === "nsg-spoke-web-online" && nsgBy(p, "NSG-Spoke-PE").name === "nsg-spoke-pe" && nsgBy(p, "NSG-PrivateEndpoints-Platform").name === "nsg-private-endpoints-platform-westeurope" && nsgBy(p, "NSG-DomainControllers").name === "nsg-domain-controllers-westeurope",
       "per-spoke templates carry no region (the deployed name adds spoke, environment and region); a platform VNet's own NSG does");
    ok(hubSub(p, "nsint").name === "snet-ns-internal" && hubSub(p, "dnsin").name === "snet-dns-inbound" && hubSub(p, "nvam").rt === "rt-nva-mgmt-westeurope" && hubSub(p, "nvam").nsg === "nsg-nva-mgmt-westeurope",
       "hub subnets get snet- names and reference the renamed route table and NSG");
    ok(["gw", "azfw", "bastion"].every(k => /^(GatewaySubnet|AzureFirewallSubnet|AzureBastionSubnet)$/.test(hubSub(p, k).name)), "Azure-mandated subnet names never change");
    ok(p.platformVnets[0].subnets[0].name === "snet-domain-controllers" && p.asgs.some(a => a.name === "asg-web-servers" && a.id === "ASG-WebServers"), "platform subnets and ASGs follow");
    ok(rtBy(p, "RT-Spoke-Workloads").routes.some(r => /lbi-ew-inspection-westeurope/.test(r.nextHop)) && /rt-gateway-subnet-westeurope/.test(rtBy(p, "RT-NVA-Mgmt").note),
       "next-hop labels and notes use the same names");
    /* only names differ: addresses, routes and rules are the same plan */
    const shape = (q) => JSON.stringify({ hub: q.hub.subnets.map(x => [x.key, x.cidr]), rts: q.routeTables.map(t => [t.id || t.name, t.routes.map(r => [r.prefix, r.type, (r.nextHop || "").split(" ")[0]])]),
      nsgs: q.nsgs.map(n => [n.id || n.name, n.rules.map(r => [r.prio, r.dir, r.port, r.action])]), pools: q.pools.map(x => x.allocs.map(a => a.cidr)) });
    ok(shape(p) === shape(leg), "CAF naming changes names only: same addresses, routes and rules as the descriptive naming");
    ok(!/RT-|NSG-|Subnet-/.test(X.csvAll(p)) && /rt-gateway-subnet-westeurope/.test(X.csvAll(p)) && /snet-ns-internal/.test(X.buildMarkdown(p, E6.defaultState(), "2026-12-10")), "exports carry the CAF names");
    const userNamed = mk(st => { st.security.arch = "dual"; st.security.ns.groups[0].name = "RT-Core"; st.spokes[0].name = "NSG-Team"; }).p;
    ok(userNamed.nva.tiers[0].groups[0].display === "RT-Core" && userNamed.pools.flatMap(x => x.allocs)[0].label === "NSG-Team", "names typed by the user are left alone");
    ok(p.msgs.every(m => m.field), "findings still map to an input after renaming");
    /* only object names are renamed: prose that merely starts like a name stays as written */
    {
      const azfw = mk(st => { st.spokes = []; st.platform = { identity: true, management: false, security: false }; }).p, snat = azfw.msgs.find(m => /east-west SNAT/.test(m.title));
      ok(snat && !/\blbi-/.test(snat.text) && /load-balancer symmetry/.test(snat.text), "the Azure Firewall SNAT finding reads as prose under CAF naming", snat && snat.text.slice(0, 90));
      const kinds = { rt: "routeTables", nsg: "nsgs", lbi: "ilbs" };
      const stray = [];
      [mk().p, p, mk(st => { st.security.arch = "single"; }).p, mk(st => { st.security.arch = "dual"; st.security.ew.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; st.platform.security = true; }).p].forEach(q => {
        const text = allStrings(q);
        /* every regional CAF name in the plan must be built from a known descriptive name */
        (text.match(/\b(?:rt|nsg|lbi)-[a-z0-9-]+-westeurope\b/g) || []).forEach(t => {
          const known = /^(rt-(gateway-subnet|spoke-|ns-|ew-|fw-|nva-mgmt|azure-firewall-subnet|identity|management|security)|nsg-(bastion|ns-|ew-|fw-|domain-controllers|monitoring|private-endpoints-(platform|security)|jump-servers|management|nva-mgmt|security|web-|app-|data-|appgw-|workload-|pe-)|lbi-(ns|ew|fw)-)/.test(t) ||
            /^(rt|nsg)-[a-z0-9]+-(prod|dev|test)-westeurope$/.test(t) || /^rt-appgw-/.test(t);
          if (!known && !stray.includes(t)) stray.push(t);
        });
      });
      ok(stray.length === 0, "no CAF-style name appears that is not a real object name", stray.slice(0, 5));
    }
  }

  /* ── single-arm East-West ── */
  {
    const two = dualLegacy().p, one = dualLegacy(st => { st.security.ewSingleArm = true; }).p;
    ok(!hubSub(two, "ewext").reserved && rtBy(two, "RT-EW-External") && nsgBy(two, "NSG-EW-External"), "two-arm (default): Subnet-EW-External, its route table and NSG exist");
    ok(hubSub(one, "ewext").reserved && hubSub(one, "ewext").cidr === "10.0.4.0/24" && hubSub(one, "ewint").cidr === "10.0.5.0/24" && !rtBy(one, "RT-EW-External") && !nsgBy(one, "NSG-EW-External"),
       "single-arm: the external subnet is only reserved, its route table and NSG are gone, the internal anchor stays");
    const ew = one.nva.tiers.find(t => t.key === "ew");
    ok(ew.instances.every(i => i.ext === null && i.int) && ew.hop.ip === "10.0.5.100" && one.nva.tiers.find(t => t.key === "ns").instances.every(i => i.ext), "single-arm: East-West instances have no external NIC, North-South keeps both arms");
    ok(!nsgBy(one, "NSG-EW-Internal").rules.some(r => r.name === "AllowFromEWExternal") && nsgBy(one, "NSG-NS-Internal").rules.find(r => r.name === "AllowFromEW").src === "10.0.5.0/24",
       "single-arm: NSGs no longer name the external subnet");
    const core = (q) => JSON.stringify(["RT-GatewaySubnet", "RT-Spoke-Workloads", "RT-EW-Internal", "RT-NVA-Mgmt"].map(n => rtBy(q, n).routes));
    ok(core(one) === core(two) && !one.hasErrors && one.summary.ewSingleArm && one.msgs.some(m => /single-arm/.test(m.title) && m.field === "security"), "single-arm: data-plane routing is unchanged, and a note explains the option");
    const auto1 = dualLegacy(st => { st.azure.mode = "auto"; st.security.ewSingleArm = true; }).p, auto2 = dualLegacy(st => { st.azure.mode = "auto"; }).p;
    ok(!hubSub(auto1, "ewext") && auto1.hub.subnetted === auto2.hub.subnetted - 256 && !auto1.hasErrors, "single-arm in Auto mode: the /24 is not allocated at all");
    const chain = dualLegacy(st => { st.security.ewSingleArm = true; st.security.ew.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; }).p;
    ok(!chain.hasErrors && chain.nva.tiers.find(t => t.key === "ew").groups[0].extName === "Subnet-EW-Forward" && rtBy(chain, "RT-EW-Forward"), "single-arm with a chain: group 1 keeps its forward subnet");
    ok(!mk(st => { st.security.arch = "single"; st.security.ewSingleArm = true; }).p.summary.ewSingleArm && !mk(st => { st.security.ewSingleArm = true; }).p.summary.ewSingleArm,
       "the option only applies to a dual-tier design");
  }

  /* ── out-of-band NVA management ── */
  {
    const inb = dualLegacy().p, oob = dualLegacy(st => { st.security.nvaMgmtOob = true; }).p;
    ok(rtBy(inb, "RT-NVA-Mgmt").routes.some(r => r.prefix === "0.0.0.0/0") && !rtBy(oob, "RT-NVA-Mgmt").routes.some(r => r.prefix === "0.0.0.0/0"), "out-of-band: RT-NVA-Mgmt loses its default route");
    const lat = (q) => JSON.stringify(rtBy(q, "RT-NVA-Mgmt").routes.filter(r => r.prefix !== "0.0.0.0/0"));
    ok(lat(inb) === lat(oob) && rtBy(oob, "RT-NVA-Mgmt").bgp === "Disabled" && rtBy(oob, "RT-GatewaySubnet").routes.some(r => r.name === "To-NVA-Mgmt"), "out-of-band: lateral and on-premises management routes stay inspected and symmetric");
    ok(oob.summary.mgmtOob && oob.msgs.some(m => /out-of-band/.test(m.title) && /NAT gateway/.test(m.text)) && /NAT gateway/.test(rtBy(oob, "RT-NVA-Mgmt").note), "out-of-band: the plan says the subnet needs its own egress");
    ok(!mk(st => { st.security.nvaMgmtOob = true; }).p.summary.mgmtOob, "the option does nothing without an NVA tier");
  }

  /* ── tight hub declaration ── */
  {
    const full = dualLegacy().p, tight = dualLegacy(st => { st.azure.hubTight = true; }).p;
    ok(full.hub.prefixes.join() === "10.0.0.0/19" && tight.hub.prefixes.join() === "10.0.0.0/21" && tight.hub.declared === 2048 && tight.hub.tight, "tight: the hub declares the /21 its subnets need, not the /19", tight.hub.prefixes.join());
    ok(JSON.stringify(tight.hub.subnets.map(x => [x.key, x.cidr])) === JSON.stringify(full.hub.subnets.map(x => [x.key, x.cidr])) && JSON.stringify(tight.routeTables) === JSON.stringify(full.routeTables),
       "tight: no subnet address and no route changes in the connectivity-only layout");
    const act = tight.hub.subnets.filter(x => !x.reserved), H = C.parseCidr(tight.hub.prefixes[0]);
    ok(act.every(x => x.base >= H.base && x.base + C.sizeOf(x.prefix) <= H.base + H.size), "tight: every active hub subnet is inside the declared prefix");
    ok(mk(st => { st.azure.hubTight = true; }).p.hub.prefixes.join() === "10.0.0.0/23", "tight with the default Azure Firewall hub: a /23");
    ok(tight.msgs.some(m => /declares only the space in use/.test(m.title) && m.field === "az-mode") && /only the space in use/.test(tight.masterRows.find(r => /Platform Landing Zone/.test(r.name)).note), "tight: explained in a finding and in the master table");
    ok(dualLegacy(st => { st.azure.mode = "auto"; st.azure.hubTight = true; }).p.summary.hubTight === false, "the option applies to the reference layout only (Auto is already right-sized)");
    const bare = dualLegacy(st => { st.azure.hubTight = true; st.security.arch = "none"; Object.keys(st.services).forEach(k => { st.services[k] = false; }); st.connectivity.expressRoute = false; st.connectivity.vpn = false; }).p;
    ok(bare.hub.prefixes.length === 0 && !bare.hasErrors, "tight: a hub with nothing deployed declares no prefix");
  }

  /* ── options combine, and persist ── */
  {
    const r = mk(st => { st.security.arch = "dual"; st.security.ewSingleArm = true; st.security.nvaMgmtOob = true; st.azure.hubTight = true; });
    const md = X.buildMarkdown(r.p, r.s, "2026-12-10");
    ok(/\| Names \| CAF abbreviations/.test(md) && /\| Options \| hub declares only the space in use; East-West NVAs single-arm; NVA management egress out-of-band \|/.test(md) && /none \(single-arm\)/.test(md),
       "markdown report names the naming scheme, the options and the missing external NIC");
    ok(/\| Names \| Descriptive hub names/.test(X.buildMarkdown(E.buildPlan(E.defaultState()), E.defaultState(), "2026-12-10")), "markdown report of an older design says descriptive names");
    const { s, p } = mk(st => { st.security.arch = "dual"; st.security.ewSingleArm = true; st.security.nvaMgmtOob = true; st.azure.hubTight = true; st.spokes[0].type = "online"; });
    ok(!p.hasErrors && p.summary.ewSingleArm && p.summary.mgmtOob && p.summary.hubTight && p.naming === "caf", "all options together build without errors");
    const again = E6.buildPlan(Object.assign(E6.defaultState(), JSON.parse(X.designJson(s, "x")).state));
    ok(again.summary.ewSingleArm && again.summary.mgmtOob && again.summary.hubTight && again.naming === "caf" && again.hub.prefixes.join() === p.hub.prefixes.join(), "every option is part of the saved design");
  }
}

/* ════════ scenario 14: IP Plan 6.2 ═══════════════════════════════ */
section("Scenario 14, hops, inbound path and the Management VNet (IP Plan 6.2)");
{
  const mk = (mut) => { const s = E6.defaultState(); s.security.arch = "dual"; if (mut) mut(s); return { s, p: E6.buildPlan(s) }; };
  const legacy = (mut) => mk(st => { st.azure.naming = "legacy"; if (mut) mut(st); });
  const byId = (list, id) => (list || []).find(x => (x.id || x.name) === id);
  const tierOf = (p, k) => p.nva.tiers.find(t => t.key === k);
  const three = (st) => { st.security.ns = { groups: [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }, { kind: "vm", count: 2 }] }; };
  const inNet = (ipStr, cidr) => { const c = C.parseCidr(cidr), a = C.parseCidr(ipStr + "/32").base; return Math.floor(a / c.size) * c.size === c.base; };

  /* ── the default design is the 6.1 reference, with honest load balancer names ── */
  {
    const { p } = legacy();
    const ns = tierOf(p, "ns"), ew = tierOf(p, "ew");
    ok(ns.groups.length === 1 && ns.groups[0].display === "North-South" && ns.groups[0].name === "ns" && ns.groups[0].role === "both" && ns.groups[0].egress && ns.groups[0].faces,
       "one group per tier: it keeps the tier's name, egresses and receives inbound");
    ok(byId(p.ilbs, "ILB-NS-Outbound").vip === "10.0.3.100" && byId(p.ilbs, "ILB-EW-Inspection").vip === "10.0.5.100" && !p.ilbs.some(l => /EW-Outbound|FW-Outbound/.test(l.name)),
       "North-South stays ILB-NS-Outbound, East-West is ILB-EW-Inspection: no load balancer is called outbound unless it is");
    ok(ns.instances.map(i => i.ext + "/" + i.int).join() === "10.0.2.4/10.0.3.4,10.0.2.5/10.0.3.5" && ew.instances.map(i => i.int).join() === "10.0.5.4,10.0.5.5",
       "reference NIC addresses of the default design are unchanged");
    ok(legacy(st => { st.security.arch = "single"; }).p.ilbs.map(l => l.name).join() === "ILB-FW-Inspection", "single tier: ILB-FW-Inspection");
    ok(p.publicLbs.length === 1 && p.inbound.mode === "shared" && p.inbound.groups.join() === "North-South" && p.summary.inbound === p.inbound,
       "an NVA design plans both directions by default: the load-balancer sandwich");
    const outOnly = legacy(st => { st.security.ns.groups[0].role = "chain"; }).p;
    ok(outOnly.publicLbs.length === 0 && outOnly.inbound === null && outOnly.summary.inbound === null, "outbound only: no Internet inbound is planned through the hub");
    const ext = byId(outOnly.nsgs, "NSG-NS-External");
    ok(ext.rules.length === 1 && ext.rules[0].name === "DenyAllInbound" && !ext.rules.some(r => r.src === "Internet"),
       "the Internet-facing NSG lets nothing in until a public load balancer is planned", ext.rules.map(r => r.name).join());
  }

  /* ── hops: named in chain order, numbered, with a regional CAF name ── */
  {
    const { p } = legacy(three), ns = tierOf(p, "ns");
    ok(ns.groups.map(g => g.display).join("|") === "North-South hop 1|North-South hop 2|North-South hop 3" &&
       ns.groups.map(g => g.name).join() === "ns,ns-hop2,ns-hop3" && ns.groups.map(g => g.vmssName).join() === "vmss-ns,vmss-ns-hop2,vmss-ns-hop3",
       "unnamed hops are named hop 1, hop 2, hop 3", ns.groups.map(g => g.display + "=" + g.name).join());
    ok(ns.groups.map(g => g.ilbName).join() === "ILB-NS-Outbound,ILB-NS-Hop2,ILB-NS-Hop3" && ns.groups.map(g => g.vip).join() === "10.0.3.100,10.0.8.100,10.0.9.100",
       "descriptive names: ILB-NS-Hop2, ILB-NS-Hop3, each VIP at .100 of its own subnet");
    const caf = mk(three).p;
    ok(caf.ilbs.map(l => l.name).join() === "lbi-ns-outbound-westeurope,lbi-ns-hop2-westeurope,lbi-ns-hop3-westeurope,lbi-ew-inspection-westeurope" &&
       byId(caf.ilbs, "ILB-NS-Hop2").name === "lbi-ns-hop2-westeurope",
       "CAF names: every load balancer carries the region, hops included", caf.ilbs.map(l => l.name).join());
    ok(JSON.stringify(E6.groupNames("ns", "North-South", legacy(three).s.security.ns.groups).map(n => n.group)) === JSON.stringify(ns.groups.map(g => g.name)),
       "the UI names groups with the engine's own rule");
    const namedP = mk(st => { st.security.ns = { groups: [{ kind: "vm", count: 2, name: "G1" }, { kind: "vm", count: 2, name: "Fortigate" }] }; }).p;
    ok(tierOf(namedP, "ns").groups.map(g => g.display).join() === "G1,Fortigate" && byId(namedP.ilbs, "ILB-NS-Fortigate").name === "lbi-ns-fortigate-westeurope" &&
       tierOf(namedP, "ns").groups[1].vmssName === "vmss-fortigate",
       "a typed group name is kept as typed and names its load balancer");
    ok(p.msgs.some(m => /chained NVA groups/.test(m.title) && /^Outbound order: North-South hop 1 \(10\.0\.3\.100/.test(m.text) && /Only the Internet-side hop has a NIC in Subnet-NS-External/.test(m.text)),
       "the chain finding states the direction: outbound order, workload side first");
    ok(tierOf(legacy(st => { st.security.ew = { groups: [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }] }; }).p, "ew").groups.map(g => g.ilbName).join() === "ILB-EW-Inspection,ILB-EW-Hop2",
       "East-West hops follow the same rule");
  }

  /* ── only the Internet-side hop touches the Internet-facing subnet ── */
  {
    const { p } = legacy(three), ns = tierOf(p, "ns");
    const [h1, h2, h3] = ns.groups;
    ok(h1.instances.every(i => i.ext === null) && h2.instances.every(i => i.ext === null) && !h1.extSubnet && !h2.extSubnet && !h1.egress && !h2.egress,
       "hops before the last are single-arm: no NIC in Subnet-NS-External");
    ok(h3.egress && h3.instances.map(i => i.ext).join() === "10.0.2.4,10.0.2.5" && h3.extName === "Subnet-NS-External",
       "the last hop is the egress hop, the only one with external NICs");
    /* so a hop cannot skip the ones after it: its only way to the Internet is its own subnet's route */
    const eff = (name) => [...p.hub.prefixes.map(h => ({ prefix: h, src: "SYS", via: "vnet" })), { prefix: "0.0.0.0/0", src: "SYS", via: "internet" }, ...udrs(byId(p.routeTables, name))];
    ok(lpm(eff("RT-NS-Internal"), "8.8.8.8").via === "10.0.8.100" && lpm(eff("RT-NS-Internal-2"), "8.8.8.8").via === "10.0.9.100" && lpm(eff("RT-NS-Internal-3"), "8.8.8.8").via === "internet",
       "outbound replay: hop 1 → hop 2 → hop 3 → Internet, no shortcut");
    const fwT = tierOf(legacy(st => { st.security.arch = "single"; three(st); }).p, "fw");
    ok(fwT.groups[0].extName === "Subnet-FW-Forward" && fwT.groups[1].instances.every(i => i.ext === null) && fwT.groups[2].extName === "Subnet-FW-External" && fwT.groups[2].egress,
       "single tier: hop 1 forwards from the forward subnet, the middle hop is single-arm, the last hop egresses");
    const ewT = tierOf(legacy(st => { st.security.ew = { groups: [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }] }; }).p, "ew");
    ok(ewT.groups.every(g => g.instances.every(i => i.ext)) && !ewT.groups.some(g => g.egress), "East-West is untouched: its external arm is governed by the single-arm option");
  }

  /* ── groups outside the chain never take the first hop's address ── */
  {
    const { p } = legacy(st => { st.security.ns = { groups: [{ kind: "vm", count: 2, standalone: true }, { kind: "vm", count: 2 }, { kind: "vm", count: 2, role: "proxy", name: "squid" }] }; });
    const ns = tierOf(p, "ns");
    ok(ns.groups.map(g => g.role).join() === "chain,proxy,proxy" && ns.groups[1].standalone && ns.groups[1].display === "North-South proxy" && ns.groups[2].display === "squid",
       "an older design's standalone group is a proxy group");
    ok(ns.groups[0].vip === "10.0.3.100" && ns.groups[0].ilbName === "ILB-NS-Outbound" && ns.groups[1].vip === "10.0.3.101" && ns.groups[1].ilbName === "ILB-NS-Proxy" && ns.groups[2].vip === "10.0.3.102" && ns.groups[2].ilbName === "ILB-NS-Squid",
       "hop 1 owns .100 and the standard name wherever it stands in the list; proxies take .101 upward", ns.groups.map(g => g.ilbName + "@" + g.vip).join());
    ok(p.nsHop.ip === "10.0.3.100" && !p.hasErrors, "route tables still point at hop 1");
  }

  /* ── inbound through the NVAs: a planned public load balancer ── */
  {
    const { p, s } = mk(st => { st.security.nsInbound = true; });
    const lb = byId(p.publicLbs, "ELB-NS-Inbound"), ns = tierOf(p, "ns");
    ok(p.publicLbs.length === 1 && lb.name === "lbe-ns-inbound-westeurope" && lb.pool === "10.0.2.4, 10.0.2.5" && lb.subnet === "snet-ns-external" && /one rule per published port/.test(lb.purpose),
       "shared set: a public load balancer in front of the hop's external NICs, CAF name lbe-", JSON.stringify(lb));
    ok(p.inbound.via === "nva" && p.inbound.mode === "shared" && p.inbound.lb === "lbe-ns-inbound-westeurope" && p.inbound.groups.join() === "North-South" && ns.inbound === p.inbound,
       "the plan says where inbound enters");
    const ext = byId(p.nsgs, "NSG-NS-External");
    ok(ext.rules.map(r => r.name).join() === "AllowHTTPS-Inbound,AllowHTTP-Inbound,AllowAzureLoadBalancer,DenyAllInbound" && /lbe-ns-inbound-westeurope/.test(ext.note),
       "the Internet-facing NSG opens only together with that load balancer");
    const f = p.msgs.find(m => /^Inbound from the Internet/.test(m.title));
    ok(f && f.level === "info" && f.field === "security" && /applies DNAT, and every hop source-NATs/.test(f.text) && /Application Gateway \(WAF\) in an Online spoke/.test(f.text),
       "a finding walks the inbound path and points HTTP(S) to the Online spoke");
    /* both legs are direct, so SNAT alone keeps them on one instance */
    const a = p.pools.flatMap(x => x.allocs)[0];
    const hubSys = p.hub.prefixes.map(h => ({ prefix: h, src: "SYS", via: "peering" }));
    const nvaEff = [{ prefix: a.cidr, src: "SYS", via: "peering" }, ...udrs(byId(p.routeTables, "RT-NS-Internal"))];
    const spokeEff = [...hubSys, ...udrs(byId(p.routeTables, "RT-Spoke-Workloads"))];
    const wl = C.intToIp(a.base + 4), nic = ns.instances[0].int;
    ok(lpm(nvaEff, wl).via === "peering" && lpm(spokeEff, nic).via === "peering",
       "inbound replay: the NVA reaches the workload directly and the reply returns directly to the same NIC", JSON.stringify([lpm(nvaEff, wl), lpm(spokeEff, nic)]));
    const md = X.buildMarkdown(p, s, "2026-12-10");
    ok(/### Public Load Balancer/.test(md) && /\| Internet inbound \| through lbe-ns-inbound-westeurope: North-South \|/.test(md) && /\*\*North-South tier inbound\*\*/.test(md),
       "markdown report lists the public load balancer and the inbound path");
    const back = E6.buildPlan(Object.assign(E6.defaultState(), JSON.parse(X.designJson(s, "x")).state));
    ok(back.publicLbs.length === 1 && back.inbound.mode === "shared", "the inbound choice is part of the saved design");
  }
  {
    /* a 6.2 design that ticked "publish inbound": its Internet-side hop takes both directions */
    const { p } = legacy(st => { three(st); st.security.nsInbound = true; });
    ok(p.inbound.groups.join() === "North-South hop 3" && p.publicLbs[0].pool === "10.0.2.4, 10.0.2.5" && tierOf(p, "ns").groups.map(g => g.role).join() === "chain,chain,both" &&
       p.msgs.some(m => /^Inbound from the Internet/.test(m.title) && /ELB-NS-Inbound \(public IP, one rule per published port\) → North-South hop 3 → workload/.test(m.text) && /North-South hop 3 serves both directions/.test(m.text)),
       "a 6.2 design with inbound ticked: the Internet-side hop serves both directions, stated plainly");
  }
  {
    /* a dedicated inbound group */
    const base = legacy(three).p;
    const { p, s } = legacy(st => { three(st); st.security.ns.groups.push({ kind: "vm", count: 2, role: "inbound" }); });
    const ns = tierOf(p, "ns"), g = ns.groups[3];
    ok(g.role === "inbound" && g.standalone && g.chainIdx === null && g.display === "North-South inbound" && g.name === "ns-inbound" && g.vip === null && g.ilbName === null && g.plbName === "ELB-NS-Inbound" && g.hop.kind === "plb",
       "dedicated inbound group: outside the chain, no internal load balancer, no VIP");
    ok(g.intSubnet === "10.0.3.0/24" && g.instances.map(i => i.ext + "/" + i.int).join() === "10.0.2.6/10.0.3.6,10.0.2.7/10.0.3.7" && g.instances.every(i => !("loopbacks" in i)),
       "its NICs sit in the base subnets, after the hops' own", g.instances.map(i => i.ext + "/" + i.int).join());
    ok(p.inbound.mode === "dedicated" && p.inbound.groups.join() === "North-South inbound" && p.publicLbs[0].pool === "10.0.2.6, 10.0.2.7" && !p.state.security.nsInbound,
       "the load balancer fronts the dedicated group, without the option being ticked");
    ok(p.ilbs.length === base.ilbs.length && JSON.stringify(p.routeTables) === JSON.stringify(base.routeTables),
       "an inbound group changes no route table: the outbound chain is exactly as before");
    ok(p.msgs.some(m => /^Inbound from the Internet/.test(m.title) && /No inbound hop is part of the outbound chain/.test(m.text)) && !p.hasErrors, "the finding says the inbound set is separate");
    ok(/\(inbound only\)\*\*: 2× active-active behind ELB-NS-Inbound \(public\)/.test(X.buildMarkdown(p, s, "2026-12-10")), "markdown inventory marks the inbound group");
    const vm = legacy(st => { st.security.ns = { groups: [{ kind: "vm", count: 2 }, { kind: "vmss", min: 2, max: 6, role: "inbound", name: "edge" }] }; }).p;
    ok(vm.publicLbs[0].pool === "vmss-edge (Flex), external NICs" && !vm.hasErrors, "a scale set as the inbound group: the pool is the scale set");
  }
  {
    /* Azure Firewall as the Internet-side element: inbound is its DNAT, no load balancer, no NVA NIC outside */
    const { p } = legacy(st => { st.security.ns.groups[0].role = "chain"; st.security.azfwAdd = true; st.security.azfwTier = "ns"; st.security.azfwPos = 2; st.security.nsInbound = true; });
    const ns = tierOf(p, "ns");
    ok(p.azfw.chainPos === 2 && p.publicLbs.length === 0 && p.inbound.via === "azfw" && p.inbound.lb === null && ns.instances.every(i => i.ext === null) && !ns.groups.some(g => g.egress),
       "firewall last in the chain: inbound lands on the firewall, no NVA has a NIC in the Internet-facing subnet");
    ok(byId(p.nsgs, "NSG-NS-External").rules.map(r => r.name).join() === "DenyAllInbound" && p.msgs.some(m => /^Inbound from the Internet/.test(m.title) && /DNAT rules/.test(m.text)),
       "then the NVA external NSG stays closed and the finding points to DNAT");
  }
  {
    const single = legacy(st => { st.security.arch = "single"; st.security.nsInbound = true; }).p;
    ok(single.publicLbs.map(l => l.name).join() === "ELB-FW-Inbound" && byId(single.nsgs, "NSG-FW-External").rules.some(r => r.name === "AllowHTTPS-Inbound"), "single tier: ELB-FW-Inbound");
    const azfw = mk(st => { st.security.arch = "azfw"; st.security.nsInbound = true; }).p;
    ok(azfw.publicLbs.length === 0 && azfw.inbound.via === "azfw" && azfw.inbound.lb === null, "Azure Firewall architecture: inbound is the firewall's own DNAT, no load balancer");
    const ewIn = legacy(st => { st.security.ew = { groups: [{ kind: "vm", count: 2 }, { kind: "vm", count: 2, role: "inbound" }] }; }).p;
    ok(!ewIn.publicLbs.some(l => /EW/.test(l.name)) && tierOf(ewIn, "ew").groups[1].role === "proxy" && tierOf(ewIn, "ew").groups.every(g => !g.inMember || g.role === "proxy") && !ewIn.hasErrors,
       "East-West has no Internet side: an inbound group there is only a group outside the chain");
    const outOnly = (st) => { st.security.ns.groups[0].role = "chain"; };
    const none = mk(outOnly), online = mk(st => { outOnly(st); st.spokes[0].type = "online"; });
    ok(/\| Internet inbound \| through the Azure Firewall public IP \(DNAT\) \|/.test(X.buildMarkdown(E6.buildPlan(E6.defaultState()), E6.defaultState(), "2026-12-10")), "markdown report, Azure Firewall: inbound through its public IP");
    ok(/\| Internet inbound \| none planned \|/.test(X.buildMarkdown(none.p, none.s, "2026-12-10")) &&
       /\| Internet inbound \| only through the Application Gateway of each Online spoke \|/.test(X.buildMarkdown(online.p, online.s, "2026-12-10")),
       "markdown report states where inbound enters when the hub takes none");
    const all = JSON.stringify(Object.assign({}, mk(st => { three(st); st.security.nsInbound = true; }).p, { state: undefined }), (k, v) => (k === "id" || k === "cfg" ? undefined : v));
    const lbe = [...new Set(all.match(/\blbe-[a-z0-9-]+/g) || [])];
    ok(lbe.join() === "lbe-ns-inbound-westeurope" && !/\bELB-|\bILB-/.test(all), "CAF naming renames the public load balancer everywhere", lbe.join());
  }

  /* ── Management VNet: a subnet only for what has a network interface ── */
  {
    const { p } = mk();
    const m = p.platformVnets.find(v => v.key === "management");
    const row = (k) => m.subnets.find(x => x.key === k);
    ok(m.cidr === "10.1.2.0/23" && row("pe").cidr === "10.1.2.0/25" && row("mon").cidr === "10.1.2.128/26" && row("jump").cidr === "10.1.3.0/26" && row("auto").cidr === "10.1.3.64/27",
       "every remaining Management subnet keeps its 6.1 reference address");
    ok(row("mgmtrsv").cidr === "10.1.2.192/26" && row("mgmtrsv").reserved && row("backup").cidr === "10.1.3.96/27" && row("backup").reserved && !row("kv") && !row("update"),
       "the former Key Vault /26 is reserved, backup servers are off by default, Update Management is gone");
    ok(!m.subnets.some(x => /KeyVault|UpdateManagement|BackupVault|AzureAutomation|key-vault|update-management/.test((x.id || "") + x.name)) &&
       row("auto").id === "Subnet-AutomationWorkers" && /hybrid runbook workers/.test(row("auto").purpose) && /Key Vault, Azure Monitor private link/.test(row("pe").purpose) && /collectors/.test(row("mon").purpose),
       "subnets are named for what runs in them: workers, collectors, private endpoints");
    ok(!p.nsgs.some(n => n.rules.some(r => /AllowBackup|AllowKeyVaultPE/.test(r.name))), "no backup or Key Vault rule in the default design");
    ok(/Subnet-AutomationWorkers|snet-automation-workers/.test(byId(p.nsgs, "NSG-Management").appliesTo) && !/Backup|Update/.test(byId(p.nsgs, "NSG-Management").appliesTo), "NSG-Management applies to the worker subnet only");
    const lz = p.landingZones.find(z => z.area === "Management");
    ok(lz.note === "Own VNet, peered to the hub only: PrivateEndpoints-Platform, Monitoring, JumpServers, AutomationWorkers", "the landing zone inventory lists exactly what is planned", lz.note);
  }
  {
    const { p } = legacy(st => { st.services.backup = true; });
    const b = p.platformVnets.find(v => v.key === "management").subnets.find(x => x.key === "backup");
    ok(b.name === "Subnet-BackupServers" && !b.reserved && b.cidr === "10.1.3.96/27" && /Subnet-AutomationWorkers, Subnet-BackupServers/.test(byId(p.nsgs, "NSG-Management").appliesTo),
       "backup servers on: their subnet is planned at its reference address");
    const rule = p.nsgs.flatMap(n => n.rules).find(r => r.name === "AllowBackupAgent");
    ok(rule && rule.src === "10.1.3.96/27" && rule.port === "135,445,5718,5719,49152-65535" && rule.dst === "ASG-DataServers",
       "data servers accept the backup agent's documented ports from that subnet", JSON.stringify(rule));
    const onlyBackup = legacy(st => { st.services.backup = true; st.services.mgmt = false; }).p;
    ok(byId(onlyBackup.nsgs, "NSG-Management").appliesTo === "Subnet-BackupServers" && !onlyBackup.hasErrors, "backup servers without automation workers still get their NSG");
  }
  {
    /* a 6.1 design: it still loads, the retired subnets are simply not planned */
    const old = E6.defaultState();
    old.security.arch = "dual"; old.azure.naming = "legacy";
    old.services = { bastion: true, dns: true, dc: true, mon: true, kv: true, jump: true, pe: true, mgmt: true, ddos: true };
    const p = E6.buildPlan(old), m = p.platformVnets.find(v => v.key === "management");
    ok(!p.hasErrors && !m.subnets.some(x => /KeyVault|UpdateManagement|BackupVault/.test(x.name)) && m.subnets.find(x => x.key === "jump").cidr === "10.1.3.0/26",
       "a 6.1 design re-plans without errors and without moving a remaining subnet");
    const auto = mk(st => { st.azure.mode = "auto"; }).p, am = auto.platformVnets.find(v => v.key === "management");
    ok(!auto.hasErrors && am.subnets.length === 4 && !am.subnets.some(x => x.reserved) && am.prefix === 23, "auto mode packs only the four live Management subnets", am.subnets.map(x => x.name).join());
    const off = mk(st => { st.platform.management = false; st.services.backup = true; }).p;
    ok(!off.platformVnets.some(v => v.key === "management") && !off.nsgs.some(n => (n.id || n.name) === "NSG-Management"), "Management VNet unticked: nothing of it is planned, backup included");
  }
}

/* ════════ scenario 15: IP Plan 6.3 ═══════════════════════════════ */
section("Scenario 15, the inbound path as a chain, management subnet per tier (IP Plan 6.3)");
{
  const mk = (mut) => { const s = E6.defaultState(); s.security.arch = "dual"; s.azure.naming = "legacy"; if (mut) mut(s); return { s, p: E6.buildPlan(s) }; };
  const byId = (list, id) => (list || []).find(x => (x.id || x.name) === id);
  const tierOf = (p, k) => p.nva.tiers.find(t => t.key === k);
  const G = (name, role) => ({ kind: "vm", count: 2, name, role });
  const errs = (p) => p.msgs.filter(m => m.level === "err").map(m => m.title);
  /* is the IP a next hop starts with inside this subnet? */
  const inNetOf = (nextHop, cidr) => { const ipStr = String(nextHop || "").split(" ")[0]; if (!/^\d+\.\d+\.\d+\.\d+$/.test(ipStr)) return false; const c = C.parseCidr(cidr), a = C.parseCidr(ipStr + "/32").base; return Math.floor(a / c.size) * c.size === c.base; };
  /* effective routes of a hub subnet: the hub itself and the peered VNets are system routes */
  const hubEff = (p, rtName) => [
    ...p.hub.prefixes.map(h => ({ prefix: h, src: "SYS", via: "vnet" })),
    ...p.platformVnets.map(v => ({ prefix: v.cidr, src: "SYS", via: "peering" })),
    ...p.pools.flatMap(x => x.allocs).map(a => ({ prefix: a.cidr, src: "SYS", via: "peering" })),
    { prefix: "0.0.0.0/0", src: "SYS", via: "internet" },
    ...udrs(byId(p.routeTables, rtName)),
  ];

  /* ── in: A → B → C → D   out: E → B → F   (B serves both) ── */
  {
    const { p, s } = mk(st => { st.security.ns = { groups: [G("D", "inbound"), G("C", "inbound"), G("E", "chain"), G("B", "both"), G("F", "chain"), G("A", "inbound")] }; });
    const ns = tierOf(p, "ns"), g = (n) => ns.groups.find(x => x.display === n);
    ok(!p.hasErrors && !p.msgs.some(m => m.level === "warn" && /faces the Internet/.test(m.title)), "the two paths build without errors", errs(p).join("; "));
    ok(["E", "B", "F"].map(n => g(n).chainIdx).join() === "1,2,3" && ["A", "B", "C", "D"].map(n => g(n).inIdx).join() === "1,2,3,4" && g("E").inIdx === null && g("A").chainIdx === null,
       "outbound hops are numbered down the list, inbound hops up it: E-B-F and A-B-C-D");
    ok(p.inbound.groups.join("→") === "A→B→C→D" && p.inbound.shared.join() === "B" && p.inbound.mode === "mixed" && ns.nIn === 4 && ns.nChain === 3,
       "the plan states the inbound path and which hop is shared", JSON.stringify(p.inbound));
    ok(p.publicLbs.length === 1 && p.publicLbs[0].pool === g("A").instances.map(i => i.ext).join(", ") && g("A").faces && g("A").hop.kind === "plb" && g("A").vip === null,
       "the public load balancer fronts inbound hop 1 only, which has no internal one");
    ok(ns.groups.filter(x => x.instances.some(i => i.ext)).map(x => x.display).sort().join() === "A,F" && g("F").egress && !g("B").extSubnet,
       "only the egress hop and inbound hop 1 have a NIC in the Internet-facing subnet");
    ok(g("B").intName === "Subnet-NS-Internal-2" && g("A").intName === "Subnet-NS-Inbound-1" && g("C").intName === "Subnet-NS-Inbound-2" && g("D").intName === "Subnet-NS-Inbound-3" &&
       [g("B").intSubnet, g("F").intSubnet, g("A").intSubnet, g("C").intSubnet, g("D").intSubnet].join() === "10.0.8.0/24,10.0.9.0/24,10.0.10.0/24,10.0.11.0/24,10.0.12.0/24",
       "inbound-only groups get their own /24 after the outbound hop subnets, numbered along the inbound path");
    ok(g("B").ilbName === "ILB-NS-B" && g("C").ilbName === "ILB-NS-C" && g("C").vip === "10.0.11.100" && g("D").vip === "10.0.12.100" && g("A").ilbName === null && g("E").vip === "10.0.3.100",
       "every hop a route points at has an internal load balancer at .100 of its subnet");

    const wl = C.intToIp(p.pools.flatMap(x => x.allocs)[0].base + 4);
    /* forward: each hop's own subnet hands workload-bound traffic to the next inbound hop */
    ok(lpm(hubEff(p, "RT-NS-Inbound-1"), wl).via === g("B").vip && lpm(hubEff(p, "RT-NS-Internal-2"), wl).via === g("C").vip &&
       lpm(hubEff(p, "RT-NS-Inbound-2"), wl).via === g("D").vip && lpm(hubEff(p, "RT-NS-Inbound-3"), wl).via === "peering",
       "inbound replay: A → B → C → D → workload, the last hop over the peering",
       ["RT-NS-Inbound-1", "RT-NS-Internal-2", "RT-NS-Inbound-2", "RT-NS-Inbound-3"].map(n => lpm(hubEff(p, n), wl).via).join());
    /* return: every hop source-NATted, so each reply is addressed to the previous hop's own NIC */
    const spokeEff = [...p.hub.prefixes.map(h => ({ prefix: h, src: "SYS", via: "peering" })), ...udrs(byId(p.routeTables, "RT-Spoke-Workloads"))];
    ok(lpm(spokeEff, g("D").instances[0].int).via === "peering" && lpm(hubEff(p, "RT-NS-Inbound-3"), g("C").instances[0].int).via === "vnet" &&
       lpm(hubEff(p, "RT-NS-Inbound-2"), g("B").instances[0].int).via === "vnet" && lpm(hubEff(p, "RT-NS-Internal-2"), g("A").instances[0].int).via === "vnet",
       "return replay: workload → D → C → B → A, each leg straight to the NIC that sent it");
    /* the outbound chain is untouched by the inbound routes that share B's table */
    ok(lpm(hubEff(p, "RT-NS-Internal"), "8.8.8.8").via === g("B").vip && lpm(hubEff(p, "RT-NS-Internal-2"), "8.8.8.8").via === g("F").vip && lpm(hubEff(p, "RT-NS-Internal-3"), "8.8.8.8").via === "internet" &&
       lpm(hubEff(p, "RT-NS-Internal"), wl).via === "peering",
       "outbound replay: E → B → F → Internet, and E still answers the workloads directly");
    ok(byId(p.routeTables, "RT-NS-Internal-2").routes.length === 1 + p.platformVnets.length + p.pools.flatMap(x => x.allocs).length && byId(p.routeTables, "RT-NS-Inbound-3").routes.length === 0,
       "B's table carries its outbound default and one exact route per VNet; the last inbound hop's table is empty");
    const f = p.msgs.find(m => /^Inbound from the Internet/.test(m.title));
    ok(f && /→ A → B → C → D → workload/.test(f.text) && /B serves both directions: on the outbound chain and on the inbound path, each in its own order/.test(f.text) && f.field === "security",
       "the finding walks the whole inbound path");
    ok(byId(p.nsgs, "NSG-NS-Internal").rules.some(r => r.name === "AllowFromChainSegments") && ["Subnet-NS-Inbound-1", "Subnet-NS-Inbound-2", "Subnet-NS-Inbound-3"].every(n => p.hub.subnets.find(x => x.name === n).nsg === "NSG-NS-Internal"),
       "the inbound subnets use the tier's internal NSG, which admits hop-to-hop traffic");
    ok(JSON.stringify(E6.groupNames("ns", "North-South", E6.orderGroups(s.security.ns.groups.map(x => Object.assign({}, x)))).map(n => [n.chainIdx, n.inIdx])) === JSON.stringify(ns.groups.map(x => [x.chainIdx, x.inIdx])),
       "the UI numbers both paths with the engine's own rule");
    const md = X.buildMarkdown(p, s, "2026-12-10");
    ok(/\*\*North-South tier inbound\*\*: Internet → ELB-NS-Inbound → A → B → C → D → workload/.test(md) && /\| Internet inbound \| through ELB-NS-Inbound: A → B → C → D \|/.test(md),
       "markdown report states the inbound path");
    const back = E6.buildPlan(Object.assign(E6.defaultState(), JSON.parse(X.designJson(s, "x")).state));
    ok(back.inbound.groups.join() === "A,B,C,D" && !back.hasErrors, "both paths are part of the saved design");
    const caf = E6.buildPlan(Object.assign({}, s, { azure: Object.assign({}, s.azure, { naming: "caf" }) }));
    const cafNs = caf.nva.tiers.find(t => t.key === "ns");
    ok(cafNs.groups.find(x => x.display === "C").intName === "snet-ns-inbound-2" && byId(caf.routeTables, "RT-NS-Inbound-2").name === "rt-ns-inbound-2-westeurope" && byId(caf.ilbs, "ILB-NS-C").name === "lbi-ns-c-westeurope",
       "CAF names cover the inbound subnets, route tables and load balancers");
  }

  /* ── what cannot be routed is refused, with the way out ── */
  {
    const bad = mk(st => { st.security.ns = { groups: [G("D", "inbound"), G("B", "both"), G("F", "chain")] }; }).p;
    const e = bad.msgs.find(m => m.level === "err" && /B cannot pass inbound traffic on/.test(m.title));
    ok(bad.hasErrors && e && e.field === "security" && /Set D to In 1 and B to In 2\. Or set the In position of B to – to take it off the inbound path/.test(e.text),
       "the first outbound hop cannot hand inbound traffic on: blocked, with the fix named", errs(bad).join("; "));
    const fixed = mk(st => { st.security.ns = { groups: [G("B", "both"), G("D", "inbound"), G("F", "chain")] }; }).p;
    const fns = tierOf(fixed, "ns"), fg = (n) => fns.groups.find(x => x.display === n);
    ok(!fixed.hasErrors && fixed.inbound.groups.join("→") === "D→B" && fg("D").intName === "Subnet-NS-Inbound-1" &&
       lpm(hubEff(fixed, "RT-NS-Inbound-1"), "10.4.0.4").via === "10.0.3.100" && lpm(hubEff(fixed, "RT-NS-Internal"), "10.4.0.4").via === "peering",
       "moved below it, D is inbound hop 1 and B the last: D hands to B, B delivers", errs(fixed).join("; "));
    const mid = mk(st => { st.security.ns = { groups: [G("E", "chain"), G("B", "both"), G("F", "chain")] }; }).p;
    ok(!mid.hasErrors && mid.msgs.some(m => m.level === "warn" && /B faces the Internet without being the last outbound hop/.test(m.title) && m.field === "security") &&
       tierOf(mid, "ns").groups.filter(x => x.extSubnet).map(x => x.display).join() === "B,F",
       "a middle hop that receives inbound is allowed, with a warning about its return path");
    const single = mk(st => { st.security.arch = "single"; st.security.ns = { groups: [G("X", "both"), G("Y", "chain")] }; }).p;
    ok(single.hasErrors && errs(single).some(t => /X cannot take inbound/.test(t)), "single tier: only the last hop may take both directions", errs(single).join("; "));
    const singleOk = mk(st => { st.security.arch = "single"; st.security.ns = { groups: [G("X", "chain"), G("Y", "both"), G("Z", "inbound")] }; }).p;
    const st2 = tierOf(singleOk, "fw");
    ok(!singleOk.hasErrors && singleOk.inbound.groups.join("→") === "Z→Y" && singleOk.publicLbs[0].name === "ELB-FW-Inbound" && st2.groups[2].intName === "Subnet-FW-Inbound-1" &&
       lpm(hubEff(singleOk, "RT-FW-Inbound-1"), "10.4.0.4").via === st2.groups[1].vip,
       "single tier: an inbound-only group in front of the last hop", errs(singleOk).join("; "));
  }

  /* ── management subnet per tier ── */
  {
    const one = mk().p;
    ok(one.hub.subnets.find(x => x.name === "Subnet-Reserved-Hub").cidr === "10.0.6.0/24" && one.nva.tiers.map(t => t.mgmtSubnet).join() === "10.0.7.0/24,10.0.7.0/24" &&
       one.nva.tiers.flatMap(t => t.instances.map(i => i.mgmt)).join() === "10.0.7.4,10.0.7.5,10.0.7.6,10.0.7.7" && one.summary.mgmtSplit === false,
       "default: one management subnet for every NVA, addresses unchanged");
    const { p, s } = mk(st => { st.security.nvaMgmtSplit = true; });
    const sn = (n) => p.hub.subnets.find(x => x.name === n);
    ok(sn("Subnet-NVA-Management-EW").cidr === "10.0.6.0/24" && sn("Subnet-NVA-Management").cidr === "10.0.7.0/24" && !sn("Subnet-Reserved-Hub") && !p.hasErrors,
       "split: East-West management takes the reserved /24, nothing else moves");
    ok(tierOf(p, "ns").instances.map(i => i.mgmt).join() === "10.0.7.4,10.0.7.5" && tierOf(p, "ew").instances.map(i => i.mgmt).join() === "10.0.6.4,10.0.6.5" &&
       tierOf(p, "ew").mgmtName === "Subnet-NVA-Management-EW" && p.summary.mgmtSplit === true,
       "each tier's appliances are managed from their own subnet");
    const gw = byId(p.routeTables, "RT-GatewaySubnet"), mg = byId(p.routeTables, "RT-NVA-Mgmt"), nsg = byId(p.nsgs, "NSG-NVA-Mgmt");
    ok(gw.routes.filter(r => /^To-NVA-Mgmt/.test(r.name)).map(r => r.prefix).join() === "10.0.7.0/24,10.0.6.0/24" && mg.appliesTo === "Subnet-NVA-Management, Subnet-NVA-Management-EW",
       "both management subnets are routed through the inspector and share the management route table");
    ok(nsg.appliesTo === "Subnet-NVA-Management, Subnet-NVA-Management-EW" && nsg.rules.find(r => r.name === "AllowNVAMgmt").dst === "10.0.7.0/24, 10.0.6.0/24" &&
       !nsg.rules.some(r => r.action === "Allow" && /10\.0\.[67]\.0\/24/.test(r.src)) && /stay apart/.test(nsg.note),
       "the NSG admits the admin sources to both, and neither management subnet to the other");
    const onprem = "192.168.1.10";
    const gwEff = [...p.hub.prefixes.map(h => ({ prefix: h, src: "SYS", via: "vnet" })), ...udrs(gw)];
    const mgEff = [...p.hub.prefixes.map(h => ({ prefix: h, src: "SYS", via: "vnet" })), ...udrs(mg)];
    ok(lpm(gwEff, "10.0.6.4").via === p.ewHop.ip && lpm(mgEff, onprem).via === p.ewHop.ip, "on-premises admin sessions to the East-West management subnet cross the same inspector both ways");
    ok(p.msgs.some(m => m.level === "info" && /management networks are separate per tier/.test(m.title) && m.field === "security"), "a finding explains the split");
    ok(/\| Options \|[^\n]*NVA management subnet per tier/.test(X.buildMarkdown(p, s, "2026-12-10")), "markdown report lists the option");
    const singleArch = mk(st => { st.security.arch = "single"; st.security.nvaMgmtSplit = true; }).p;
    ok(singleArch.summary.mgmtSplit === false && !singleArch.hub.subnets.some(x => x.name === "Subnet-NVA-Management-EW"), "single tier: one tier, one management subnet");
    const auto = mk(st => { st.azure.mode = "auto"; st.security.nvaMgmtSplit = true; }).p;
    ok(!auto.hasErrors && auto.hub.subnets.some(x => x.name === "Subnet-NVA-Management-EW" && !x.reserved), "auto mode packs the second management subnet");
  }

  /* ── an East-West external NIC is idle, and says so ── */
  {
    const { p, s } = mk(st => { st.security.ew = { groups: [G("", "chain"), G("", "chain"), G("px", "proxy")] }; st.security.ns = { groups: [G("", "both"), G("", "chain")] }; });
    const ew = tierOf(p, "ew"), ns = tierOf(p, "ns");
    ok(ew.groups.map(g => g.extIdle).join() === "false,true,true" && ew.groups[0].extName === "Subnet-EW-Forward" && ew.groups[1].extName === "Subnet-EW-External",
       "East-West: hop 1's forward NIC works, every NIC in Subnet-EW-External is idle", ew.groups.map(g => g.extName + ":" + g.extIdle).join());
    ok(!p.routeTables.some(rt => rt.routes.some(r => inNetOf(r.nextHop, p.hub.subnets.find(x => x.name === "Subnet-EW-External").cidr))),
       "which is true to the plan: no route points into Subnet-EW-External");
    ok(ns.groups.every(g => g.extIdle === false), "North-South: an external NIC exists only where it is used, never idle");
    ok(tierOf(mk().p, "ew").groups[0].extIdle === true && tierOf(mk(st => { st.security.ewSingleArm = true; }).p, "ew").groups[0].extIdle === false,
       "default East-West group: idle external NIC; single-arm: no external NIC to mark");
    ok(/\(Subnet-EW-External, idle\)/.test(X.buildMarkdown(p, s, "2026-12-10")) && !/Subnet-EW-Forward, idle|Subnet-NS-External, idle/.test(X.buildMarkdown(p, s, "2026-12-10")),
       "markdown report marks the idle NICs and only those");
  }
}

/* ════════ scenario 16: IP Plan 6.4 ═══════════════════════════════ */
section("Scenario 16, each path has its own order (IP Plan 6.4)");
{
  const mk = (mut) => { const s = E6.defaultState(); s.security.arch = "dual"; s.azure.naming = "legacy"; if (mut) mut(s); return { s, p: E6.buildPlan(s) }; };
  const byId = (list, id) => (list || []).find(x => (x.id || x.name) === id);
  const tierOf = (p, k) => p.nva.tiers.find(t => t.key === k);
  const G = (name, role, inPos) => Object.assign({ kind: "vm", count: 2, name, role }, inPos ? { inPos } : {});
  const errs = (p) => p.msgs.filter(m => m.level === "err").map(m => m.title);
  const hubEff = (p, rtName) => [
    ...p.hub.prefixes.map(h => ({ prefix: h, src: "SYS", via: "vnet" })),
    ...p.platformVnets.map(v => ({ prefix: v.cidr, src: "SYS", via: "peering" })),
    ...p.pools.flatMap(x => x.allocs).map(a => ({ prefix: a.cidr, src: "SYS", via: "peering" })),
    { prefix: "0.0.0.0/0", src: "SYS", via: "internet" },
    ...udrs(byId(p.routeTables, rtName)),
  ];
  const wl = "10.4.0.4";

  /* ── inbound hops read in the order they are numbered, whatever the outbound order is ── */
  {
    const { p } = mk(st => { st.security.ns = { groups: [G("out", "chain"), G("N1", "inbound", 1), G("N2", "inbound", 2), G("N3", "inbound", 3), G("N4", "inbound", 4)] }; });
    const ns = tierOf(p, "ns");
    ok(!p.hasErrors && ns.groups.map(g => g.display + ":" + (g.chainIdx || "-") + "/" + (g.inIdx || "-")).join() === "out:1/-,N1:-/1,N2:-/2,N3:-/3,N4:-/4" && p.inbound.groups.join("→") === "N1→N2→N3→N4",
       "inbound N1→N2→N3→N4: hop 1 is the first one listed, not the last", ns.groups.map(g => g.display + ":" + g.inIdx).join());
    ok(ns.groups.slice(1).map(g => g.intName).join() === "Subnet-NS-Inbound-1,Subnet-NS-Inbound-2,Subnet-NS-Inbound-3,Subnet-NS-Inbound-4" && ns.groups[1].faces && ns.groups[1].vip === null && ns.groups[4].vip !== null,
       "their subnets are numbered along the inbound path, and hop 1 sits behind the public load balancer");
    ok(lpm(hubEff(p, "RT-NS-Inbound-1"), wl).via === ns.groups[2].vip && lpm(hubEff(p, "RT-NS-Inbound-3"), wl).via === ns.groups[4].vip && lpm(hubEff(p, "RT-NS-Inbound-4"), wl).via === "peering",
       "inbound replay follows that order to the workload");
    const noOut = mk(st => { st.security.ns = { groups: [G("N1", "inbound", 1), G("N2", "inbound", 2)] }; }).p;
    ok(noOut.hasErrors && errs(noOut).includes("North-South tier has no outbound hop") && noOut.msgs.find(m => /has no outbound hop/.test(m.title)).field === "security",
       "a tier with inbound hops only is refused: workloads would have no way out", errs(noOut).join("; "));
  }

  /* ── two shared layers: crossed inner-then-outer going out, outer-then-inner coming in ── */
  {
    const { p } = mk(st => { st.security.ns = { groups: [G("inner", "both", 2), G("outer", "both", 1)] }; });
    const ns = tierOf(p, "ns"), inner = ns.groups[0], outer = ns.groups[1];
    ok(!p.hasErrors && [inner.chainIdx, inner.inIdx, outer.chainIdx, outer.inIdx].join() === "1,2,2,1" && p.inbound.groups.join("→") === "outer→inner" && p.inbound.mode === "shared",
       "layers: outbound inner→outer, inbound outer→inner", errs(p).join("; "));
    ok(outer.egress && outer.faces && outer.extSubnet && !inner.extSubnet && !p.msgs.some(m => m.level === "warn" && /faces the Internet/.test(m.title)),
       "the outer layer both egresses and receives inbound; the inner one has no Internet-facing NIC");
    ok(lpm(hubEff(p, "RT-NS-Internal"), "8.8.8.8").via === outer.vip && lpm(hubEff(p, "RT-NS-Internal-2"), "8.8.8.8").via === "internet" &&
       lpm(hubEff(p, "RT-NS-Internal-2"), wl).via === inner.vip && lpm(hubEff(p, "RT-NS-Internal"), wl).via === "peering",
       "replay: out inner→outer→Internet, in outer→inner→workload, each on its own routes");
  }

  /* ── same relative order on both paths is routable too ── */
  {
    const { p } = mk(st => { st.security.ns = { groups: [G("X", "chain"), G("Y", "both", 1), G("Z", "both", 2)] }; });
    const ns = tierOf(p, "ns"), y = ns.groups[1], z = ns.groups[2];
    ok(!p.hasErrors && p.inbound.groups.join("→") === "Y→Z" && [y.chainIdx, z.chainIdx].join() === "2,3" &&
       p.msgs.some(m => m.level === "warn" && /Y faces the Internet without being the last outbound hop/.test(m.title)),
       "out X→Y→Z with in Y→Z: allowed, with the warning for the middle hop that faces the Internet", errs(p).join("; "));
    const yRt = byId(p.routeTables, "RT-NS-Internal-2");
    ok(lpm(hubEff(p, "RT-NS-Internal-2"), "8.8.8.8").via === z.vip && lpm(hubEff(p, "RT-NS-Internal-2"), wl).via === z.vip && lpm(hubEff(p, "RT-NS-Internal-3"), wl).via === "peering" &&
       yRt.routes.filter(r => r.prefix === "0.0.0.0/0").length === 1,
       "Y's table sends both its outbound default and workload-bound inbound to Z; Z delivers");
  }

  /* ── a 6.3 design has no positions: its inbound path still runs up the list ── */
  {
    const old = [G("D", "inbound"), G("C", "inbound"), G("E", "chain"), G("B", "both"), G("F", "chain"), G("A", "inbound")];
    const { p, s } = mk(st => { st.security.ns = { groups: old }; });
    const ns = tierOf(p, "ns");
    ok(!p.hasErrors && p.inbound.groups.join("→") === "A→B→C→D" && ns.groups.filter(g => g.chainIdx).map(g => g.display).join("→") === "E→B→F",
       "6.3 design: the same two paths as before");
    ok(ns.groups.map(g => g.display).join() === "E,B,F,A,C,D", "groups are listed outbound hops first, then inbound-only groups in inbound order", ns.groups.map(g => g.display).join());
    const again = E6.buildPlan(Object.assign(E6.defaultState(), JSON.parse(X.designJson(s, "x")).state));
    ok(again.inbound.groups.join() === p.inbound.groups.join() && JSON.stringify(again.routeTables) === JSON.stringify(p.routeTables), "saving and reopening it changes nothing");
  }

  /* ── a refused order says which positions to set, and setting them is enough ── */
  {
    const V = (role, inPos) => Object.assign({ kind: "vmss", min: 2, max: 4, name: "", role }, inPos ? { inPos } : {});
    const bad = mk(st => { st.security.ns = { groups: [V("both", 1), V("chain"), V("both", 2)] }; }).p;
    const e = bad.msgs.find(m => m.level === "err" && /cannot pass inbound traffic on/.test(m.title));
    ok(bad.hasErrors && e && /In positions count from the Internet, so this inbound path enters at North-South hop 1, which hands it to North-South hop 3\./.test(e.text) &&
       /Set North-South hop 3 to In 1 and North-South hop 1 to In 2\./.test(e.text) && e.field === "security",
       "inner layer given In 1: refused, with the reason and the two positions to set", e && e.text.slice(-170));
    ok(bad.msgs.filter(m => m.level === "err").length === 1 && !bad.msgs.some(m => m.level === "warn" && /faces the Internet/.test(m.title)),
       "one finding for one mistake: no extra warning about the same hop");
    const good = mk(st => { st.security.ns = { groups: [V("both", 2), V("chain"), V("both", 1)] }; }).p;
    ok(!good.hasErrors && good.inbound.groups.join("→") === "North-South hop 3→North-South hop 1" && !good.msgs.some(m => m.level === "warn" && /tier:/.test(m.title)) &&
       tierOf(good, "ns").groups.filter(g => g.extSubnet).map(g => g.display).join() === "North-South hop 3",
       "setting exactly those positions gives a valid design, without warnings, with one Internet-facing hop");
    const three = mk(st => { st.security.ns = { groups: [V("both", 1), V("both", 2), V("both", 3)] }; }).p;
    const e3 = three.msgs.find(m => m.level === "err" && /cannot pass inbound traffic on/.test(m.title));
    ok(e3 && /Set North-South hop 2 to In 1, North-South hop 3 to In 2 and North-South hop 1 to In 3\./.test(e3.text), "three hops in the wrong order: all three positions are named", e3 && e3.text.slice(-200));
    const single = mk(st => { st.security.arch = "single"; st.security.ns = { groups: [G("X", "both"), G("Y", "chain")] }; }).p;
    const es = single.msgs.find(m => m.level === "err" && /X cannot take inbound/.test(m.title));
    ok(es && /Set the In position of X to –\. For inbound through this tier, put Y, the last hop, on the inbound path/.test(es.text), "single tier: the error names the hop that can take inbound instead", es && es.text.slice(-200));
  }

  /* ── orderGroups: the one rule the engine and the UI share ── */
  {
    const gs = [{ role: "inbound", name: "c", inPos: 9 }, { role: "proxy", name: "p", inPos: 3 }, { role: "chain", name: "a" }, { role: "both", name: "b", inPos: 5 }, { role: "inbound", name: "d" }];
    const out = E6.orderGroups(gs);
    ok(out.map(g => g.name).join() === "a,b,c,d,p" && out.map(g => g.inPos || "-").join() === "-,1,2,3,-",
       "outbound hops, then inbound-only groups by position, then proxies; positions renumbered from 1; a group off the inbound path has none", out.map(g => g.name + ":" + (g.inPos || "-")).join());
    ok(JSON.stringify(E6.orderGroups(out).map(g => [g.name, g.inPos])) === JSON.stringify(out.map(g => [g.name, g.inPos])), "applying it again changes nothing");
    const names = E6.groupNames("ns", "North-South", out);
    ok(names.map(n => n.inIdx || "-").join() === "-,1,2,3,-" && names.map(n => n.chainIdx || "-").join() === "1,2,-,-,-", "groupNames numbers both paths from it");
    const unnamed = E6.groupNames("ns", "North-South", E6.orderGroups([{ role: "chain" }, { role: "inbound", inPos: 2 }, { role: "inbound", inPos: 1 }]));
    ok(unnamed.map(n => n.display).join() === "North-South,North-South inbound 1,North-South inbound 2" && unnamed.map(n => n.group).join() === "ns,ns-inbound,ns-inbound2",
       "unnamed inbound groups are numbered along the inbound path", unnamed.map(n => n.display + "=" + n.group).join());
  }
}

/* ════════ scenario 17: packets through the NSGs ═══════════════════
   The route simulation above proves WHERE a packet goes. This walk proves it is LET IN
   there. A packet routed to an inspector keeps its own addresses: the next hop of a
   route is not its destination. So at every hop the subnet's NSG is asked about the
   real source and the real destination, in priority order, the way Azure evaluates it.
   The walk follows the chain hop by hop (each hop's own route table, source-NAT where
   the design says so) and ends at the destination subnet's NSG when that has one.     */
section("Scenario 17, flow walk: the NSG at every hop admits what the route table sends it (IP Plan 6.5)");
{
  const ipIn = (ip, cidr) => { const c = C.parseCidr(cidr), a = C.ipToInt(ip); return c.ok && a !== null && a >= c.base && a < c.base + c.size; };
  const isCidr = (s) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(s);
  /* Any, or a list of ranges. A service tag or an ASG never covers a routed address here */
  const covers = (field, ip) => /^(Any|\*)$/.test(field) || String(field).split(",").map(s => s.trim()).some(c => isCidr(c) && ipIn(ip, c));
  const portOk = (spec, port) => /^(Any|\*)$/.test(spec) || String(spec).split(",").some(x => {
    const [a, b] = x.trim().split("-").map(Number); return b ? port >= a && port <= b : port === a; });
  const verdict = (nsgObj, src, dst, port) => nsgObj.rules.filter(r => r.dir === "Inbound").sort((a, b) => a.prio - b.prio)
    .find(r => covers(r.src, src) && covers(r.dst, dst) && portOk(r.port, port)) || null;
  const at = (cidr, off) => C.intToIp(C.parseCidr(cidr).base + off);

  function walk(p, rtName, src, dst, port) {
    const subs = [...p.hub.subnets, ...p.platformVnets.flatMap(v => v.subnets)];
    const nsgOn = (s) => s && p.nsgs.find(n => n.name === String(s.nsg).replace(/ \(required\)$/, ""));
    const spokeCidrs = p.pools.flatMap(q => q.allocs).map(a => a.cidr);
    const peCidrs = subs.filter(s => /PrivateEndpoints/.test(s.name) && !s.reserved).map(s => s.cidr);
    const steps = [];
    let table = p.routeTables.find(r => r.name === rtName), seen = src;
    if (!table) return { ok: false, steps, why: `no route table ${rtName}` };
    for (let guard = 0; table && guard < 12; guard++) {
      const hit = lpm(udrs(table), dst);
      if (!hit || !/^\d/.test(hit.via)) break;                       // delivered or egressed over system routes
      const subnet = subs.find(s => ipIn(hit.via, s.cidr));
      const n = nsgOn(subnet);
      const v = n ? verdict(n, seen, dst, port) : { action: "Allow", name: "(subnet takes no NSG)" };
      steps.push(`${subnet ? subnet.name : hit.via}: ${v ? v.name : "no rule"}`);
      if (!v || v.action !== "Allow") return { ok: false, steps, why: `${n.name} drops ${seen} → ${dst}:${port} at ${subnet.name}` };
      const tier = p.nva.tiers.find(t => t.groups.some(g => g.hop && g.hop.ip === hit.via));
      if (tier) {
        const g = tier.groups.find(x => x.hop && x.hop.ip === hit.via);
        const fwdCidr = g.extName && /Forward/.test(g.extName) ? g.extSubnet : g.intSubnet;
        /* a chained group source-NATs everything to the NIC it forwards from (Section 19.1);
           a lone East-West group only toward spokes and private-endpoint subnets (6.5)      */
        const chained = tier.nChain + (p.azfw && p.azfw.chain === tier.key ? 1 : 0) > 1;
        if (chained || tier.key === "ns" || [...spokeCidrs, ...peCidrs].some(c => ipIn(dst, c))) seen = at(fwdCidr, 4);
        table = p.routeTables.find(r => r.name === subs.find(s => s.cidr === fwdCidr).rt);
      } else if (p.azfw && p.azfw.ip === hit.via) {
        /* forced tunnelling source-NATs Internet-bound traffic to the firewall's own range. In a
           chain that carries lateral traffic the plan requires always-SNAT, so the firewall
           translates private destinations too; alone it keeps the client's address there   */
        const priv = ipIn(dst, p.masterRows[0].cidr) || p.onprem.some(o => ipIn(dst, o.cidr));
        if (p.azfw.chain === "ew" || p.azfw.chain === "fw" || (p.azfw.chain && !priv)) seen = p.azfw.ip;
        table = p.routeTables.find(r => r.name === "RT-AzureFirewallSubnet");
      } else break;
    }
    /* the destination's own NSG, where its rules name ranges (platform and hub subnets) */
    const dSub = subs.find(s => !s.reserved && ipIn(dst, s.cidr));
    const dNsg = nsgOn(dSub);
    if (dNsg) {
      const v = verdict(dNsg, seen, dst, port);
      steps.push(`${dSub.name}: ${v ? v.name : "no rule"}`);
      if (!v || v.action !== "Allow") return { ok: false, steps, why: `${dNsg.name} drops ${seen} → ${dst}:${port} at the destination ${dSub.name}` };
    }
    return { ok: true, steps, seen };
  }

  function flows(p) {
    const allocs = p.pools.flatMap(q => q.allocs);
    const spokeA = at(allocs[0].cidr, 10), spokeB = at(allocs[1].cidr, 10), onp = at(p.onprem[0].cidr, 10), web = "8.8.8.8";
    const psub = (k) => p.platformVnets.flatMap(v => v.subnets).find(s => s.key === k && !s.reserved);
    const hsub = (k) => p.hub.subnets.find(s => s.key === k && !s.reserved);
    const dc = psub("dc") && at(psub("dc").cidr, 4), jump = psub("jump") && at(psub("jump").cidr, 4);
    const mgmt = hsub("nvam") && at(hsub("nvam").cidr, 4), mgmtEw = hsub("nvamew") && at(hsub("nvamew").cidr, 4);
    const has = (n) => p.routeTables.some(r => r.name === n);
    const f = [
      ["spoke → Internet", "RT-Spoke-Workloads", spokeA, web, 443],
      ["spoke → spoke", "RT-Spoke-Workloads", spokeA, spokeB, 443],
      ["spoke → on-premises", "RT-Spoke-Workloads", spokeA, onp, 443],
      ["on-premises → spoke", "RT-GatewaySubnet", onp, spokeA, 443],
    ];
    if (dc) f.push(["spoke → domain controller", "RT-Spoke-Workloads", spokeA, dc, 389], ["on-premises → domain controller", "RT-GatewaySubnet", onp, dc, 389],
                   ["domain controller → spoke", "RT-Platform-Identity", dc, spokeA, 443], ["domain controller → Internet", "RT-Platform-Identity", dc, web, 443],
                   ["domain controller → on-premises", "RT-Platform-Identity", dc, onp, 389]);
    if (jump) f.push(["on-premises → jump server", "RT-GatewaySubnet", onp, jump, 22]);
    if (mgmt && has("RT-NVA-Mgmt")) {
      f.push(["on-premises → NVA management", "RT-GatewaySubnet", onp, mgmt, 443], ["NVA management → on-premises", "RT-NVA-Mgmt", mgmt, onp, 443]);
      if (p.routeTables.find(r => r.name === "RT-NVA-Mgmt").routes.some(r => r.prefix === "0.0.0.0/0")) f.push(["NVA management → Internet", "RT-NVA-Mgmt", mgmt, web, 443]);
      if (jump) f.push(["jump server → NVA management", "RT-Platform-Management", jump, mgmt, 22]);
      if (mgmtEw) f.push(["on-premises → East-West NVA management", "RT-GatewaySubnet", onp, mgmtEw, 443], ["East-West NVA management → Internet", "RT-NVA-Mgmt", mgmtEw, web, 443]);
    }
    return { f, spokeA, mgmt, web };
  }

  const two = () => [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }];
  const designs = [
    ["dual tier", () => {}],
    ["single tier", s => { s.security.arch = "single"; }],
    ["Azure Firewall", s => { s.security.arch = "azfw"; }],
    ["dual, two North-South hops", s => { s.security.ns.groups = two(); }],
    ["dual, two East-West hops", s => { s.security.ew.groups = two(); }],
    ["single tier, two hops", s => { s.security.arch = "single"; s.security.ns.groups = two(); }],
    ["dual, firewall first on North-South", s => { s.security.azfwAdd = true; s.security.azfwTier = "ns"; s.security.azfwPos = 1; }],
    ["dual, firewall last on North-South", s => { s.security.azfwAdd = true; s.security.azfwTier = "ns"; s.security.azfwPos = 2; }],
    ["dual, firewall asked first on East-West (planned as hop 2)", s => { s.security.azfwAdd = true; s.security.azfwTier = "ew"; s.security.azfwPos = 1; }],
    ["dual, firewall last on East-West", s => { s.security.azfwAdd = true; s.security.azfwTier = "ew"; s.security.azfwPos = 2; }],
    ["single tier, firewall asked first (planned as hop 2)", s => { s.security.arch = "single"; s.security.azfwAdd = true; s.security.azfwPos = 1; }],
    ["single tier, firewall last", s => { s.security.arch = "single"; s.security.azfwAdd = true; s.security.azfwPos = 2; }],
    ["dual, two East-West hops, firewall between them", s => { s.security.ew.groups = two(); s.security.azfwAdd = true; s.security.azfwTier = "ew"; s.security.azfwPos = 2; }],
    ["dual, management subnet per tier", s => { s.security.nvaMgmtSplit = true; }],
    ["dual, single-arm East-West, out-of-band management", s => { s.security.ewSingleArm = true; s.security.nvaMgmtOob = true; }],
    ["dual, Auto layout", s => { s.azure.mode = "auto"; }],
    ["dual, Auto layout without headroom", s => { s.azure.mode = "auto"; s.azure.headroom = false; }],
    ["dual, Security VNet, two on-prem sites", s => { s.platform = { identity: true, management: true, security: true }; s.onprem.push({ id: 2, name: "Branch", cidr: "172.20.0.0/16" }); }],
  ];
  designs.forEach(([name, mut]) => {
    const s = E.defaultState(); mut(s);
    const p = E.buildPlan(s);
    if (!p.ok || p.hasErrors) { ok(false, `${name}: builds`, p.msgs.filter(m => m.level === "err").map(m => m.title).join("; ")); return; }
    const { f, spokeA, mgmt, web } = flows(p);
    const bad = f.map(([label, rtName, src, dst, port]) => ({ label, w: walk(p, rtName, src, dst, port) })).filter(x => !x.w.ok);
    ok(!bad.length, `${name}: ${f.length} flows are admitted at every hop and at the destination`,
       bad.map(x => `${x.label}: ${x.w.why}`).join(" | "));
    /* a chain is crossed element by element: a hop no route table reaches inspects nothing */
    [["ew", "RT-Spoke-Workloads", spokeA, at(p.pools.flatMap(q => q.allocs)[1].cidr, 10)], ["ns", "RT-Spoke-Workloads", spokeA, web], ["fw", "RT-Spoke-Workloads", spokeA, web]].forEach(([key, rtName, src, dst]) => {
      const tier = p.nva.tiers.find(t => t.key === key);
      if (!tier) return;
      const want = tier.nChain + (p.azfw && p.azfw.chain === key ? 1 : 0);
      const got = walk(p, rtName, src, dst, 443).steps.length;
      if (want > 1) ok(got === want, `${name}: ${dst === web ? "Internet-bound" : "lateral"} traffic crosses all ${want} elements of the ${tier.label} chain`, `crossed ${got}`);
    });
    /* and the same NSGs still refuse what no route sends there */
    const nsgOfSub = (key) => { const sub = p.hub.subnets.find(x => x.key === key && !x.reserved); return sub && p.nsgs.find(n => n.name === sub.nsg); };
    const insp = nsgOfSub("ewint") || nsgOfSub("nsint");
    const refused = (n, src, dst, port) => { const v = verdict(n, src, dst, port); return !v || v.action !== "Allow"; };
    if (insp) ok(refused(insp, web, spokeA, 443), `${name}: an Internet source is not admitted to ${insp.name}`);
    const mg = nsgOfSub("nvam");
    if (mg && mgmt) ok(refused(mg, spokeA, mgmt, 22), `${name}: a spoke is not admitted to the NVA management subnet`);
  });
}

/* ════════ scenario 18: the guards of IP Plan 6.5 ══════════════════ */
section("Scenario 18, firewall guards, post-SNAT sources and the forward subnet (IP Plan 6.5)");
{
  const mk = (mut) => { const s = E.defaultState(); if (mut) mut(s); return E.buildPlan(s); };      // dual tier, descriptive names
  const has = (p, lv, re) => p.msgs.some(m => m.level === lv && re.test(m.title));
  const nsgN = (p, n) => p.nsgs.find(x => x.name === n);
  const hubSub = (p, n) => p.hub.subnets.find(x => x.name === n);

  /* private endpoints behind Azure Firewall */
  const fw = E6.buildPlan(pre31(E6.defaultState())), fwDefault = (() => { const s = E6.defaultState(); s.azure.naming = "legacy"; return E6.buildPlan(s); })();
  ok(has(fwDefault, "warn", /Private endpoints behind Azure Firewall need SNAT or application rules/) && !has(fwDefault, "info", /east-west SNAT/) && !has(fw, "warn", /Private endpoints behind Azure Firewall/),
     "Azure Firewall with private-endpoint subnets: a warning names the SNAT requirement; an NVA design does not get it");
  ok(/application rules or with SNAT forced/.test(nsgN(fwDefault, "NSG-PrivateEndpoints-Platform").note) && nsgN(fwDefault, "NSG-PrivateEndpoints-Platform").rules.find(r => r.prio === 100).src === "10.0.0.128/26",
     "its private-endpoint NSG says when rule 100 (AzureFirewallSubnet) matches");

  /* a default route on AzureFirewallSubnet needs the management subnet */
  const forced = mk(s => { s.security.azfwAdd = true; s.security.azfwTier = "ns"; s.security.azfwPos = 1; s.security.azfwMgmt = false; });
  ok(!hubSub(forced, "AzureFirewallManagementSubnet").reserved && has(forced, "info", /AzureFirewallManagementSubnet is planned/) &&
     forced.routeTables.find(r => r.name === "RT-AzureFirewallSubnet").routes.some(r => r.prefix === "0.0.0.0/0"),
     "firewall first on North-South, management subnet unticked: it is planned anyway, with the reason");
  const two18 = () => [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }];
  const lateral = mk(s => { s.security.ew.groups = two18(); s.security.azfwAdd = true; s.security.azfwTier = "ew"; s.security.azfwPos = 2; s.security.azfwMgmt = false; });
  ok(hubSub(lateral, "AzureFirewallManagementSubnet").reserved && !has(lateral, "info", /AzureFirewallManagementSubnet is planned/) &&
     !lateral.routeTables.find(r => r.name === "RT-AzureFirewallSubnet").routes.some(r => r.prefix === "0.0.0.0/0"),
     "firewall between two East-West hops: no default route on its subnet, so the tick box decides");
  const ticked = mk(s => { s.security.azfwAdd = true; s.security.azfwTier = "ns"; s.security.azfwPos = 1; });
  ok(!has(ticked, "info", /AzureFirewallManagementSubnet is planned/), "no finding when the management subnet was selected anyway");

  /* a firewall behind a single group: hop 1 needs its forward subnet to reach it */
  const fwLast = mk(s => { s.security.azfwAdd = true; s.security.azfwTier = "ew"; s.security.azfwPos = 2; });
  const fwd = fwLast.routeTables.find(r => r.name === "RT-EW-Forward");
  ok(hubSub(fwLast, "Subnet-EW-Forward").cidr === "10.0.8.0/24" && fwd && fwd.routes.every(r => r.nextHop.startsWith("10.0.0.132")) && hubSub(fwLast, "Subnet-EW-Internal").cidr === "10.0.5.0/24",
     "one East-West group, firewall after it: Subnet-EW-Forward is planned after the anchors and steers to the firewall");
  ok(nsgN(fwLast, "NSG-Spoke-PE").rules.find(r => r.prio === 100).src === "10.0.0.128/26" && nsgN(fwLast, "NSG-Spoke-Web").rules[0].src.includes("10.0.0.128/26") &&
     nsgN(fwLast, "NSG-JumpServers").rules.some(r => r.name === "AllowAdminViaInspection" && r.src === "10.0.0.128/26"),
     "the firewall closes the lateral chain and always source-NATs: workloads, private endpoints and jump servers see AzureFirewallSubnet");
  ok(has(fwLast, "warn", /Azure Firewall in this chain must always source-NAT/) && has(single18(), "warn", /must always source-NAT/) &&
     !has(mk(s => { s.security.azfwAdd = true; s.security.azfwTier = "ns"; s.security.azfwPos = 2; }), "warn", /must always source-NAT/) && !has(fw, "warn", /must always source-NAT/),
     "a firewall in a chain that carries lateral traffic gets the always-SNAT warning; a North-South chain and a firewall-only design do not");
  /* Azure Firewall drops a flow whose reply goes around it. As hop 1 of a lateral chain its own
     route table would send the reply for a workload on to the next hop                       */
  const fwFirst = mk(s => { s.security.azfwAdd = true; s.security.azfwTier = "ew"; s.security.azfwPos = 1; });
  ok(fwFirst.azfw.chainPos === 2 && has(fwFirst, "warn", /Azure Firewall planned as hop 2 of the East-West chain/) && fwFirst.ewHop.ip === "10.0.5.100" &&
     !fwFirst.routeTables.some(r => r.name === "RT-AzureFirewallSubnet") && hubSub(fwFirst, "Subnet-EW-Forward"),
     "firewall asked as hop 1 of the East-West chain: planned as hop 2, with the reason; workloads enter at the NVA group");
  const fwFirstNs = mk(s => { s.security.azfwAdd = true; s.security.azfwTier = "ns"; s.security.azfwPos = 1; });
  ok(fwFirstNs.azfw.chainPos === 1 && !has(fwFirstNs, "warn", /planned as hop 2/) && fwFirstNs.nsHop.ip === "10.0.0.132",
     "the North-South chain may start with the firewall: its table carries only the default route");
  const mid = mk(s => { s.security.ew.groups = two18(); s.security.azfwAdd = true; s.security.azfwTier = "ew"; s.security.azfwPos = 2; });
  ok(mid.azfw.chainPos === 2 && !has(mid, "warn", /planned as hop 2/) && nsgN(mid, "NSG-Spoke-PE").rules.find(r => r.prio === 100).src === "10.0.8.0/24",
     "firewall between two East-West hops stays where it is; the last NVA group is what workloads see");
  function single18() { return mk(s => { s.security.arch = "single"; s.security.azfwAdd = true; s.security.azfwPos = 2; }); }
  const single = single18();
  ok(hubSub(single, "Subnet-FW-Forward") && single.routeTables.find(r => r.name === "RT-FW-Forward").routes.some(r => r.prefix === "0.0.0.0/0" && r.nextHop.startsWith("10.0.0.132")),
     "single tier, firewall after the group: Subnet-FW-Forward hands everything to the firewall");

  /* chained lateral inspectors hide the administrator behind SNAT */
  const lone = mk(), chained = mk(s => { s.security.ew.groups = [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }]; });
  ok(nsgN(lone, "NSG-JumpServers").rules.some(r => r.name === "AllowAdminFromOnPrem" && r.src === "192.168.0.0/16") && nsgN(lone, "NSG-NVA-Mgmt").rules.find(r => r.name === "AllowNVAMgmt").src === "10.1.3.0/26, 192.168.0.0/16",
     "a lone East-West group keeps the client's address toward platform subnets: jump servers and NVA management name the real sources");
  ok(nsgN(chained, "NSG-JumpServers").rules.some(r => r.name === "AllowAdminViaInspection" && r.src === "10.0.8.0/24") && !nsgN(chained, "NSG-JumpServers").rules.some(r => r.name === "AllowAdminFromOnPrem") &&
     nsgN(chained, "NSG-NVA-Mgmt").rules.find(r => r.name === "AllowNVAMgmt").src === "10.0.8.0/24" && /every hop source-NATs/.test(nsgN(chained, "NSG-JumpServers").note),
     "two East-West hops: both NSGs admit the last hop's range instead, and say why");

  /* the inspector subnets: sources scoped, destination open */
  const transit = (n) => n.rules.filter(r => /^AllowFrom(Spokes|SharedServices|Platform|OnPrem|NvaMgmt|ChainSegments|AzureFirewall|EW)$/.test(r.name));
  ["NSG-NS-Internal", "NSG-EW-Internal"].forEach(n => ok(transit(nsgN(lone, n)).length >= 3 && transit(nsgN(lone, n)).every(r => r.dst === "Any" && r.src !== "Any"), `${n}: every transit rule names a source and leaves the destination open`));
  ok(nsgN(lone, "NSG-EW-Internal").rules.some(r => r.name === "AllowFromOnPrem" && r.src === "192.168.0.0/16") && !nsgN(lone, "NSG-NS-Internal").rules.some(r => r.name === "AllowFromOnPrem"),
     "on-premises is admitted to the East-West inspector, not to the North-South one");
  ok(nsgN(lone, "NSG-NS-Internal").rules.some(r => r.name === "AllowFromNvaMgmt" && r.src === "10.0.7.0/24") && !nsgN(mk(s => { s.security.nvaMgmtOob = true; }), "NSG-NS-Internal").rules.some(r => r.name === "AllowFromNvaMgmt"),
     "NVA management egress is admitted to the North-South tier, unless it is out-of-band");
  ok(mk(s => { s.onprem = []; }).nsgs.every(n => n.rules.every(r => r.name !== "AllowFromOnPrem")), "no on-prem network: no on-prem rule");
  ok(E6.defaultState().azure.rev === "6.5", "a new design carries the revision it was planned with");
}

/* ════════ scenario 19: what the design sweep found ════════════════ */
section("Scenario 19, readiness sweep: Azure limits, vendor templates and empty designs (IP Plan 6.5)");
{
  const mk = (mut) => { const s = E.defaultState(); if (mut) mut(s); return E.buildPlan(s); };
  const has = (p, lv, re) => p.msgs.some(m => m.level === lv && re.test(m.title));
  const nsgN = (p, n) => p.nsgs.find(x => x.name === n);
  const two = () => [{ kind: "vm", count: 2 }, { kind: "vm", count: 2 }];

  /* Azure accepts NSG priorities from 100 to 4096 */
  const shapes = [mk(), mk(s => { s.security.arch = "single"; }), mk(s => { s.security.arch = "azfw"; }), mk(s => { s.security.arch = "none"; }),
                  mk(s => { s.security.ew.groups = two(); s.platform.security = true; s.spokes.push({ id: 9, name: "shop", env: "prod", size: "M", type: "online" }); })];
  ok(shapes.every(p => p.nsgs.every(n => n.rules.every(r => r.prio >= 100 && r.prio <= 4096))), "every NSG rule has a priority Azure accepts (100 to 4096)");
  ok(shapes.every(p => p.nsgs.every(n => ["Inbound", "Outbound"].every(d => { const ps = n.rules.filter(r => r.dir === d).map(r => r.prio); return new Set(ps).size === ps.length; }))),
     "no NSG repeats a priority in one direction");
  const pe = nsgN(mk(), "NSG-Spoke-PE");
  ok(pe.rules.map(r => r.prio).join(",") === "100,105,4096" && /Rule 105 carries/.test(pe.note), "the per-spoke private-endpoint NSG numbers its own-spoke rule 105 and says so");

  /* the external NSG admits a published port whether or not the vendor template turns Floating IP on */
  const ext = nsgN(mk(), "NSG-NS-External");
  ok(ext.rules.filter(r => /Inbound$/.test(r.name) && r.src === "Internet").length === 2 && ext.rules.filter(r => r.src === "Internet").every(r => r.dst === "Any") && /Floating IP/.test(ext.note),
     "published ports: source Internet, destination open, so a frontend address is admitted as well as the NIC");
  ok(nsgN(mk(s => { s.security.ns.groups = [{ kind: "vm", count: 2, role: "chain" }]; }), "NSG-NS-External").rules.length === 1, "no inbound path: the external NSG still admits nothing");

  /* a design without routed spokes has no spoke range to admit */
  const empty = mk(s => { s.azure.mode = "auto"; s.spokes = []; });
  ok(!empty.hasErrors && empty.nsgs.every(n => n.rules.every(r => String(r.src).trim() !== "" && String(r.dst).trim() !== "")) && !nsgN(empty, "NSG-EW-Internal").rules.some(r => r.name === "AllowFromSpokes"),
     "Auto layout without spokes: no rule with an empty source, and no AllowFromSpokes");
  ok(nsgN(mk(s => { s.spokes = []; }), "NSG-EW-Internal").rules.some(r => r.name === "AllowFromSpokes" && r.src === "10.4.0.0/14"), "Reference layout without spokes keeps the pool range");

  /* without inspection no route table is planned, so no subnet names one */
  const none = mk(s => { s.security.arch = "none"; });
  const noneSubs = [...none.hub.subnets, ...none.platformVnets.flatMap(v => v.subnets)].filter(x => !x.reserved);
  ok(noneSubs.every(x => !/^RT-/.test(x.rt)) && none.hub.subnets.find(x => x.name === "GatewaySubnet").rt === "None (system routes)", "no central inspection: every subnet shows None instead of a route table that is not planned");
  ok([mk(), mk(s => { s.security.arch = "azfw"; })].every(p => [...p.hub.subnets, ...p.platformVnets.flatMap(v => v.subnets)].filter(x => !x.reserved && /^RT-/.test(x.rt)).every(x => p.routeTables.some(r => r.name === x.rt))),
     "with inspection every route table a subnet names is planned");

  /* single tier closed by the firewall: the firewall faces the Internet */
  const closed = mk(s => { s.security.arch = "single"; s.security.azfwAdd = true; s.security.azfwPos = 2; });
  ok(!closed.hasErrors && closed.inbound.via === "azfw" && !closed.publicLbs.length && has(closed, "info", /serves outbound only/) &&
     closed.nva.tiers[0].groups[0].extName === "Subnet-FW-Forward" && nsgN(closed, "NSG-FW-External").rules.length === 1,
     "single tier, firewall last, group on both paths: the group serves outbound only and inbound lands on the firewall");
  const closedIn = mk(s => { s.security.arch = "single"; s.security.azfwAdd = true; s.security.azfwPos = 2; s.security.ns.groups = [{ kind: "vm", count: 2, role: "chain" }, { kind: "vm", count: 2, role: "inbound" }]; });
  ok(!closedIn.hasErrors && closedIn.inbound.via === "nva" && closedIn.publicLbs.length === 1 && !has(closedIn, "info", /serves outbound only/) &&
     closedIn.nva.tiers[0].groups.find(g => g.role === "inbound").extName === "Subnet-FW-External",
     "the same tier with a group on the inbound path only: that group faces the Internet in Subnet-FW-External");
  const state19 = E.defaultState(); state19.security.arch = "single"; state19.security.azfwAdd = true; state19.security.azfwPos = 2; state19.security.ns.groups = [{ kind: "vm", count: 2, role: "both" }];
  E.buildPlan(state19);
  ok(state19.security.ns.groups[0].role === "both", "the caller's design is not rewritten: the role stays as saved");
  /* the UI reads the same rule the plan applies, so its positions cannot drift from the plan */
  const pg = E6.planGroups(state19.security, "ns"), pgNames = E6.groupNames("fw", "Inspection", pg);
  ok(pg[0].outboundOnly === true && pg[0].role === "chain" && pgNames[0].inIdx === null && closed.nva.tiers[0].groups[0].inIdx === null, "planGroups gives the UI the same answer: the group is on the outbound chain only");
  const open19 = E.defaultState(); open19.security.arch = "single";
  ok(!E6.planGroups(open19.security, "ns").some(g => g.outboundOnly) && !E6.planGroups(Object.assign({}, state19.security, { arch: "dual" }), "ns").some(g => g.outboundOnly),
     "without a firewall closing the single tier, planGroups returns the roles as saved");

  /* Route Server without NVAs still has a job when both gateway types exist */
  const rs = mk(s => { s.security.arch = "azfw"; s.connectivity.routeServer = true; });
  const rsVpn = mk(s => { s.security.arch = "azfw"; s.connectivity.routeServer = true; s.connectivity.expressRoute = false; });
  const rsText = (p) => (p.msgs.find(m => m.title === "Route Server without NVAs") || {}).text || "";
  ok(/transit between the ExpressRoute and the VPN gateway/.test(rsText(rs)) && /has no peer/.test(rsText(rsVpn)), "Route Server without NVAs: transit between ExpressRoute and VPN is named when both gateways exist");
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
