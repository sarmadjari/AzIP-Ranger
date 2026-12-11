/* ═══════════════════════════════════════════════════════════════
   AzIP-Ranger · engine.js, turns a configuration state into a
   complete landing zone design: master allocation, hub VNet &
   subnets, spoke pools, NVA tiers (VM or VMSS), ILB VIPs / next
   hops, route tables, NSGs, peering, DNS, capacity, with CAF
   naming built from <spoke>-<env>-<region>.

   Encodes the rules of the source docs (their versions live in
   js/version.js — ipPlan / designGuide — never hardcoded here):
   • "Azure Landing Zone – IP Addressing Scheme & Network Security
     Design" (connectivity-only hub, optional platform VNets, NS/EW NVAs, ILB VIPs
     .100, T-shirt spoke catalog with two-pointer allocation, UDR &
     NSG catalogs, BGP guardrails, capacity ceilings)
   • "Azure Landing Zone Network Design Guide"
     (NVA HA pattern selection / symmetry, see docs/highly-available-nvas.md)

   Inspection architectures:
     dual, NS NVA tier + EW NVA tier (reference design)
              + optional Azure Firewall CHAINED into one tier
     single, one NVA tier inspects N-S and E-W
     azfw, Azure Firewall only · none, no central inspection
     (legacy "mixed" designs are migrated to dual + chained firewall)

   Tier deployment: { kind:"vm", count:1..8 } or { kind:"vmss",
   min, max }, VMSS is always behind the ILB (dynamic NIC IPs).

   Spokes: free-form list [{ name, env, size, type?, locked?, cidr? }],
   size S=/24, M=/22, L=/20. `type` is the CAF archetype: corp (default,
   hub-routed, no public exposure) · online (adds an Application Gateway
   subnet with its own route table and NSG) · sandbox (isolated: never
   peered, never routed, takes no address from the plan). A LOCKED spoke keeps the range in `cidr` no
   matter what else changes; unlocked spokes are packed around the
   locked ones on every build. Reference mode allocates by SIZE into the doc's
   pools (M/L → 10.4.0.0/15 two-pointer, S → 10.6/16 then 10.7/16);
   auto mode creates one right-sized pool per environment.
   ═══════════════════════════════════════════════════════════════ */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory(require("./cidr.js"), require("./version.js"));
  } else {
    root.LZ_ENGINE = factory(root.LZ_CIDR, root.LZ_VERSION);
  }
}(typeof self !== "undefined" ? self : this, function (C, V) {
  "use strict";

  const route = (name, prefix, type, nextHop) => ({ name, prefix, type, nextHop: nextHop || "-" });
  const rule = (prio, name, dir, src, dst, port, proto, action) =>
    ({ prio, name, dir, src, dst, port, proto, action });
  const DENY_IN = rule(4096, "DenyAllInbound", "Inbound", "Any", "Any", "Any", "Any", "Deny");
  const ALLOW_LB = rule(150, "AllowAzureLoadBalancer", "Inbound", "AzureLoadBalancer", "Any", "Any", "Any", "Allow");

  function nextPow2(n) { let p = 1; while (p < n) p *= 2; return p; }
  const clampI = (v, lo, hi, dflt) => {
    const n = parseInt(v, 10);
    return isNaN(n) ? dflt : Math.min(hi, Math.max(lo, n));
  };

  /** CAF-style slug: lowercase alphanumerics only */
  function slug(s, dflt) {
    const v = String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, "").slice(0, 24);
    return v || dflt;
  }

  /** what an NVA group does:
        "both"     a hop of the outbound chain AND of the inbound path (the load-balancer
                   sandwich: public load balancer in front, internal one behind)
        "chain"    a hop of the tier's chain only: outbound for North-South, inspection for East-West
        "inbound"  a hop of the inbound path only
        "proxy"    outside both, addressed directly by its clients, never by a route
      East-West has no Internet side: "both" means "chain" there, and an inbound group is a
      group outside the chain. Older designs carry only `standalone`.                      */
  const ROLES = ["chain", "both", "inbound", "proxy"];
  function roleOf(cfg, key) {
    const r = cfg && ROLES.includes(cfg.role) ? cfg.role : cfg && cfg.standalone ? "proxy" : "chain";
    if (key === "ew") return r === "both" ? "chain" : r === "inbound" ? "proxy" : r;
    return r;
  }
  const isOutRole = (r) => r === "chain" || r === "both";
  const isInRole = (r) => r === "inbound" || r === "both";

  /** the two paths of a tier, each with an order of its own.
      Outbound: the groups in the chain, in list order, hop 1 on the workload side.
      Inbound:  the groups on the inbound path, ordered by `inPos`, hop 1 on the Internet side.
      A group on both paths can stand anywhere on each: two firewall layers are crossed
      inner-then-outer going out and outer-then-inner coming in, and that is just two orders.
      Returns the groups in display order (outbound hops, then inbound-only groups along the
      inbound path, then proxies) with `inPos` renumbered 1..n.
      A design saved with revision 6.3 has no `inPos`: there the inbound path ran up the list,
      so the last inbound group in the list was inbound hop 1.                              */
  function orderGroups(groups) {
    const list = (groups || []).filter(Boolean);
    const roleIn = (g) => isInRole(ROLES.includes(g.role) ? g.role : "chain");
    const roleOut = (g) => isOutRole(ROLES.includes(g.role) ? g.role : g.standalone ? "proxy" : "chain");
    const ins = list.filter(roleIn);
    const pos = (g) => (Number.isFinite(+g.inPos) && +g.inPos > 0 ? +g.inPos : null);
    const seq = ins.some(g => pos(g) !== null)
      ? ins.map((g, i) => ({ g, i })).sort((a, b) => (pos(a.g) === null ? 1e9 : pos(a.g)) - (pos(b.g) === null ? 1e9 : pos(b.g)) || a.i - b.i).map(o => o.g)
      : ins.slice().reverse();
    seq.forEach((g, i) => { g.inPos = i + 1; });
    list.forEach(g => { if (!roleIn(g)) delete g.inPos; });
    return [...list.filter(roleOut), ...seq.filter(g => !roleOut(g)), ...list.filter(g => !roleOut(g) && !roleIn(g))];
  }

  /** names and positions of a tier's groups, shared by the engine and the UI. Outbound hops
      are numbered in list order; inbound hops by `inPos` (see orderGroups). An unnamed group
      is named after its job (hop 2, inbound, proxy), so a name never depends on groups that
      do something else.                                                                    */
  function groupNames(key, label, groups) {
    const seen = {};
    const list = (groups || []).map(cfg => ({ cfg: cfg || {}, role: roleOf(cfg, key) }));
    const nChain = list.filter(x => isOutRole(x.role)).length;
    const ins = list.filter(x => isInRole(x.role));
    const nIn = ins.length;
    /* inbound order: by inPos when the design carries it, else up the list (revision 6.3) */
    const pos = (x) => (Number.isFinite(+x.cfg.inPos) && +x.cfg.inPos > 0 ? +x.cfg.inPos : null);
    const inSeq = ins.some(x => pos(x) !== null)
      ? ins.map((x, i) => ({ x, i })).sort((a, b) => (pos(a.x) === null ? 1e9 : pos(a.x)) - (pos(b.x) === null ? 1e9 : pos(b.x)) || a.i - b.i).map(o => o.x)
      : ins.slice().reverse();
    inSeq.forEach((x, i) => { x.inIdx = i + 1; });
    inSeq.filter(x => x.role === "inbound").forEach((x, i) => { x.inOnlyRank = i + 1; });   // along the inbound path
    const typedOf = (cfg) => typeof cfg.name === "string" ? cfg.name.trim() : "";
    /* unnamed inbound and proxy groups are numbered only when there are several of them */
    const unIn = inSeq.filter(x => x.role === "inbound" && !typedOf(x.cfg));
    unIn.forEach((x, i) => { x.io = i + 1; });
    const nUnIn = unIn.length, nUnPx = list.filter(x => x.role === "proxy" && !typedOf(x.cfg)).length;
    let chained = 0, unPx = 0;
    return list.map((x) => {
      const { cfg, role } = x;
      const typed = typedOf(cfg);
      const chainIdx = isOutRole(role) ? ++chained : null;
      const inIdx = isInRole(role) ? x.inIdx : null;
      const io = x.io || 0, px = role === "proxy" && !typed ? ++unPx : 0;
      const dflt = role === "inbound" ? `${key}-inbound${io > 1 ? io : ""}` : role === "proxy" ? `${key}-proxy${px > 1 ? px : ""}`
        : chainIdx === 1 ? key : `${key}-hop${chainIdx}`;
      let group = slug(cfg.name, dflt);
      seen[group] = (seen[group] || 0) + 1;
      if (seen[group] > 1) group = `${group}${seen[group]}`;
      const display = typed || (role === "inbound" ? `${label} inbound${nUnIn > 1 ? " " + io : ""}`
        : role === "proxy" ? `${label} proxy${nUnPx > 1 ? " " + px : ""}`
        : nChain > 1 ? `${label} hop ${chainIdx}` : label);
      return { group, display, role, chainIdx, nChain, inIdx, nIn, inOnlyRank: x.inOnlyRank || 0 };
    });
  }

  /** the groups of a tier as the plan uses them, for the one case where the plan departs from
      the saved roles: an Azure Firewall that closes the single tier faces the Internet, so a
      group of the outbound chain serves outbound only there (IP Plan 20). Returns copies with
      `outboundOnly` set on such a group; the saved design keeps its roles.                  */
  function planGroups(security, key) {
    const sec = security || {};
    const groups = ((sec[key] && sec[key].groups) || []).filter(Boolean).map(g => Object.assign({}, g));
    if (key !== "ns" || sec.arch !== "single" || !sec.azfwAdd) return groups;
    const outs = groups.filter(g => isOutRole(roleOf(g, "fw"))).length;
    const first = outs ? 2 : 1;
    if (clampI(sec.azfwPos, first, outs + 1, first) !== outs + 1) return groups;
    groups.forEach(g => { if (roleOf(g, "fw") === "both") { g.role = "chain"; g.outboundOnly = true; delete g.inPos; } });
    return groups;
  }

  /* spoke sizes, overridable via config.js (AZIP_CONFIG.spokeSizes) */
  const CFG = (typeof self !== "undefined" && self.AZIP_CONFIG) ||
              (typeof globalThis !== "undefined" && globalThis.AZIP_CONFIG) || null;
  const SIZE = {};
  ((CFG && Array.isArray(CFG.spokeSizes) && CFG.spokeSizes.length ? CFG.spokeSizes : [
    { value: "S", prefix: 24 }, { value: "M", prefix: 22 }, { value: "L", prefix: 20 },
  ])).forEach(s => {
    const pfx = clampI(s.prefix, 16, 28, 24);
    const friendly = s.value === "S" ? "Small" : s.value === "M" ? "Medium" : s.value === "L" ? "Large" : String(s.value);
    SIZE[s.value] = {
      prefix: pfx, bytes: Math.pow(2, 32 - pfx),
      label: `${friendly} /${pfx}`,
      template: pfx === 22 ? "std22" : pfx === 24 ? "std24" : "large20",
    };
  });
  const VM_MAX = CFG && Array.isArray(CFG.nvaVmCounts) && CFG.nvaVmCounts.length
    ? Math.max(...CFG.nvaVmCounts.map(n => clampI(n, 1, 8, 3))) : 3;

  function normGroup(cfg) {
    const o = Object.assign({ kind: "vm", count: 2, min: 2, max: 4, name: "" }, cfg || {});
    o.kind = o.kind === "vmss" ? "vmss" : "vm";
    o.count = clampI(o.count, 1, VM_MAX, 2);            // beyond VM_MAX → use VMSS
    o.min = clampI(o.min, 1, 50, 2);
    o.max = Math.max(o.min, clampI(o.max, 1, 50, 4));
    o.name = typeof o.name === "string" ? o.name.trim() : "";
    o.names = Array.isArray(o.names) ? o.names.slice(0, VM_MAX).map(n => String(n || "").trim()) : [];
    o.role = ROLES.includes(o.role) ? o.role : (o.standalone ? "proxy" : "chain");   // older designs carry only `standalone`
    o.standalone = o.role === "inbound" || o.role === "proxy";    // not a hop of the tier's (outbound) chain
    if (Number.isFinite(+o.inPos) && +o.inPos > 0) o.inPos = +o.inPos; else delete o.inPos;
    return o;
  }

  /** a tier is an ORDERED list of NVA groups, chained by sort order.
      Accepts: { groups: [...] } · legacy single-group { kind, count… } ·
      pre-v2 { nsCount / nsMode } shapes.                              */
  function normTier(cfg, legacyCount, legacyMode) {
    if (cfg && Array.isArray(cfg.groups) && cfg.groups.length) {
      return { groups: orderGroups(cfg.groups.slice(0, 160).map(normGroup)) };  // above the 155-VIP ladder, so buildTier's precise guards always report
    }
    if (cfg) return { groups: [normGroup(cfg)] };
    const g = normGroup({});
    if (legacyMode === "single") g.count = 1;
    else if (legacyCount != null) g.count = clampI(legacyCount, 1, VM_MAX, 2);
    return { groups: [g] };
  }

  /** accepts the legacy {prodM, prodL, dev, test} shape and the new array shape */
  function normSpokes(input) {
    let arr = input;
    if (!Array.isArray(arr)) {
      const o = arr || {};
      arr = [];
      for (let i = 0; i < (o.prodM | 0); i++) arr.push({ name: `app${i + 1}`, env: "prod", size: "M" });
      for (let i = 0; i < (o.prodL | 0); i++) arr.push({ name: `big${i + 1}`, env: "prod", size: "L" });
      for (let i = 0; i < (o.dev | 0); i++) arr.push({ name: `app${i + 1}`, env: "dev", size: "S" });
      for (let i = 0; i < (o.test | 0); i++) arr.push({ name: `app${i + 1}`, env: "test", size: "S" });
    }
    return arr
      .filter(s => s && String(s.name || "").trim() !== "")   // blank rows are drafts
      .map((s, i) => ({
        id: s.id != null ? s.id : i,
        label: String(s.name).trim(),
        env: String(s.env || "prod").trim() || "prod",
        size: SIZE[s.size] ? s.size : "M",
        type: ["corp", "online", "sandbox"].includes(String(s.type || "").toLowerCase()) ? String(s.type).toLowerCase() : "corp",
        locked: !!s.locked,
        cidrIn: s.locked ? String(s.cidr || "").trim() : "",
      }));
  }

  function defaultState() {
    return {
      azure: { cidr: "10.0.0.0/12", region: "westeurope", mode: "reference", layout: "minimal", naming: "caf", reserveRegion2: true, headroom: true, rev: "6.5" },
      onprem: [
        { id: 1, name: "HQ / Datacenter", cidr: "192.168.0.0/16" },
      ],
      connectivity: { expressRoute: true, vpn: true, routeServer: false },
      security: {
        arch: "azfw",
        azfwAdd: false,
        azfwTier: "ns",
        azfwPos: 1,
        ns: { groups: [{ kind: "vm", count: 2, min: 2, max: 4, name: "", names: [], role: "both" }] },
        ew: { groups: [{ kind: "vm", count: 2, min: 2, max: 4, name: "", names: [] }] },
        azfwReserve: true,
        azfwMgmt: true,
        nvaMgmtSplit: false,     // a management subnet per tier instead of one for every NVA
      },
      /* platform landing zone (CAF): Connectivity is the hub and always planned. The other
         platform subscriptions get a VNet only when ticked. Identity and Management are on,
         Security is off: Sentinel and Defender for Cloud need no address space.          */
      platform: { identity: true, management: true, security: false },
      services: {
        bastion: true, dns: true, dc: true, mon: true,
        jump: true, pe: true, mgmt: true, backup: false, ddos: true,
      },
      spokes: [
        { id: 1, name: "crm", env: "prod", size: "M" },
        { id: 2, name: "erp", env: "prod", size: "M" },
        { id: 3, name: "analytics", env: "prod", size: "L" },
        { id: 4, name: "crm", env: "dev", size: "S" },
        { id: 5, name: "crm", env: "test", size: "S" },
      ],
    };
  }

  /* ═══════════════════════ buildPlan ═════════════════════════ */

  function buildPlan(state) {
    const msgs = [];
    /* optional `field` names the input a finding is about, so a UI can
       jump to it ("onprem:<row index>", otherwise derived from the title) */
    const err  = (title, text, field) => msgs.push({ level: "err",  title, text, field });
    const warn = (title, text, field) => msgs.push({ level: "warn", title, text, field });
    const info = (title, text, field) => msgs.push({ level: "info", title, text, field });

    const plan = { ok: true, msgs, state };

    /* ── 1 · master supernet + region ────────────────────────── */
    const region = slug(state.azure.region, "westeurope");
    plan.region = region;

    const master = C.parseCidr(state.azure.cidr);
    if (!master.ok) {
      err("Azure supernet invalid", master.error);
      plan.ok = false;
      return plan;
    }
    if (!master.exact) {
      info("Supernet normalized",
        `${state.azure.cidr.trim()} is not aligned for /${master.prefix}, using ${master.normalized}.`);
    }
    const fb = C.forbiddenHit(master.base, master.prefix);
    if (fb) { err("Forbidden range", `Azure supernet overlaps ${fb}, never usable in a private design (Section 2.2).`); plan.ok = false; return plan; }
    if (!C.isRfc1918(master.base, master.prefix)) {
      const odd = C.discouragedHit(master.base, master.prefix);
      if (C.isRfc6598(master.base, master.prefix)) {
        info("RFC 6598 shared address space",
          "100.64.0.0/10 is treated as private address space in Azure, but CAF recommends RFC 1918 (10/8, 172.16/12, 192.168/16) first. Use it only when RFC 1918 space is exhausted or already in use on-premises (Section 2.2).");
      } else if (odd) {
        warn("IETF-reserved supernet",
          `Azure supernet overlaps ${odd}. Azure does not list it as prohibited, but the Virtual Network FAQ warns that non-RFC 1918 reserved ranges "might work but have undesirable side effects". Use RFC 1918 space (Section 2.2).`);
      } else {
        warn("Non-RFC 1918 supernet",
          "CAF requires RFC 1918 space (10/8, 172.16/12, 192.168/16) unless your organization owns this public range (Section 2.2).");
      }
    }
    if (master.prefix > 22) {
      err("Supernet too small", `/${master.prefix} leaves no room for a hub plus spokes. Use /22 or larger (the v${V.ipPlan} reference uses /12).`);
      plan.ok = false; return plan;
    }

    /* ── 2 · on-prem networks ────────────────────────────────── */
    const onprem = [];
    (state.onprem || []).forEach((o, i) => {
      const name = (o.name || "").trim() || `Site ${i + 1}`;
      if (!(o.cidr || "").trim()) return;
      const p = C.parseCidr(o.cidr);
      const row = `onprem:${i}`;
      if (!p.ok) { err(`On-prem "${name}" invalid`, p.error, row); return; }
      const f = C.forbiddenHit(p.base, p.prefix);
      if (f) { err(`On-prem "${name}" forbidden`, `Overlaps ${f} (Section 2.2).`, row); return; }
      if (C.overlaps(master.base, master.prefix, p.base, p.prefix)) {
        err(`On-prem "${name}" overlaps Azure`,
          `${p.normalized} intersects the Azure supernet ${master.normalized}. CAF overlap gate fails, renumber, or NAT that site on the VPN gateway (Section 2.2).`, row);
        return;
      }
      if (!C.isRfc1918(p.base, p.prefix) && !C.isRfc6598(p.base, p.prefix)) {
        info(`On-prem "${name}" is public space`, "Acceptable only if your organization owns this range.", row);
      }
      onprem.push({ name, base: p.base, prefix: p.prefix, cidr: p.normalized });
    });
    for (let i = 0; i < onprem.length; i++) {
      for (let j = i + 1; j < onprem.length; j++) {
        if (C.overlaps(onprem[i].base, onprem[i].prefix, onprem[j].base, onprem[j].prefix)) {
          warn("On-prem sites overlap",
            `"${onprem[i].name}" (${onprem[i].cidr}) and "${onprem[j].name}" (${onprem[j].cidr}) intersect, routes will be ambiguous unless they are supernet/subnet by design.`);
        }
      }
    }
    plan.onprem = onprem;

    const conn = state.connectivity;
    const hybrid = conn.expressRoute || conn.vpn;
    if (onprem.length && !hybrid) {
      warn("On-prem defined but no gateway",
        "ExpressRoute and VPN are both disabled, on-prem prefixes are included in routes/NSGs but unreachable until a gateway exists.");
    }
    if (!onprem.length && hybrid) {
      info("Gateways without on-prem prefixes",
        "Add at least one on-prem network so To-OnPremises routes and AD/PE NSG sources can be generated.");
    }

    /* ── 3 · layout mode ─────────────────────────────────────── */
    let mode = state.azure.mode;
    if (mode === "reference" && master.prefix > 13) {
      warn("Reference layout needs ≥ /13",
        `The v${V.ipPlan} template allocates a /13 per region; your supernet is /${master.prefix}. Switched to Auto right-size.`);
      mode = "auto";
    }
    plan.mode = mode;

    /* One layout, the CAF platform landing zone: the hub VNet (Connectivity) holds
       connectivity only, and each other platform function that needs addresses,
       Identity, Management and Security, gets its own VNet peered to the hub. Each of
       those is optional. A design saved while these services were still subnets of the
       hub is re-planned here, so its platform addresses change: say so, once.        */
    const platOn = Object.assign({ identity: true, management: true, security: false }, state.platform || {});
    if (state.azure.layout !== "minimal") {
      warn("Platform services now have their own VNets",
        "This design was saved with domain controllers, monitoring, Key Vault endpoints, jump servers and management subnets inside the hub VNet. They are now planned in an Identity VNet and a Management VNet peered to the hub (CAF platform landing zone), so those subnets, the DNS resolver endpoints and the hub private endpoints have new addresses. If the earlier plan is already deployed, treat the difference as a migration (Section 3.4).",
        "services");
    }

    /* legacy "mixed" (NVA on one tier, Azure Firewall on the other) was
       retired from the UI. Map it to the nearest current shape, dual-tier
       NVA with the firewall chained into the tier it used to own, so old
       design files behave identically in the browser, the CLI and tests.
       Works on a copy: the caller's state object is never mutated.       */
    const sec = Object.assign({}, state.security);
    if (sec.arch === "mixed") {
      sec.arch = "dual";
      sec.azfwAdd = true;
      sec.azfwTier = sec.mixedNvaRole === "ns" ? "ew" : "ns";
      info("Legacy \"mixed\" architecture migrated",
        `This design used the retired "mixed" option. It is planned as dual-tier NVA with Azure Firewall chained into the ${sec.azfwTier === "ew" ? "East-West" : "North-South"} tier (Section 20). Re-save the design to keep the new shape.`);
    }
    /* effective services: what lives in a platform VNet is planned only when that VNet is ticked */
    const svc = Object.assign({}, state.services);
    if (!platOn.identity) svc.dc = false;
    if (!platOn.management) { svc.mon = false; svc.jump = false; svc.pe = false; svc.mgmt = false; svc.backup = false; }
    const arch = ["dual", "single", "azfw", "none"].includes(sec.arch) ? sec.arch : "dual";

    /* ── 3.1 · inspection engines per traffic class ──────────── */
    let nsEngine, ewEngine;
    if (arch === "dual" || arch === "single") { nsEngine = "nva"; ewEngine = "nva"; }
    else if (arch === "azfw") { nsEngine = "azfw"; ewEngine = "azfw"; }
    else { nsEngine = "none"; ewEngine = "none"; }

    // chain: AzFW added INTO an NVA tier's chain (dual: pick the tier; single: the only tier).
    // azfwPos = 1-based slot: 1 = entry (default) … groups+1 = last (egress side)
    const chain = sec.azfwAdd && arch === "dual" ? (sec.azfwTier === "ew" ? "ew" : "ns")
                : sec.azfwAdd && arch === "single" ? "fw" : null;

    const azfwDeployed = nsEngine === "azfw" || ewEngine === "azfw" || !!chain;
    const wantNSNVA = arch === "dual" || arch === "single";
    const wantEWNVA = arch === "dual";
    const isNVA = wantNSNVA || wantEWNVA;

    /* options: every one defaults to the previous behaviour when the field is absent */
    const ewExtOn = wantEWNVA && !sec.ewSingleArm;                       // East-West external arm (carries no data-plane traffic)
    const mgmtOob = isNVA && !!sec.nvaMgmtOob;                           // NVA management egress outside the NVAs' own data plane
    const hubTight = mode === "reference" && !!state.azure.hubTight;     // declare only the hub space in use
    const naming = state.azure.naming === "caf" ? "caf" : "legacy";      // CAF abbreviations for hub and platform objects
    plan.naming = naming;

    const nsCfg = normTier(sec.ns, sec.nsCount, sec.nsMode);
    const ewCfg = normTier(sec.ew, sec.ewCount, sec.ewMode);
    const chainCfg = chain === "ew" ? ewCfg : nsCfg;
    const chainLast = chain ? chainCfg.groups.filter(g => !g.standalone).length + 1 : 0; // slots = chained groups + 1
    /* A chain that carries lateral traffic (the East-West tier, the single tier) cannot start
       with the firewall. Replies to a workload leave AzureFirewallSubnet through the same route
       table that forwards workload-bound traffic to the next hop, so they would re-enter the
       chain, and Azure Firewall drops a flow whose reply goes around it. Hop 2 is the first
       slot that works. The North-South chain has no such limit: its table carries 0.0.0.0/0 only. */
    const chainLateral = chain === "ew" || chain === "fw";
    const chainMin = chainLateral && chainLast >= 2 ? 2 : 1;
    const chainPos = chain ? clampI(sec.azfwPos, chainMin, Math.max(chainLast, 1), chainMin) : 1;
    const chainMoved = chainMin === 2 && clampI(sec.azfwPos, 1, chainLast, 1) === 1;
    /* single tier closed by the firewall: the firewall is the Internet-side element, and every
       NVA hop hands workload-bound traffic on toward it. A hop of the outbound chain cannot
       also face the Internet there, so it serves outbound only and inbound lands on the firewall. */
    const outboundOnly = new Set();
    if (chain === "fw" && chainPos === chainLast) {
      nsCfg.groups.forEach(g => { if (g.role === "both") { g.role = "chain"; outboundOnly.add(g); } });
      if (outboundOnly.size) nsCfg.groups = orderGroups(nsCfg.groups);
    }
    /* a 6.2 design ticked "publish inbound" instead of giving a group that role: its
       Internet-side hop then takes both directions (unless a firewall closes the chain) */
    if (sec.nsInbound && !(chain && chain !== "ew" && chainPos === chainLast) && !nsCfg.groups.some(g => isInRole(g.role))) {
      const outs = nsCfg.groups.filter(g => g.role === "chain");
      if (outs.length) { outs[outs.length - 1].role = "both"; nsCfg.groups = orderGroups(nsCfg.groups); }
    }

    let tierLabel = {
      dual: "Dual-tier NVA (NS + EW)",
      single: "Single-tier NVA",
      azfw: "Azure Firewall Premium",
      none: "No central inspection",
    }[arch];
    if (chain === "ns" || chain === "ew") tierLabel = `Dual-tier NVA + Azure Firewall (${chain === "ns" ? "N-S egress" : "E-W"} chain)`;
    if (chain === "fw") tierLabel = "Single-tier NVA + Azure Firewall (chained)";

    /* ════════ 4 · HUB SUBNET CATALOG ════════ */
    const FW_EXT = arch === "single" ? "Subnet-FW-External" : "Subnet-NS-External";
    const FW_INT = arch === "single" ? "Subnet-FW-Internal" : "Subnet-NS-Internal";
    const NS_PFX = arch === "single" ? "Subnet-FW" : "Subnet-NS";

    /* chain model (fabric-routed cascade):
       Azure forwards by destination IP against the subnet's effective
       routes, a guest-OS next hop pointing at another VIP in the SAME
       subnet is not honored. Chained groups therefore each get their
       own internal ("In") subnet so per-subnet UDRs can steer segment
       i → i+1 (Microsoft UDR guidance: deploy an NVA in a different
       subnet than the resources routed through it). The EW/single
       tiers additionally need ONE forward subnet for group 1's egress
       NIC (its lateral forward routes would otherwise conflict with
       its return-to-client deliveries).                              */
    const nsChainN = wantNSNVA ? nsCfg.groups.filter(g => !g.standalone).length : 0;
    const ewChainN = wantEWNVA ? ewCfg.groups.filter(g => !g.standalone).length : 0;
    const fwChainN = arch === "single" ? nsChainN : 0;

    const wantGw   = hybrid;
    const wantRS   = conn.routeServer;
    const azfwSubnetActive = azfwDeployed || (isNVA && sec.azfwReserve);
    /* a firewall that hands Internet-bound traffic to the next hop carries 0.0.0.0/0 to a
       virtual appliance on its own subnet. Azure accepts that only in forced-tunnelling mode,
       which needs the management subnet: plan it then, whatever the tick box says.        */
    const azfwForced = !!chain && chain !== "ew" && chainPos < chainLast;
    const azfwMgmtOn = !!sec.azfwMgmt || azfwForced;
    const azfwMgmtActive = azfwDeployed ? azfwMgmtOn : (isNVA && sec.azfwReserve);
    const azfwPurpose = azfwDeployed
      ? (chain === "fw" ? "Azure Firewall (chained into the NVA tier)"
        : chain ? `Azure Firewall (chained into ${chain === "ns" ? "North-South egress" : "East-West"})`
        : "Azure Firewall")
      : "Azure Firewall (reserved exit ramp)";

    const cat = [];
    /* without central inspection no route table is planned, so no subnet names one */
    const NO_RT = "None (system routes)";
    const add = (key, section, name, prefix, purpose, rt, nsg, opts) =>
      cat.push(Object.assign({ key, section, name, prefix, purpose, rt: rt || "-", nsg: nsg || "-" }, opts));
    /* DNS resolver endpoints: connectivity, anchored in the gap after Bastion so the address
       never depends on chain subnets, and without a route table: every client reaches
       them over system routes and the replies come straight back.                    */
    const dnsRows = () => {
      const sec = "conn";
      const dnsRt = "None (system routes)";
      add("dnsin",  sec, "Subnet-DNS-Inbound",  28, "DNS Resolver inbound endpoint",  dnsRt, "None (delegated)", { active: svc.dns, delegation: "Microsoft.Network/dnsResolvers" });
      add("dnsout", sec, "Subnet-DNS-Outbound", 28, "DNS Resolver outbound endpoint", dnsRt, "None (delegated)", { active: svc.dns, delegation: "Microsoft.Network/dnsResolvers" });
    };
    /* identity and management services: right-sized subnets of their platform VNet,
       planned only while that VNet is ticked                                       */
    const addP = (key, vnetKey, name, prefix, purpose, nsg, active) =>
      add(key, vnetKey, name, prefix, purpose, arch === "none" ? NO_RT : `RT-Platform-${vnetKey === "identity" ? "Identity" : "Management"}`, nsg,
        { active: !!active && !!platOn[vnetKey], vnet: vnetKey });

    add("gw",      "conn", "GatewaySubnet",                  26, "VPN / ExpressRoute gateways", arch === "none" ? NO_RT : "RT-GatewaySubnet", "None (not supported)", { active: wantGw });
    add("rs",      "conn", "RouteServerSubnet",              26, "Azure Route Server",          "None (not supported)", "None (not supported)", { active: wantRS });
    add("azfw",    "conn", "AzureFirewallSubnet",            26, azfwPurpose, chain && chainPos < chainLast ? "RT-AzureFirewallSubnet" : "None", "None (not supported)", { active: azfwSubnetActive, deployed: azfwDeployed });
    add("azfwm",   "conn", "AzureFirewallManagementSubnet",  26, "Azure Firewall mgmt (forced tunneling)", "None (Azure-managed)", "None (not supported)", { active: azfwMgmtActive, deployed: azfwDeployed && azfwMgmtOn });
    add("bastion", "conn", "AzureBastionSubnet",             26, "Azure Bastion",               "None (not supported)", "NSG-Bastion (required)", { active: svc.bastion });
    dnsRows();
    add("nsext",   "conn", FW_EXT,                           24, arch === "single" ? "NVA external NICs (Internet)" : "North-South NVA external NICs", arch === "single" ? "RT-FW-External" : "RT-NS-External", arch === "single" ? "NSG-FW-External" : "NSG-NS-External", { active: wantNSNVA });
    add("nsint",   "conn", FW_INT,                           24, arch === "single" ? "NVA internal NICs (+ ILB VIP)" : "North-South NVA internal NICs", arch === "single" ? "RT-FW-Internal" : "RT-NS-Internal", arch === "single" ? "NSG-FW-Internal" : "NSG-NS-Internal", { active: wantNSNVA });
    add("ewext",   "conn", "Subnet-EW-External",             24, "East-West NVA external NICs", "RT-EW-External", "NSG-EW-External", { active: ewExtOn });
    add("ewint",   "conn", "Subnet-EW-Internal",             24, "East-West NVA internal NICs (+ ILB VIP)", "RT-EW-Internal", "NSG-EW-Internal", { active: wantEWNVA });
    /* one management subnet for every NVA, or one per tier. The East-West one takes the
       reserved /24 next to it, so no other subnet moves.                                */
    const mgmtSplit = wantEWNVA && !!sec.nvaMgmtSplit;
    if (mgmtSplit) add("nvamew", "conn", "Subnet-NVA-Management-EW", 24, "East-West NVA management interfaces", "RT-NVA-Mgmt", "NSG-NVA-Mgmt", { active: true });
    else add("rsv", "conn", "Subnet-Reserved-Hub",           24, "Reserved (future use)",       "-", "-", { active: false, refOnly: true });
    add("nvam",    "conn", "Subnet-NVA-Management",          24, mgmtSplit ? "North-South NVA management interfaces" : "NVA management interfaces", "RT-NVA-Mgmt", "NSG-NVA-Mgmt", { active: isNVA });

    /* chain-segment subnets (appended AFTER the base anchors so
       every existing CIDR is preserved; they only exist when a tier
       actually has ≥ 2 chained groups).                              */
    const nsIntName = (i) => `${NS_PFX}-Internal-${i}`;
    const nsIntNsg  = arch === "single" ? "NSG-FW-Internal" : "NSG-NS-Internal";
    for (let i = 2; i <= nsChainN; i++) {
      add(`nsint${i}`, "conn", nsIntName(i), 24,
        `${arch === "single" ? "Inspection" : "North-South"} hop ${i}, internal NICs (+ VIP .100)`,
        `RT-${nsIntName(i).replace("Subnet-", "")}`, nsIntNsg, { active: wantNSNVA });
    }
    for (let i = 2; i <= ewChainN; i++) {
      add(`ewint${i}`, "conn", `Subnet-EW-Internal-${i}`, 24,
        `East-West hop ${i}, internal NICs (+ VIP .100)`,
        `RT-EW-Internal-${i}`, "NSG-EW-Internal", { active: wantEWNVA });
    }
    /* hop 1 forwards from a subnet of its own as soon as anything follows it in the chain:
       a second group, or a chained Azure Firewall placed after it                       */
    const fwAfterHop1 = (tierKey, n) => chain === tierKey && n >= 1 && chainPos > 1;
    if (ewChainN >= 2 || fwAfterHop1("ew", ewChainN)) {
      add("ewintfwd", "conn", "Subnet-EW-Forward", 24,
        "East-West chain, hop 1 forward NICs (steer inspected traffic to hop 2)",
        "RT-EW-Forward", "NSG-EW-Internal", { active: wantEWNVA });
    }
    if (fwChainN >= 2 || fwAfterHop1("fw", fwChainN)) {
      add("nsintfwd", "conn", "Subnet-FW-Forward", 24,
        "Inspection chain, hop 1 forward NICs (steer inspected traffic to hop 2)",
        "RT-FW-Forward", "NSG-FW-Internal", { active: wantNSNVA });
    }
    /* inbound-only groups: once the inbound path has more than one hop each of them gets its
       own /24, so its route table can pass workload-bound traffic to the next inbound hop.
       Numbered along the inbound path, Internet side first.                              */
    const nsInOnlyN = wantNSNVA && nsCfg.groups.filter(g => isInRole(g.role)).length >= 2
      ? nsCfg.groups.filter(g => g.role === "inbound").length : 0;
    for (let q = 1; q <= nsInOnlyN; q++) {
      add(`nsin${q}`, "conn", `${NS_PFX}-Inbound-${q}`, 24,
        `${arch === "single" ? "Inspection" : "North-South"} inbound-only group ${q}, internal NICs`,
        `RT-${NS_PFX.replace("Subnet-", "")}-Inbound-${q}`, nsIntNsg, { active: wantNSNVA });
    }

    addP("dc", "identity", "Subnet-DomainControllers", 26, "AD Domain Controllers", "NSG-DomainControllers", svc.dc);
    /* A subnet is planned only for what has a network interface. The Log Analytics workspace,
       the Automation account, the Recovery Services vaults and Azure Update Manager are
       platform services without one: they are reached through the platform private-endpoint
       subnet or not over the VNet at all. The /26 that held Key Vault endpoints stays
       reserved, so every other subnet keeps its reference address.                        */
    addP("mon", "management", "Subnet-Monitoring", 26, "Monitoring collectors: log forwarders and agent gateways", "NSG-Monitoring", svc.mon);
    add("mgmtrsv", "management", "Subnet-Reserved-Management", 26, "Reserved (future platform service)", "-", "-", { active: false, vnet: "management", refOnly: true });
    addP("jump", "management", "Subnet-JumpServers", 26, "Jump / admin servers", "NSG-JumpServers", svc.jump);

    addP("auto", "management", "Subnet-AutomationWorkers", 27, "Automation hybrid runbook workers", "NSG-Management", svc.mgmt);
    addP("backup", "management", "Subnet-BackupServers", 27, "Backup servers (MABS / DPM), only where a workload needs agent-based backup", "NSG-Management", svc.backup);
    add("pe", "management", "Subnet-PrivateEndpoints-Platform", 25, "Private endpoints of platform services: Key Vault, Azure Monitor private link, Automation, Storage", "None (PE return traffic bypasses UDRs)", "NSG-PrivateEndpoints-Platform", { active: svc.pe && !!platOn.management, vnet: "management" });
    /* Security subscription: needs addresses only for its own tooling (log collectors,
       scanners, SOAR workers) and for the private endpoints of the security workspace */
    add("sectools", "security", "Subnet-SecurityTools", 26, "Security tooling: log collectors, scanners, SOAR workers", arch === "none" ? NO_RT : "RT-Platform-Security", "NSG-Security", { active: !!platOn.security, vnet: "security" });
    add("secpe", "security", "Subnet-PrivateEndpoints-Security", 26, "Private endpoints of the security workspace and tools", "None (PE return traffic bypasses UDRs)", "NSG-PrivateEndpoints-Security", { active: !!platOn.security, vnet: "security" });

    /* ════════ 5 · PLACE THE HUB ════════ */
    const regionBase = master.base;
    const hub = { name: `vnet-hub-${region}`, prefixes: [], sections: [], subnets: [], declared: 0, subnetted: 0 };
    const hubSections = [{ key: "conn", name: "Connectivity" }];        // the hub holds connectivity only
    const S = {};
    const allSpokesCount = (state.spokes || []).filter(x => String((x && x.name) || "").trim() && String(x.type || "").toLowerCase() !== "sandbox").length;
    const inHub = (c) => (c.vnet || "hub") === "hub";

    if (mode === "reference") {
      hubSections.forEach((sd, i) => {
        const sBase = regionBase + i * 8192;
        sd.base = sBase; sd.cidr = C.cidr(sBase, 19);
        const items = cat.filter(c => inHub(c) && c.section === sd.key);
        const res = C.allocate(sBase, items.map(c => ({ key: c.key, prefix: c.prefix })));
        res.items.forEach(p => { S[p.key] = p; });
        if (res.end > sBase + 8192) {
          err(`${sd.name} section /19 exhausted`,
            `The ${sd.name} section needs ${C.fmt(res.end - sBase)} addresses but ${sd.cidr} holds 8,192, too many chain-segment subnets. Reduce chained NVA groups (each needs a dedicated /24, Section 19).`);
        }
        /* tight declaration: only the space this section's active subnets need. The rest
           of the /19 stays plan-reserved and can be added to the VNet online later.   */
        let declCidr = sd.cidr, declSize = 8192;
        if (hubTight) {
          const ends = items.filter(c => c.active && !c.refOnly && S[c.key]).map(c => S[c.key].base + C.sizeOf(c.prefix));
          if (!ends.length) return;                                  // nothing deployed in this section: no prefix declared
          const cover = C.coveringPrefix(sBase, Math.max(...ends));
          declCidr = C.cidr(sBase, cover.prefix); declSize = C.sizeOf(cover.prefix);
        }
        hub.sections.push({ name: sd.name, cidr: declCidr });
        hub.prefixes.push(declCidr);
        hub.declared += declSize;
      });
    } else {
      /* largest block first (stable within a size): every subnet then lands
         on its own alignment boundary with zero padding in between, so the
         free space stays one contiguous tail the hub can grow into        */
      const items = cat.filter(c => inHub(c) && c.active).map(c => ({ key: c.key, prefix: c.prefix }))
        .sort((a, b) => a.prefix - b.prefix);
      if (!items.length) {
        info("Empty hub", "No hub components selected, only spoke pools will be planned.");
      }
      const res = C.allocate(regionBase, items);
      res.items.forEach(p => { S[p.key] = p; });
      if (items.length) {
        const cover = C.coveringPrefix(regionBase, res.end);
        hub.prefixes.push(C.cidr(cover.base, cover.prefix));
        hub.declared = C.sizeOf(cover.prefix);
        hub.autoEnd = cover.base + C.sizeOf(cover.prefix);
      } else {
        hub.autoEnd = regionBase;
      }
    }

    cat.filter(inHub).forEach(c => {
      const placed = S[c.key];
      if (!placed) return;
      const isActive = c.active && !c.refOnly;
      if (mode === "auto" && !isActive) return;
      hub.subnets.push({
        key: c.key, section: c.section, name: c.name,
        cidr: placed.cidr, base: placed.base, prefix: c.prefix,
        usable: C.usable(c.prefix),
        purpose: c.purpose, rt: c.rt, nsg: c.nsg,
        delegation: c.delegation || null,
        reserved: !isActive || (("deployed" in c) && !c.deployed),
      });
      if (isActive) hub.subnetted += C.sizeOf(c.prefix);
    });
    if (mode === "auto") hub.subnets.sort((a, b) => a.base - b.base);   // list in address order
    if (hubTight) {
      hub.tight = true;
      info("Hub declares only the space in use",
        `${hub.name} declares ${hub.prefixes.join(" + ") || "no prefix"} (${C.fmt(hub.declared)} addresses) instead of a full /19 per section. Every subnet keeps its reference address. A subnet beyond the declared space, such as a new chain segment, means adding a prefix to the VNet online and resyncing each peering (Section 2.2).`,
        "az-mode");
    }
    plan.hub = hub;

    /* ── platform VNets: one per CAF platform subscription that needs
       addresses. Identity (domain controllers) and Management (monitoring collectors,
       automation workers, jump servers, platform private endpoints). A VNet cannot span
       subscriptions, so these cannot be subnets of the Connectivity hub.
       Each is its own VNet peered to the hub, never to spokes or to each other.
       Reference: fixed anchors in the platform block (regionBase + /16), every
       subnet keeps its address whether or not the service is on. Auto: packed
       right after the hub. Subnets are placed largest first (no padding).       */
    const platformVnets = [];
    let platEnd = hub.autoEnd;
    {
      const defs = [
        { key: "identity", label: "Identity", subscription: "Identity", refOff: 65536, refPrefix: 24 },
        { key: "management", label: "Management", subscription: "Management", refOff: 65536 + 512, refPrefix: 23 },
        { key: "security", label: "Security", subscription: "Security", refOff: 65536 + 1024, refPrefix: 24 },
      ];
      defs.forEach(d => {
        d.items = cat.filter(c => c.vnet === d.key && (mode === "reference" || c.active)).sort((a, b) => a.prefix - b.prefix);
        d.live = cat.some(c => c.vnet === d.key && c.active);
        d.need = C.allocate(0, d.items.map(c => ({ key: c.key, prefix: c.prefix }))).end;
      });
      const order = mode === "reference" ? defs : defs.filter(d => d.live).sort((a, b) => b.need - a.need);
      order.forEach(d => {
        if (!d.items.length) return;
        const prefix = mode === "reference" ? d.refPrefix : C.coveringPrefix(0, d.need).prefix;
        const base = mode === "reference" ? regionBase + d.refOff : C.alignUp(platEnd, prefix);
        const res = C.allocate(base, d.items.map(c => ({ key: c.key, prefix: c.prefix })));
        res.items.forEach(p => { S[p.key] = p; });
        if (mode !== "reference") platEnd = base + C.sizeOf(prefix);
        if (!d.live) return;                 // reference: the block stays reserved, no VNet yet
        const v = { key: d.key, label: d.label, subscription: d.subscription, name: `vnet-${d.key}-${region}`, nameBase: `${d.key}-${region}`, rtName: `rt-${d.key}-${region}`,
                    cidr: C.cidr(base, prefix), base, prefix, declared: C.sizeOf(prefix), subnetted: 0, subnets: [] };
        d.items.forEach(c => {
          const placed = S[c.key];
          v.subnets.push({ key: c.key, name: c.name, cidr: placed.cidr, base: placed.base, prefix: c.prefix, usable: C.usable(c.prefix),
                           purpose: c.purpose, rt: c.rt, nsg: c.nsg, delegation: null, reserved: !c.active });
          if (c.active) v.subnetted += C.sizeOf(c.prefix);
        });
        v.subnets.sort((a, b) => a.base - b.base);
        platformVnets.push(v);
      });
      platformVnets.sort((a, b) => defs.findIndex(d => d.key === a.key) - defs.findIndex(d => d.key === b.key));
    }
    plan.platformVnets = platformVnets;
    if (arch === "none" && platformVnets.length && allSpokesCount > 0) {
      warn("Platform VNets need a transit hop to reach spokes",
        `Without central inspection nothing in the hub forwards between VNets, and peering is not transitive: spokes cannot reach ${platformVnets.map(v => v.name).join(" or ")} through the hub. Peer each spoke directly with the platform VNets it uses, or add a firewall or NVA tier (Section 3.4).`,
        "security");
    }

    const hubEnd = mode === "reference" ? regionBase + 65536 : platEnd;
    const hubRouteCidr = mode === "reference"
      ? C.cidr(regionBase, 16)
      : (hub.prefixes[0] || C.cidr(regionBase, 24));

    /* ════════ 6 · NVA TIERS, AZURE FIREWALL, NEXT HOPS, ILBs ════════ */
    const ilbs = [];
    const publicLbs = [];                 // public load balancers that publish Internet inbound through NVAs
    const tiers = [];
    let nsHop = null, ewHop = null;
    const ipAt = (key, off) => S[key] ? C.intToIp(S[key].base + off) : null;
    const azfwHop = azfwDeployed ? { ip: ipAt("azfw", 4), label: "Azure Firewall private IP", kind: "azfw" } : null;

    /* a tier = ordered chain of NVA groups: each CHAINED group
       i ≥ 2 lives in its own dedicated internal subnet, so per-subnet
       UDRs steer segment i → i+1 at the Azure fabric layer (Azure
       routes by destination IP via effective routes, a guest-OS next
       hop pointing at a VIP in the same subnet is NOT honored). Group
       1 keeps the base anchors (Subnet-*-Internal, VIP
       .100). Standalone groups stay in group 1's subnet on the VIP
       ladder (.101+). Every group SNATs to the NIC it forwards from,
       so each chain segment stays flow-symmetric.                       */
    function buildTier(key, label, ilbDocName, extKey, intKey, intName, tierCfg, purpose) {
      const noExt = key === "ew" && !ewExtOn;            // single-arm East-West: no external NIC at all
      const ext = noExt ? null : S[extKey], internal = S[intKey];
      if ((!ext && !noExt) || !internal) return null;
      const internetTier = key !== "ew";                 // North-South and the single tier face the Internet
      const plbName = key === "fw" ? "ELB-FW-Inbound" : "ELB-NS-Inbound";
      /* an Azure Firewall in the last chain slot is the egress element: then no NVA group is */
      const fwLast = !!chain && chain === key && chainPos === chainLast;
      const named = groupNames(key, label, tierCfg.groups);
      const nChain = named.filter(n => isOutRole(n.role)).length;
      const nIn = named.filter(n => isInRole(n.role)).length;
      const inOwnSubnet = nIn >= 2;       // then every inbound-only group has a /24 of its own
      /* per-subnet address law (see IP Plan): statics .4–.99 (96 max),
         VIP .100 (+ ladder .101+ for proxy groups in the base subnet),
         VMSS NICs dynamic from the remainder                          */
      const nicOff = {};                  // per-internal-subnet NIC cursor
      const nextNic = (k2) => { nicOff[k2] = (nicOff[k2] || 4); return nicOff[k2]; };
      let extOff = 4;                     // shared tier external subnet cursor
      let ladder = 0;                     // VIP ladder in the base subnet (proxy groups, .101+)
      const groups = [];
      tierCfg.groups.forEach((cfg, gi) => {
        const vmss = cfg.kind === "vmss";
        const ha = vmss || cfg.count >= 2;
        const { group, display, role, chainIdx, inIdx, inOnlyRank } = named[gi];
        const inOnly = role === "inbound";
        const inMember = isInRole(role);
        /* an inbound-only group's own subnet, numbered along the inbound path (Internet side first) */
        const q = inOnly && inOwnSubnet ? inOnlyRank : 0;

        /* subnet assignment: hop 1, proxy groups and a lone inbound group → base internal
           subnet; hop i ≥ 2 → Subnet-*-Internal-i; inbound-only group of a longer path →
           Subnet-*-Inbound-q                                                           */
        const ownKey = q ? `nsin${q}` : chainIdx && chainIdx >= 2 ? `${intKey}${chainIdx}` : intKey;
        const own = S[ownKey] || internal;
        const ownName = q ? `${NS_PFX}-Inbound-${q}`
          : chainIdx && chainIdx >= 2 ? (key === "ew" ? `Subnet-EW-Internal-${chainIdx}` : `${NS_PFX}-Internal-${chainIdx}`)
          : intName;
        /* hop 1 of a chained EW/single tier forwards from the dedicated
           forward subnet (its ext NIC moves there)                       */
        const fwdKey = `${intKey}fwd`;
        const usesFwd = chainIdx === 1 && (key === "ew" || key === "fw") && S[fwdKey];
        /* Internet-facing tiers: only a group that talks to the Internet gets a NIC in the
           external subnet: the last outbound hop (egress), inbound hop 1 (behind the public
           load balancer) and a proxy. Every other hop forwards from its internal NIC through
           its own subnet's route table, so it cannot bypass the hops after it.            */
        const egress = internetTier && chainIdx !== null && chainIdx === nChain && !fwLast;
        const faces = inMember && inIdx === 1;            // where Internet inbound enters
        const wantsExt = !internetTier || faces || role === "proxy" || egress || !!usesFwd;
        const extSub = !wantsExt ? null : usesFwd ? S[fwdKey] : ext;
        const extSubName = usesFwd ? (key === "ew" ? "Subnet-EW-Forward" : "Subnet-FW-Forward")
          : (key === "ew" ? "Subnet-EW-External" : FW_EXT);

        /* an internal load balancer wherever a route points: every outbound hop, every proxy,
           and an inbound hop after the first. Inbound hop 1 sits behind the public one.
           Hop 1 always owns .100 of the base subnet, wherever it stands in the list.       */
        const needsIlb = !inOnly || inIdx >= 2;
        const vipOff = !needsIlb ? null : (chainIdx === 1 || q) ? 100 : own === internal ? 101 + (ladder++) : 100;
        if (vipOff !== null && vipOff > 254) {
          err(`${label} tier VIP ladder exhausted`,
            `Group ${gi + 1} ("${display}") would need VIP .${vipOff} in ${intName}; the base subnet ladder holds at most 154 proxy groups beside hop 1 (.101–.254). Remove proxy groups (Section 19.2).`);
          return;
        }
        let nOff = nextNic(ownKey);
        if (!vmss && nOff + cfg.count - 1 >= 100) {
          err(`${label} tier static NIC range exhausted (${ownName})`,
            `"${display}" needs static NICs .${nOff}–.${nOff + cfg.count - 1}, but statics must stay below .100 (the VIP), max 96 static NICs per subnet. Convert the group to VMSS (dynamic NICs) (Section 19.2).`);
          return;
        }
        const vip = vipOff === null ? null : C.intToIp(own.base + vipOff);
        /* load balancer name: hop 1 keeps the tier's standard name, every other group is
           named after itself (ILB-NS-Hop2, ILB-NS-Fortigate)                            */
        const tail = group.indexOf(key + "-") === 0 ? group.slice(key.length + 1) : group;
        const ilbName = chainIdx === 1 ? ilbDocName
          : `ILB-${key.toUpperCase()}-${tail.split("-").map(w => w.charAt(0).toUpperCase() + w.slice(1)).join("-")}`;
        const hop = !needsIlb ? { ip: null, label: plbName, kind: "plb" }
          : ha ? { ip: vip, label: ilbName, kind: "ilb" }
          : { ip: C.intToIp(own.base + nOff), label: `${display} NVA NIC`, kind: "nic" };
        const instances = [];
        if (!vmss) {
          for (let i = 0; i < cfg.count; i++) {
            const override = (cfg.names && cfg.names[i]) ? slug(cfg.names[i], "") : "";
            instances.push({
              name: override ? `nva-${override}` : `nva-${group}-${String(i + 1).padStart(2, "0")}`,
              ext: extSub ? C.intToIp(extSub.base + extOff + i) : null,
              int: C.intToIp(own.base + nOff + i),
              mgmt: null,
            });
          }
          nicOff[ownKey] = nOff + cfg.count;
          if (extSub) extOff += cfg.count;
        }
        groups.push({ name: group, display, cfg, vmss, ha, count: vmss ? null : cfg.count,
                      scale: vmss ? { min: cfg.min, max: cfg.max } : null,
                      role, inbound: inOnly, inMember, inIdx: inMember ? inIdx : null, egress, faces,
                      standalone: role === "inbound" || role === "proxy", chainIdx,
                      vip, hop, ilbName: ha && needsIlb ? ilbName : null, plbName: faces ? plbName : null,
                      vmssName: `vmss-${group}`, instances,
                      intKey: ownKey, intSubnet: own.cidr, intName: ownName,
                      extSubnet: extSub ? extSub.cidr : null, extName: extSub ? extSubName : null,
                      /* East-West traffic enters and leaves through the internal NIC: no route points
                         into Subnet-EW-External, so a NIC there is idle (kept for two-arm images)  */
                      extIdle: key === "ew" && !!extSub && !usesFwd });
        if (ha && needsIlb) ilbs.push({
          name: ilbName, vip, subnet: ownName,
          pool: vmss ? `vmss-${group} (Flex), autoscale ${cfg.min}–${cfg.max} instances, dynamic NIC IPs` : instances.map(x => x.int).join(", "),
          purpose: role === "proxy" ? `${label} group outside the chain, addressed directly by its clients (e.g., explicit proxy)`
            : inOnly ? `${label} inbound hop ${inIdx}, reached only through the previous inbound hop's route table`
            : chainIdx === 1 ? purpose : `${label} hop ${chainIdx}, reached only through the previous hop's route table`,
        });
      });
      const chainedG = groups.filter(g => g.chainIdx !== null);
      if (!chainedG.length && groups.length) {
        err(`${label} tier has no ${internetTier ? "outbound hop" : "group in the chain"}`,
          `None of the ${groups.length} groups is ${internetTier ? "on the outbound path" : "in the chain"}; at least one must be, because workload route tables send ${internetTier ? "Internet-bound" : "east-west"} traffic to hop 1. Inbound and proxy groups are never the target of a workload route.`);
      }
      const g0 = chainedG[0] || groups.find(g => g.hop.ip) || groups[0];

      /* ── the inbound path: Internet → public load balancer → inbound hop 1 → … → workload.
         It is a chain of its own, with its own order. A group may serve both directions and
         stand anywhere on each path. Each hop source-NATs to the NIC it forwards from, so the
         reply retraces the same hops; each hop's subnet route table passes workload-bound
         traffic to the next hop, and the last hop delivers over the peering.              */
      const inPath = internetTier ? groups.filter(g => g.inMember).sort((a, b) => a.inIdx - b.inIdx) : [];
      const andList = (xs) => xs.length <= 2 ? xs.join(" and ") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`;
      let inOrderErr = false;             // a refused order explains itself: no second finding about the same hop
      inPath.forEach((g, i) => {
        const next = inPath[i + 1];
        g.inNext = next ? { display: next.display, hop: next.hop } : null;
        if (g.role !== "both") return;
        if (key === "fw" && g.chainIdx !== nChain) {
          const lastHop = chainedG[chainedG.length - 1];
          inOrderErr = true;
          err(`${label} tier: ${g.display} cannot take inbound`,
            `In the single tier only the last hop has a NIC in ${FW_EXT}, and every earlier hop's route table already steers workload-bound traffic along the inspection chain. Set the In position of ${g.display} to –. For inbound through this tier, put ${lastHop.display}, the last hop, on the inbound path as its last hop, or add a group that is on the inbound path only.`);
        } else if (next && (g.chainIdx === 1 || key === "fw")) {
          /* the way out in the user's own terms: the In positions once this hop is the last inbound hop */
          const fixed = [...inPath.filter(x => x !== g), g];
          const moves = fixed.map((x, j) => ({ x, to: j + 1 })).filter(o => o.x.inIdx !== o.to).map(o => `${o.x.display} to In ${o.to}`);
          inOrderErr = true;
          err(`${label} tier: ${g.display} cannot pass inbound traffic on`,
            `In positions count from the Internet, so this inbound path enters at ${inPath[0].display}${g === inPath[0] ? ", which" : ` and ${g.display}`} hands it to ${next.display}. ` +
            `${g.display} is ${key === "fw" ? "the last hop of the tier: it delivers inspected traffic" : "the first outbound hop: it returns outbound replies"} straight to the workloads, and a subnet has one next hop per destination, so it cannot also send workload-bound traffic on to ${next.display}. It can only be the last inbound hop. ` +
            `Set ${andList(moves)}. Or set the In position of ${g.display} to – to take it off the inbound path.`);
        }
      });
      let inboundPlan = null;
      if (inPath.length) {
        const first = inPath[0];
        const names = inPath.map(g => g.display);
        const shared = inPath.filter(g => g.role === "both").map(g => g.display);
        publicLbs.push({
          name: plbName, frontend: "Public IP (Standard, zone-redundant)", subnet: FW_EXT,
          pool: first.vmss ? `${first.vmssName} (Flex), external NICs` : first.instances.map(x => x.ext).join(", "),
          purpose: `Internet inbound to ${first.display}: one rule per published port (a public load balancer has no HA ports)`,
        });
        inboundPlan = { via: "nva", mode: !shared.length ? "dedicated" : shared.length === names.length ? "shared" : "mixed",
                        lb: plbName, groups: names, shared };
        info(`Inbound from the Internet, ${label} tier`,
          `Path: Internet → ${plbName} (public IP, one rule per published port) → ${names.join(" → ")} → workload. ${first.display} applies DNAT, and every hop source-NATs to the NIC it forwards from, so the reply retraces the same hops and instances. ` +
          (names.length > 1 ? "Each hop's own subnet route table hands workload-bound traffic to the next hop; the last one delivers over the peering. " : "") +
          (!shared.length ? "No inbound hop is part of the outbound chain, so inbound load never competes with outbound or east-west traffic. "
            : `${shared.join(", ")} ${shared.length === 1 ? "serves" : "serve"} both directions${chainedG.length > 1 || names.length > 1 ? ": on the outbound chain and on the inbound path, each in its own order" : ", the load-balancer sandwich"}. `) +
          "HTTP(S) applications are published through an Application Gateway (WAF) in an Online spoke; keep this path for what must terminate on the NVAs, or put the web application firewall first in it (Section 5).",
          "security");
        if (names.length > 3) {
          warn(`${label} inbound path depth ${names.length} exceeds the accepted 2–3`,
            "Every inbound hop adds latency, a load balancer, a subnet and a failure domain, exactly as on the outbound chain. Merge hops that run the same function, or put the web application firewall in the Online spoke instead of in this path (Section 19.3).",
            "security");
        }
        if (first.role === "both" && !first.egress && !inOrderErr) {
          warn(`${label} tier: ${first.display} faces the Internet without being the last outbound hop`,
            `${first.display} receives inbound on its external NIC, yet outbound traffic must leave it through its internal NIC toward the next outbound hop. Configure it to answer inbound sessions on the interface they arrived on and to route its own Internet-bound traffic inside, or outbound traffic skips the hops after it (Section 19.4).`,
            "security");
        }
      } else if (internetTier && fwLast) {
        inboundPlan = { via: "azfw", mode: "azfw", lb: null, groups: ["Azure Firewall"], shared: [] };
        info(`Inbound from the Internet, ${label} tier`,
          "The Azure Firewall is the Internet-side element of this chain, so inbound lands on its public IP through DNAT rules. No public load balancer is planned. Azure Firewall source-NATs what it DNATs, so replies return to it (Section 20).",
          "security");
      }
      const outOnly = groups.filter(g => outboundOnly.has(g.cfg)).map(g => g.display);
      if (outOnly.length) {
        info(`${label} tier: ${andList(outOnly)} ${outOnly.length === 1 ? "serves" : "serve"} outbound only`,
          `The Azure Firewall is the last hop of this tier, so it faces the Internet and every NVA hop hands workload-bound traffic on toward it. ${andList(outOnly)} cannot also receive Internet inbound there, and ${outOnly.length === 1 ? "is" : "are"} planned on the outbound chain only` +
          (inPath.length ? "." : ": inbound lands on the firewall's public IP.") +
          ` Set the In position of ${andList(outOnly)} to – to match, or add a group that is on the inbound path only (Section 19.4).`,
          "security");
      }

      const t = {
        key, label, groups, chainLen: groups.length, nChain: chainedG.length, nIn: inPath.length,
        hop: g0.hop, purpose, inbound: inboundPlan,
        extSubnet: ext ? ext.cidr : null, intSubnet: internal.cidr, intName,
        // tier-level mirrors of hop 1 (renderers + back-compat)
        display: g0.display, group: g0.name, vmssName: g0.vmssName,
        vmss: g0.vmss, ha: g0.ha, count: g0.count, scale: g0.scale, ilbName: g0.ilbName,
        instances: groups.flatMap(g => g.instances),
      };
      tiers.push(t);
      if (chainedG.length > 1) {
        const hops = chainedG.map(g => `${g.display} (${g.hop.ip} in ${g.intName})`).join(" → ");
        info(`${label} tier, chained NVA groups (UDR cascade)`,
          `${key === "ew" ? "Inspection order" : "Outbound order"}: ${hops} → ${key === "ew" ? "destination (VNet)" : key === "fw" ? "destination / Internet" : "Internet"}. Workload route tables target only hop 1 (${g0.hop.ip}); each hop's OWN subnet route table steers inspected traffic to the next hop at the Azure fabric layer (guest-OS next hops toward a same-subnet VIP are not honored by Azure, Section 19). Every group SNATs to its forwarding NIC so each segment stays flow-symmetric (Section 6.7).` +
          (internetTier ? ` Only the Internet-side hop${inPath.length && !inPath[0].egress ? " and inbound hop 1 have" : " has"} a NIC in ${FW_EXT}.` : ""));
      }
      const proxies = groups.filter(g => g.role === "proxy");
      if (proxies.length) {
        info(`${label} tier, groups outside the chain`,
          `${proxies.map(g => `${g.display} (${g.hop.ip})`).join(", ")}: not part of the chain, reached directly (e.g., an explicit proxy via client/PAC configuration). No UDR points at them; they keep their VIP and subnet capacity in ${intName}.`);
      }
      return t;
    }

    if (arch === "dual") {
      const tNS = buildTier("ns", "North-South", "ILB-NS-Outbound", "nsext", "nsint", FW_INT, nsCfg, "Outbound to Internet");
      const tEW = buildTier("ew", "East-West", "ILB-EW-Inspection", "ewext", "ewint", "Subnet-EW-Internal", ewCfg, "Single entry point for all East-West inspection");
      nsHop = tNS && tNS.hop; ewHop = tEW && tEW.hop;
    } else if (arch === "single") {
      const t = buildTier("fw", "Inspection", "ILB-FW-Inspection", "nsext", "nsint", FW_INT, nsCfg, "All inspected traffic (N-S + E-W)");
      nsHop = ewHop = t && t.hop;
    } else if (arch === "azfw") {
      nsHop = ewHop = azfwHop;
    }

    if (S.nvam) {
      const cursor = {};
      tiers.forEach(t => {
        const own = t.key === "ew" && mgmtSplit && S.nvamew;        // the East-West tier's own management subnet
        const sub = own ? S.nvamew : S.nvam;
        t.mgmtName = own ? "Subnet-NVA-Management-EW" : "Subnet-NVA-Management";
        t.mgmtSubnet = sub.cidr;
        t.instances.forEach(inst => {
          const mi = cursor[t.mgmtName] || 4;
          inst.mgmt = mi <= 254 ? C.intToIp(sub.base + mi) : null;
          cursor[t.mgmtName] = mi + 1;
        });
      });
      Object.keys(cursor).forEach(name => {
        if (cursor[name] - 4 > 251) err(`${name} exhausted`,
          `${cursor[name] - 4} static management NICs exceed the 251 usable addresses of the /24 (Section 19.2). Convert groups to VMSS (dynamic mgmt NICs).`);
      });
    }
    if (mgmtSplit) {
      info("NVA management networks are separate per tier",
        "North-South appliances are managed from Subnet-NVA-Management and East-West appliances from Subnet-NVA-Management-EW. No rule admits one subnet from the other, so a compromised management plane of one tier does not reach the other. Both use the same route table and the same NSG rules (Section 6.1.1).",
        "security");
    }

    // workloads enter the chain at slot 1, the firewall only becomes the
    // workload-facing hop when it occupies the entry slot
    let egressHop = nsHop, lateralHop = ewHop;
    if (chainPos === 1 && azfwHop) {
      if (chain === "ns") egressHop = azfwHop;
      if (chain === "ew") lateralHop = azfwHop;
      if (chain === "fw") { egressHop = azfwHop; lateralHop = azfwHop; }
    }

    if (wantEWNVA && !ewExtOn) {
      info("East-West NVAs planned single-arm",
        "The East-West tier has no external NIC and no Subnet-EW-External: lateral traffic enters and leaves through the internal NIC behind the HA-ports load balancer, the Microsoft HA-NVA pattern for east-west inspection. That saves a /24 and one NIC per appliance. Confirm that the appliance image and licence support a single data interface (Section 6.1.1).",
        "security");
    }
    if (mgmtOob) {
      info("NVA management egress is out-of-band",
        "RT-NVA-Mgmt carries no default route, so an appliance can license and update before its data plane forwards. Subnet-NVA-Management then needs its own egress: attach a NAT gateway, because default outbound access is retired (Section 7.7).",
        "security");
    }
    plan.ilbs = ilbs;
    plan.publicLbs = publicLbs;
    /* where Internet inbound enters the hub: null = not through the hub at all */
    plan.inbound = (tiers.find(t => t.inbound) || {}).inbound ||
      (arch === "azfw" ? { via: "azfw", mode: "azfw", lb: null, groups: ["Azure Firewall"], shared: [] } : null);
    plan.nva = { tiers };
    plan.azfw = azfwDeployed && azfwHop ? {
      ip: azfwHop.ip,
      chain, chainPos: chain ? chainPos : null,
      role: chain ? `Chained, ${chain === "ns" ? "North-South" : chain === "ew" ? "East-West" : "single tier"}, hop ${chainPos} of ${chainLast}`
        : "N-S + E-W",
    } : null;
    plan.nsHop = egressHop; plan.ewHop = lateralHop;
    if (azfwForced && azfwDeployed && !sec.azfwMgmt) {
      info("AzureFirewallManagementSubnet is planned",
        "In this chain the firewall hands Internet-bound traffic to the next hop, so RT-AzureFirewallSubnet carries 0.0.0.0/0 to a virtual appliance. Azure accepts that route only when the firewall runs with its management interface (forced tunnelling), so the management subnet is planned although it was not selected. Inbound DNAT is not available on a firewall in this mode (Section 20).",
        "security");
    }

    const spofGroups = tiers.flatMap(t => t.groups.filter(g => !g.ha).map(g => `${g.display} (${t.label})`));
    if (spofGroups.length) {
      warn(`Single-instance NVA group (${spofGroups.join(", ")})`,
        "One NVA is a single point of failure for every flow it inspects, routes point at its NIC IP, so failover requires UDR rewrites. Use 2-3 VMs (active-active behind a Standard ILB with HA ports) or a VMSS for autoscale.");
    }
    const vmssGroups = tiers.flatMap(t => t.groups.filter(g => g.vmss).map(g => ({ t, g })));
    if (vmssGroups.length) {
      info("VMSS NVA groups",
        `${vmssGroups.map(x => `${x.g.display} in ${x.t.label} (${x.g.scale.min}–${x.g.scale.max})`).join(", ")}: instance NICs are allocated dynamically from the tier subnets, routing anchors on the static ILB VIP. The vendor image must join the ILB backend pool on scale-out and SNAT via its internal NIC; validate flow symmetry after every scale event (Section 6.3/Section 6.7).`);
      vmssGroups.forEach(x => {
        if (x.g.scale.min < 2) warn(`VMSS floor of ${x.g.scale.min} (${x.g.display})`,
          "An autoscale minimum below 2 means a single instance during quiet periods or zone failure, effectively a periodic SPOF. Set min ≥ 2 for inspection tiers.");
      });
    }
    /** ordered chain elements for a tier, with the Azure Firewall
        inserted at its slot when chained into that tier. Each element:
        { kind:'nva'|'fw', label, hop, group? }                        */
    function chainElems(tierKey) {
      const t = tiers.find(x => x.key === tierKey);
      const els = t ? t.groups.filter(g => !g.standalone).map(g =>
        ({ kind: "nva", label: g.display, hop: g.hop, group: g })) : [];
      const fwTier = chain === "fw" ? "fw" : chain;
      if (chain && azfwHop && fwTier === tierKey) {
        els.splice(chainPos - 1, 0, { kind: "fw", label: "Azure Firewall", hop: { ip: azfwHop.ip, label: "Azure Firewall private IP", kind: "azfw" } });
      }
      return els;
    }

    if (chain && azfwHop) {
      const seq = chainElems(chain === "fw" ? "fw" : chain);
      const order = seq.map((s2, i) => `${i + 1}. ${s2.label} (${s2.hop.ip})`).join(" → ");
      const exit = chain === "ew" ? "destination (VNet)" : chain === "fw" ? "destination / Internet" : "Internet";
      info(`Chained inspection, Azure Firewall at hop ${chainPos} of ${chainLast}`,
        `Order: ${order} → ${exit}. Workload route tables target only hop 1; each segment's subnet route table (RT-AzureFirewallSubnet for the firewall, the chain-segment RTs for NVA groups) steers traffic to the NEXT hop at the fabric layer, and every segment SNATs so returns retrace the chain. ` +
        (chainLateral ? "Lateral traffic crosses the firewall here, so it must source-NAT private destinations as well (see the warning)." :
          chainPos === chainLast ? "As the last hop the firewall egresses natively and SNATs to its public IP." :
          "The firewall SNATs to its private range so its segment's returns retrace it."));
      if (chainLateral) {
        warn("Azure Firewall in this chain must always source-NAT",
          "Azure Firewall drops a flow whose reply does not pass through it, and on network rules it does not source-NAT traffic to private ranges. Every other hop of this chain translates, so without SNAT on the firewall the reply would return to the hop before it and go around the firewall. Set Private IP ranges (SNAT) to 255.255.255.255/32 on the Firewall Policy, so the firewall always translates and replies return to it. " +
          (chainPos === chainLast ? "Workloads then see AzureFirewallSubnet as the source, and the NSGs in this plan admit that range. " : "The hops after it see AzureFirewallSubnet as the source. ") +
          "(Sections 6.5 and 20).",
          "security");
      }
      if (chainMoved) {
        warn(`Azure Firewall planned as hop 2 of the ${chain === "ew" ? "East-West" : "inspection"} chain`,
          "This design has the firewall as the first hop of a chain that carries lateral traffic. That cannot work: replies to a workload leave AzureFirewallSubnet through the same route table that forwards workload-bound traffic to the next hop, so they would re-enter the chain instead of reaching the client. The firewall is planned as hop 2. Set its position to 2 or later to match (Section 20).",
          "security");
      }
    }

    /* Microsoft-aligned chain-depth guidance (see HA NVA guide) */
    ["ns", "ew", "fw"].forEach(k => {
      const n = chainElems(k).length;
      if (n > 3) {
        warn(`${k === "ns" ? "North-South" : k === "ew" ? "East-West" : "Inspection"} chain depth ${n} exceeds the accepted 2–3`,
          "Per the HA-NVA guidance, chains beyond 2–3 elements add latency, an ILB and a failure domain per hop. Merge same-function groups (scale instances, not groups)" +
          (k !== "ew" ? ", or prefer Gateway Load Balancer for transparent North-South insertion when the vendor supports it (Section 19.3)." : " (Section 19.3)."));
      }
    });
    if (azfwDeployed && ewEngine === "azfw") {
      /* every spoke template and the platform VNets carry a private-endpoint subnet */
      if (svc.pe || platOn.security || allSpokesCount > 0) {
        warn("Private endpoints behind Azure Firewall need SNAT or application rules",
          "Azure Firewall does not source-NAT traffic to private ranges on network rules. A private endpoint answers the client directly, past every route table, so the firewall never sees the reply and the endpoint's NSG sees the client instead of AzureFirewallSubnet. Reach private endpoints through application rules, which always source-NAT, or force SNAT for the private-endpoint subnets in the Firewall Policy (Sections 6.5 and 11.3).",
          "security");
      } else {
        info("Azure Firewall east-west SNAT",
          "By default Azure Firewall does not SNAT RFC 1918 traffic. For spoke↔spoke flows that must not depend on load-balancer symmetry, set Private IP ranges = 255.255.255.255/32 (always SNAT) on the Firewall Policy (Section 6.5).");
      }
    }
    if (arch === "none") {
      warn("No central egress path",
        "Default outbound access is retired for new VNets (API ≥ 31 Mar 2026): without a firewall/NVA, every spoke needs explicit egress, NAT Gateway per subnet or instance public IPs (Section 12.6). Spoke↔spoke also requires direct peering per pair (no transit).");
    }
    if (wantRS && !isNVA) {
      info("Route Server without NVAs", conn.expressRoute && conn.vpn
        ? "With no NVA tier Route Server has no BGP peer in Azure. It still has one job here: with branch-to-branch enabled it gives transit between the ExpressRoute and the VPN gateway, which Azure does not provide otherwise. Remove it if that transit is not wanted."
        : "Route Server exchanges BGP routes with NVAs and gives transit between ExpressRoute and VPN gateways. With no NVA tier and a single gateway type it has no peer.");
    }
    if (svc.dns && conn.expressRoute) {
      warn("ExpressRoute FastPath must stay OFF",
        "DNS Private Resolver inbound resolution from on-prem is incompatible with FastPath (Section 3.2.1). ErGw2AZ conveniently does not support FastPath; keep it off if you upgrade SKUs.");
      info("No wildcard DNS forwarding rules",
        "Resolver + ER gateway in the same VNet: the forwarding ruleset must contain only explicit domain rules, never a catch-all \".\" rule (Section 3.2.1).");
    }

    /* ════════ 7 · SPOKES, free-form catalog with CAF naming ════════ */
    const allSpokes = normSpokes(state.spokes);
    const spokesIn = allSpokes.filter(s => s.type !== "sandbox");     // peered, routed spokes
    const sandboxIn = allSpokes.filter(s => s.type === "sandbox");    // isolated, outside the plan

    // CAF naming with duplicate handling: vnet-<name>-<env>-<region>[-NNN]
    const seen = {};
    allSpokes.forEach(s => {
      const base = `${slug(s.label, "app")}-${slug(s.env, "prod")}-${region}`;
      seen[base] = (seen[base] || 0) + 1;
      s.nameBase = seen[base] === 1 ? base : `${base}-${String(seen[base]).padStart(3, "0")}`;
      s.vnetName = `vnet-${s.nameBase}`;
      s.rtName = `rt-${s.nameBase}`;
    });
    if (Object.values(seen).some(n => n > 1)) {
      info("Duplicate spoke names", "Spokes sharing the same name + environment received -002/-003 instance suffixes (CAF style). Rename them if you want distinct identities.");
    }

    const pools = [];
    let spokeAreaEnd = hubEnd;

    function poolObj(key, name, base, prefix, note) {
      return { key, name, base, prefix, cidr: C.cidr(base, prefix), size: C.sizeOf(prefix), note: note || "", allocs: [], used: 0, occ: [], hints: {} };
    }
    function pushAlloc(pool, s, base, prefix) {
      pool.allocs.push({
        id: s.id, label: s.label, env: s.env, sizeKey: s.size,
        name: s.vnetName, nameBase: s.nameBase, rtName: s.rtName,
        cidr: C.cidr(base, prefix), base, prefix,
        size: SIZE[s.size].label, template: SIZE[s.size].template + (s.type === "online" ? "-online" : ""),
        type: s.type,
        locked: !!s.pin,
      });
      pool.used += C.sizeOf(prefix);
    }
    const overlapIv = (a, b) => a.base < b.end && b.base < a.end;
    const occupy = (pool, base, prefix) => pool.occ.push({ base, end: base + C.sizeOf(prefix) });
    /** lowest (or, fromTop, highest) free aligned slot of `prefix` in the pool that is clear
        of everything already placed there. A per-size hint keeps repeated calls linear:
        first-fit never frees a slot, so nothing before the hint can become free again. */
    function freeSlot(pool, prefix, fromTop) {
      const size = C.sizeOf(prefix);
      const lo = pool.base, hi = pool.base + pool.size;
      const key = prefix + (fromTop ? "t" : "b");
      let b = pool.hints[key];
      if (b === undefined) b = fromTop ? Math.floor((hi - size) / size) * size : C.alignUp(lo, prefix);
      for (;;) {
        if (fromTop ? b < lo : b + size > hi) { pool.hints[key] = b; return null; }
        const cand = { base: b, end: b + size };
        const hit = pool.occ.find(o => overlapIv(o, cand));
        if (!hit) { pool.hints[key] = b; return b; }
        b = fromTop ? Math.floor((hit.base - size) / size) * size : C.alignUp(hit.end, prefix);
      }
    }

    /* ── locked spokes ──────────────────────────────────────────
       A locked spoke is a reservation: its range is taken exactly as
       stored and is never moved. An unusable lock is an ERROR on that
       spoke (it stays unallocated until fixed or unlocked), the engine
       never "repairs" a lock by quietly renumbering a deployed VNet.   */
    const lockErr = (s, title, text) => {
      err(title, `${text} Fix the range or unlock the spoke.`, `spoke:${s.id}`);
      s.badPin = true; s.pin = null;
    };
    const refPools = mode === "reference" ? {
      ml: { base: regionBase + 4 * 65536, prefix: 15 },
      s1: { base: regionBase + 6 * 65536, prefix: 16 },
      s2: { base: regionBase + 7 * 65536, prefix: 16 },
    } : null;
    const refHomeKey = (p) => {
      const inside = (k) => C.contains(refPools[k].base, refPools[k].prefix, p.base, p.prefix);
      if (p.prefix === 24) return inside("s1") ? "s1" : inside("s2") ? "s2" : null;
      return (p.prefix === 22 || p.prefix === 20) && inside("ml") ? "ml" : null;
    };
    const pinned = [];
    spokesIn.forEach(s => {
      if (!s.locked) return;
      const want = SIZE[s.size].prefix;
      const p = C.parseCidr(s.cidrIn);
      if (!p.ok) { lockErr(s, `Locked range of ${s.vnetName} is invalid`, `"${s.cidrIn}" is not a usable range (${p.error}).`); return; }
      if (!p.exact) { lockErr(s, `Locked range of ${s.vnetName} is not aligned`, `${s.cidrIn} is not on a /${p.prefix} boundary, that block starts at ${p.normalized}.`); return; }
      if (p.prefix !== want) { lockErr(s, `Locked range of ${s.vnetName} does not match its size`, `${p.normalized} is a /${p.prefix} but ${SIZE[s.size].label} needs a /${want}.`); return; }
      if (!C.contains(master.base, master.prefix, p.base, p.prefix)) { lockErr(s, `Locked range of ${s.vnetName} is outside the supernet`, `${p.normalized} is not inside ${master.normalized}.`); return; }
      if (refPools) {
        s.homeKey = refHomeKey(p);
        if (!s.homeKey) {
          const where = p.prefix === 24 ? `${C.cidr(refPools.s1.base, 16)} or ${C.cidr(refPools.s2.base, 16)}` : C.cidr(refPools.ml.base, 15);
          lockErr(s, `Locked range of ${s.vnetName} is outside its pool`,
            `${p.normalized} is not inside ${where}, where the reference layout keeps ${SIZE[s.size].label} spokes (Section 4.1).`);
          return;
        }
      } else if (hubEnd > regionBase && p.base < hubEnd && regionBase < p.base + p.size) {
        lockErr(s, `Locked range of ${s.vnetName} is inside the hub block`,
          `${p.normalized} intersects ${C.intToIp(regionBase)} – ${C.intToIp(hubEnd - 1)}, the space the hub and platform VNets occupy.`);
        return;
      }
      const clash = pinned.find(o => C.overlaps(o.pin.base, o.pin.prefix, p.base, p.prefix));
      if (clash) { lockErr(s, `Locked range of ${s.vnetName} overlaps ${clash.vnetName}`, `${p.normalized} and ${C.cidr(clash.pin.base, clash.pin.prefix)} intersect.`); return; }
      s.pin = { base: p.base, prefix: p.prefix, end: p.base + p.size };
      pinned.push(s);
    });

    let growth = null;

    if (mode === "reference") {
      /* size-based doc pools (env is naming metadata):
         M+L → 10.4.0.0/15 two-pointer · S → 10.6.0.0/16, overflow 10.7.0.0/16 */
      const poolML = poolObj("ml", "Medium / Large", regionBase + 4 * 65536, 15, "Medium /22 bottom-up · Large /20 top-down (Section 4.1.1)");
      const poolS1 = poolObj("s1", "Small", regionBase + 6 * 65536, 16, "Small /24 sequential");
      const poolS2 = poolObj("s2", "Small (overflow)", regionBase + 7 * 65536, 16, "Used when the first Small pool fills");
      growth = { name: "Reserved, platform growth", cidr: C.cidr(regionBase + 2 * 65536, 15), size: 131072 };
      spokeAreaEnd = regionBase + 8 * 65536;

      const custom = spokesIn.filter(s => ![20, 22, 24].includes(SIZE[s.size].prefix));
      if (custom.length) {
        err("Custom spoke sizes need Auto mode",
          `${custom.map(s => s.vnetName).join(", ")}: the v${V.ipPlan} reference pools only hold /24, /22 and /20 slots. Switch the layout mode to Auto right-size for custom prefixes.`);
      }

      /* locked ranges were already checked to sit in the pool the reference layout uses
         for their size (otherwise the pool summaries in routes and NSGs would miss them) */
      const refPoolObj = { ml: poolML, s1: poolS1, s2: poolS2 };
      pinned.forEach(s => {
        s.home = refPoolObj[s.homeKey];
        occupy(s.home, s.pin.base, s.pin.prefix);
      });

      const live = spokesIn.filter(s => !s.badPin);
      const mediums = live.filter(s => SIZE[s.size].prefix === 22);
      const larges = live.filter(s => SIZE[s.size].prefix === 20);
      const smalls = live.filter(s => SIZE[s.size].prefix === 24);

      poolML.maxM = poolML.size / 1024; poolML.maxL = poolML.size / 4096;
      const needML = mediums.length * 1024 + larges.length * 4096;
      const mlFull = needML > poolML.size;
      if (mlFull) {
        err("Medium/Large pool exhausted",
          `${mediums.length}× /22 + ${larges.length}× /20 needs ${C.fmt(needML)} addresses but ${poolML.cidr} holds ${C.fmt(poolML.size)}. Reduce sizes/counts or switch to Auto mode.`);
      }
      /* Medium bottom-up, Large top-down, each into the first free slot around the locked ones */
      const placeML = (s, prefix, fromTop) => {
        if (s.pin) { pushAlloc(poolML, s, s.pin.base, prefix); return; }
        const b = freeSlot(poolML, prefix, fromTop);
        if (b === null) {
          if (!mlFull) err(`No free /${prefix} slot for ${s.vnetName}`,
            `${poolML.cidr} still has free addresses, but locked spokes split them into pieces smaller than a /${prefix}. Unlock a neighbouring spoke or choose a smaller size.`, `spoke:${s.id}`);
          return;
        }
        pushAlloc(poolML, s, b, prefix); occupy(poolML, b, prefix);
      };
      mediums.forEach(s => placeML(s, 22, false));
      larges.forEach(s => placeML(s, 20, true));

      poolS1.maxS = 256; poolS2.maxS = 256;
      if (smalls.length > 512) err("Small pools exhausted", `${smalls.length}× /24 exceeds the 512 slots of ${poolS1.cidr} + ${poolS2.cidr}.`);
      smalls.forEach(s => {
        if (s.pin) { pushAlloc(s.home, s, s.pin.base, 24); return; }
        let pool = poolS1, b = freeSlot(poolS1, 24, false);
        if (b === null) { pool = poolS2; b = freeSlot(poolS2, 24, false); }
        if (b === null) return;                       // reported by "Small pools exhausted"
        pushAlloc(pool, s, b, 24); occupy(pool, b, 24);
      });

      pools.push(poolML, poolS1, poolS2);
    } else {
      /* auto: one right-sized pool per environment (insertion order).
         Locked spokes ANCHOR their environment: the pool is the aligned block
         around them instead of the next free block, so nothing locked moves when
         the hub or another environment grows. Whatever no longer fits around the
         locked ranges goes to an extra pool for that environment.               */
      const f = state.azure.headroom ? 2 : 1;
      const taken = hubEnd > regionBase ? [{ base: regionBase, end: hubEnd }] : [];   // hub + every pool block
      const envOrder = [];
      const byEnv = {};
      spokesIn.forEach(s => {
        if (s.badPin) return;
        const e = slug(s.env, "prod");
        if (!byEnv[e]) { byEnv[e] = []; envOrder.push(e); }
        byEnv[e].push(s);
      });
      const envs = envOrder.map(e => {
        const list = byEnv[e];
        const need = list.reduce((a, s) => a + SIZE[s.size].bytes, 0);
        const slotMax = Math.max(...list.map(s => SIZE[s.size].bytes));
        return { e, list, sizeP: Math.max(nextPow2(need * f), slotMax),
                 pins: list.filter(s => s.pin).sort((a, b) => a.pin.base - b.pin.base), blocks: [] };
      });
      const allPins = envs.flatMap(x => x.pins.map(s => ({ base: s.pin.base, end: s.pin.end, e: x.e })));

      /* 1 · cluster each environment's locked ranges into aligned blocks. Neighbouring
             ranges share a block when the block around both stays clear of the hub, of
             other blocks and of every other environment's locked range.               */
      envs.forEach(x => {
        x.pins.forEach(s => {
          const last = x.blocks[x.blocks.length - 1];
          if (last) {
            const c = C.coveringPrefix(last.lo, s.pin.end);
            const cand = { base: c.base, end: c.base + C.sizeOf(c.prefix) };
            const blocked = taken.some(o => overlapIv(o, cand)) || x.blocks.slice(0, -1).some(o => overlapIv(o, cand)) ||
              allPins.some(p => p.e !== x.e && overlapIv(p, cand));
            if (!blocked) { last.base = cand.base; last.end = cand.end; return; }
          }
          x.blocks.push({ lo: s.pin.base, base: s.pin.base, end: s.pin.end });
        });
      });
      envs.forEach(x => taken.push(...x.blocks));
      /* 2 · grow the largest block of each anchored environment toward the size the
             environment needs, as far as its neighbours allow                        */
      envs.forEach(x => {
        if (!x.blocks.length) return;
        const b0 = x.blocks.reduce((a, b) => (b.end - b.base > a.end - a.base ? b : a));
        for (let size = Math.min(x.sizeP, master.size); size > b0.end - b0.base; size /= 2) {
          const base = Math.floor(b0.lo / size) * size;
          const cand = { base, end: base + size };
          const blocked = taken.some(o => o !== b0 && overlapIv(o, cand)) || allPins.some(p => p.e !== x.e && overlapIv(p, cand));
          if (!blocked) { b0.base = base; b0.end = base + size; break; }
        }
      });

      /* 3 · floating pools take the next free aligned block after the hub */
      let cursor = hubEnd;
      const floatBlock = (sizeP) => {
        const pfx = C.prefixForSize(sizeP);
        let base = C.alignUp(cursor, pfx);
        for (let o = taken.find(t => overlapIv(t, { base, end: base + sizeP })); o; o = taken.find(t => overlapIv(t, { base, end: base + sizeP }))) {
          base = C.alignUp(o.end, pfx);
        }
        const blk = { base, end: base + sizeP };
        taken.push(blk);
        cursor = base + sizeP;
        return blk;
      };
      const plural = (n) => `${n} spoke${n === 1 ? "" : "s"}`;
      const headroomNote = state.azure.headroom ? " · ≈2× headroom" : "";
      /* small blocks bottom-up (larger first), /20 and bigger top-down: the pre-lock order */
      const fill = (list, envPools) => {
        const left = [];
        const put = (s, fromTop) => {
          const pfx = SIZE[s.size].prefix;
          if (s.pin) { pushAlloc(s.home, s, s.pin.base, pfx); return; }
          for (const p of envPools) {
            const b = freeSlot(p, pfx, fromTop);
            if (b !== null) { pushAlloc(p, s, b, pfx); occupy(p, b, pfx); return; }
          }
          left.push(s);
        };
        list.filter(s => SIZE[s.size].prefix > 20)
            .sort((a, b) => SIZE[a.size].prefix - SIZE[b.size].prefix)
            .forEach(s => put(s, false));
        list.filter(s => SIZE[s.size].prefix <= 20).forEach(s => put(s, true));
        return left;
      };
      const exhausted = (e, s) => err(`Pool "${e}" exhausted`, `${SIZE[s.size].label} spoke ${s.vnetName} does not fit, enable headroom or enlarge the supernet.`);

      envs.forEach(x => {
        let envPools;
        if (x.blocks.length) {
          envPools = x.blocks.map((b, i) => poolObj(i ? `${x.e}-${i + 1}` : x.e,
            i ? `Environment: ${x.e} (${i + 1})` : `Environment: ${x.e}`,
            b.base, C.prefixForSize(b.end - b.base), "anchored by locked spokes"));
          x.pins.forEach(s => {
            s.home = envPools.find(p => C.contains(p.base, p.prefix, s.pin.base, s.pin.prefix));
            occupy(s.home, s.pin.base, s.pin.prefix);
          });
        } else {
          const b = floatBlock(x.sizeP);
          envPools = [poolObj(x.e, `Environment: ${x.e}`, b.base, C.prefixForSize(x.sizeP), `right-sized for ${plural(x.list.length)}${headroomNote}`)];
        }
        const left = fill(x.list, envPools);
        if (left.length && !x.blocks.length) left.forEach(s => exhausted(x.e, s));
        if (left.length && x.blocks.length) {
          const need = left.reduce((a, s) => a + SIZE[s.size].bytes, 0);
          const slotMax = Math.max(...left.map(s => SIZE[s.size].bytes));
          const size2 = Math.max(nextPow2(need * f), slotMax);
          const b = floatBlock(size2);
          const more = poolObj(`${x.e}-${envPools.length + 1}`, `Environment: ${x.e} (${envPools.length + 1})`, b.base, C.prefixForSize(size2),
            `${plural(left.length)} that did not fit around the locked ranges${headroomNote}`);
          fill(left, [more]).forEach(s => exhausted(x.e, s));
          envPools.push(more);
        }
        pools.push(...envPools);
      });
      spokeAreaEnd = Math.max(hubEnd, ...taken.map(o => o.end));
    }
    plan.pools = pools;
    plan.growth = growth;
    const allAllocs = pools.flatMap(p => p.allocs);
    const totalSpokes = allAllocs.length;
    const onlineAllocs = allAllocs.filter(a => a.type === "online");

    /* ── sandbox VNets (CAF: isolated, never peered, never routed) ──
       They take no address from the plan. Every sandbox reuses one
       non-routable block kept clear of the supernet and of every on-prem
       prefix, so a sandbox range can never be mistaken for a routed one. */
    plan.sandbox = null;
    if (sandboxIn.length) {
      const cand = ["100.64.0.0/16", "100.127.0.0/16", "172.31.0.0/16", "192.168.0.0/16", "10.255.0.0/16"].map(c => C.parseCidr(c));
      const clear = (b) => !C.overlaps(master.base, master.prefix, b.base, b.prefix) &&
        !onprem.some(o => C.overlaps(o.base, o.prefix, b.base, b.prefix));
      const free = cand.find(clear);
      const blk = free || cand[0];
      plan.sandbox = {
        block: blk.normalized,
        vnets: sandboxIn.map(s => {
          const pfx = Math.max(SIZE[s.size].prefix, blk.prefix);
          return { id: s.id, label: s.label, env: s.env, sizeKey: s.size, type: "sandbox",
                   name: s.vnetName, nameBase: s.nameBase, cidr: C.cidr(blk.base, pfx), base: blk.base, prefix: pfx,
                   size: SIZE[s.size].label, template: SIZE[s.size].template };
        }),
      };
      info(`${sandboxIn.length} sandbox VNet${sandboxIn.length === 1 ? "" : "s"} kept isolated`,
        `${sandboxIn.map(s => s.vnetName).join(", ")}: not peered to the hub, no route table, no gateway, and not counted against the peering, route or ExpressRoute limits (CAF sandbox landing zones). ` +
        `Each one reuses the non-routable range ${blk.normalized}${free ? ", which is outside the supernet and every on-prem prefix" : ""}: it must never be peered or advertised. Outbound access needs the sandbox's own NAT gateway (Section 22.1.2).`,
        "spokes");
      if (!free) warn("No free non-routable block for sandbox VNets",
        `Every candidate block (${cand.map(c => c.normalized).join(", ")}) overlaps the supernet or an on-prem prefix, so ${blk.normalized} is shown only as a placeholder. Give the sandbox VNets a range that no routed network uses (Section 22.1.2).`,
        "spokes");
    }
    const envSandbox = spokesIn.filter(s => slug(s.env, "") === "sandbox");
    if (envSandbox.length) {
      warn("Sandbox environment planned as a connected spoke",
        `${envSandbox.map(s => s.vnetName).join(", ")}: the environment says sandbox, but the spoke type is ${envSandbox.length === 1 ? (envSandbox[0].type === "online" ? "Online" : "Corp") : "Corp or Online"}, so it is peered to the hub and routed to on-premises. ` +
        "CAF keeps sandbox subscriptions isolated from landing zones. Set the spoke type to Sandbox, or rename the environment if this is a governed non-production workload (Section 22.1.2).",
        "spokes");
    }

    const masterEnd = master.base + master.size;
    if (spokeAreaEnd > masterEnd) {
      const cover = C.coveringPrefix(master.base, spokeAreaEnd);
      err("Supernet too small for this design",
        `The plan needs ${C.fmt(spokeAreaEnd - master.base)} addresses but ${master.normalized} holds ${C.fmt(master.size)}. Use at least a /${cover.prefix}.`);
    }

    plan.region2 = null;
    if (state.azure.reserveRegion2) {
      if (mode === "reference") {
        const r2Base = regionBase + C.sizeOf(13);
        if (r2Base + C.sizeOf(13) <= masterEnd) plan.region2 = { cidr: C.cidr(r2Base, 13), size: C.sizeOf(13) };
        else info("No room for Region 2", `A second /13 does not fit inside ${master.normalized}, the v${V.ipPlan} pattern consumes a full /12 for two regions.`);
      } else {
        const span = spokeAreaEnd - master.base;
        const cover = C.coveringPrefix(master.base, spokeAreaEnd);
        const r2Base = C.alignUp(spokeAreaEnd, cover.prefix);
        if (span > 0 && r2Base + C.sizeOf(cover.prefix) <= masterEnd) {
          plan.region2 = { cidr: C.cidr(r2Base, cover.prefix), size: C.sizeOf(cover.prefix) };
        } else if (span > 0) {
          info("No room for Region 2", "An identical second-region block does not fit in the remaining supernet space.");
        }
      }
    }

    /* spoke template tiers, instantiated per spoke as snet-/nsg-<tier>-<spoke>-<env>-<region> */
    plan.templates = {
      std22: [
        { tier: "web", off: 0, prefix: 25, purpose: "Web tier" },
        { tier: "app", off: 128, prefix: 25, purpose: "Application tier" },
        { tier: "data", off: 256, prefix: 25, purpose: "Database tier" },
        { tier: "pe", off: 384, prefix: 26, purpose: "Private Endpoints" },
        { tier: "reserved", off: 448, prefix: 26, purpose: "Future use", reserved: true },
        { tier: "(upper /23)", off: 512, prefix: 23, purpose: "Expansion: extra tiers / AKS pools / PE growth", reserved: true },
      ],
      std24: [
        { tier: "workload", off: 0, prefix: 26, purpose: "Combined web/app tier" },
        { tier: "data", off: 64, prefix: 26, purpose: "Database tier" },
        { tier: "pe", off: 128, prefix: 27, purpose: "Private Endpoints" },
        { tier: "reserved", off: 160, prefix: 27, purpose: "Future use", reserved: true },
        { tier: "reserved2", off: 192, prefix: 26, purpose: "Future use", reserved: true },
      ],
      large20: [
        { tier: "(workload-defined)", off: 0, prefix: 20, purpose: "AKS (Azure CNI), AVS, big data, size subnets from the service's documented IP consumption (Section 4.1.1)" },
      ],
      /* Online archetype: the workload's own Application Gateway (WAF) lives in the spoke,
         in a dedicated subnet with its own route table (`rt: "appgw"`) and NSG            */
      "std22-online": [
        { tier: "web", off: 0, prefix: 25, purpose: "Web tier" },
        { tier: "app", off: 128, prefix: 25, purpose: "Application tier" },
        { tier: "data", off: 256, prefix: 25, purpose: "Database tier" },
        { tier: "pe", off: 384, prefix: 26, purpose: "Private Endpoints" },
        { tier: "reserved", off: 448, prefix: 26, purpose: "Future use", reserved: true },
        { tier: "appgw", off: 512, prefix: 24, purpose: "Application Gateway v2 (WAF), dedicated subnet at the recommended /24", rt: "appgw" },
        { tier: "(upper /24)", off: 768, prefix: 24, purpose: "Expansion: extra tiers / AKS pools / PE growth", reserved: true },
      ],
      "std24-online": [
        { tier: "workload", off: 0, prefix: 26, purpose: "Combined web/app tier" },
        { tier: "data", off: 64, prefix: 26, purpose: "Database tier" },
        { tier: "pe", off: 128, prefix: 27, purpose: "Private Endpoints" },
        { tier: "reserved", off: 160, prefix: 27, purpose: "Future use", reserved: true },
        { tier: "appgw", off: 192, prefix: 26, purpose: "Application Gateway v2 (WAF), dedicated subnet. A /26 is below the recommended /24 (about 58 instances at most): use a Medium spoke for full autoscale headroom", rt: "appgw" },
      ],
      "large20-online": [
        { tier: "(workload-defined)", off: 0, prefix: 20, purpose: "Workload-defined, including a dedicated /24 for Application Gateway v2 (WAF) with RT-Spoke-AppGateway and NSG-Spoke-AppGateway (Section 4.2)" },
      ],
    };

    /* ════════ 8 · MASTER ALLOCATION TABLE ════════ */
    const masterRows = [];
    masterRows.push({ name: "Master supernet", cidr: master.normalized, addresses: master.size, kind: "master", note: "All Azure Landing Zone networks" });
    if (mode === "reference") {
      masterRows.push({ name: "Region 1", cidr: C.cidr(regionBase, 13), addresses: C.sizeOf(13), kind: "region", note: `Primary region, ${region}` });
      masterRows.push({ name: "├─ Platform Landing Zone", cidr: C.cidr(regionBase, 16), addresses: 65536, kind: "block", note: `${hubTight ? `${hub.name} declares only the space in use, ${hub.prefixes.join(" + ") || "no prefix"} = ${C.fmt(hub.declared)} addresses` : `${hub.name} declares ${hub.prefixes.length} × /19 = ${C.fmt(hub.declared)} addresses`}; remainder plan-reserved (Section 3.0)` });
      masterRows.push({ name: "├─ Platform VNets", cidr: C.cidr(regionBase + 65536, 16), addresses: 65536, kind: "block", note: "Identity and Management, each in its own VNet peered to the hub; remainder plan-reserved (Section 3.4)" });
      platformVnets.forEach(v => masterRows.push({ name: `&nbsp;&nbsp;&nbsp;&nbsp;${v.name}`, cidr: v.cidr, addresses: v.declared, kind: "pool", note: `${v.label}, ${v.subnets.filter(x => !x.reserved).length} active subnet${v.subnets.filter(x => !x.reserved).length === 1 ? "" : "s"}` }));
      masterRows.push({ name: "├─ Reserved, platform growth", cidr: growth.cidr, addresses: growth.size, kind: "reserved", note: "Second hub / further platform VNets; never assign to spokes (Section 2)" });
      masterRows.push({ name: "└─ Application Landing Zones", cidr: C.cidr(regionBase + 4 * 65536, 14), addresses: C.sizeOf(14), kind: "block", note: "Size-based pools below, environment lives in the name, not the pool" });
      pools.forEach(p => masterRows.push({ name: `&nbsp;&nbsp;&nbsp;&nbsp;${p.name} pool`, cidr: p.cidr, addresses: p.size, kind: "pool", note: p.note }));
    } else {
      if (hub.prefixes.length) masterRows.push({ name: hub.name, cidr: hub.prefixes[0], addresses: hub.declared, kind: "block", note: "Right-sized; extend online later (peering resync per change, Section 2.2)" });
      platformVnets.forEach(v => masterRows.push({ name: v.name, cidr: v.cidr, addresses: v.declared, kind: "block", note: `${v.label} platform VNet, peered to the hub (Section 3.4)` }));
      pools.forEach(p => masterRows.push({ name: `${p.name} pool`, cidr: p.cidr, addresses: p.size, kind: "block", note: `${p.allocs.length} spokes · ${p.note}` }));
    }
    if (plan.region2) masterRows.push({ name: "Region 2 (reserved)", cidr: plan.region2.cidr, addresses: plan.region2.size, kind: "reserved", note: "Deploy with the identical internal template (Section 2.1)" });
    const masterEnd2 = master.base + master.size;
    const freeStart = mode === "reference" ? (plan.region2 ? regionBase + 2 * C.sizeOf(13) : regionBase + C.sizeOf(13)) : (plan.region2 ? null : spokeAreaEnd);
    if (freeStart !== null && freeStart < masterEnd2) {
      masterRows.push({ name: "Unallocated", cidr: `${C.intToIp(freeStart)} – ${C.intToIp(masterEnd2 - 1)}`, addresses: masterEnd2 - freeStart, kind: "free", note: "Future regions, reserve in IPAM before use (Section 2)" });
    }
    plan.masterRows = masterRows;

    /* ════════ 9 · ROUTE TABLES ════════ */
    /* Azure picks routes by LONGEST PREFIX MATCH across all
       sources first; "UDR beats system" applies only at IDENTICAL
       prefixes. Peering creates one system route per remote VNet
       prefix, so summary UDRs (To-Hub /16, To-Spokes /14) silently
       lose to the /19 hub prefixes and the /22–/24 spoke prefixes.
       Every route that must override a peering route is therefore
       emitted with the EXACT prefix of the peered VNet:
       · spoke→hub steering uses the hub's declared prefixes;
       · hub-side steering toward spokes uses one route per spoke.    */
    const rts = [];
    const spokesPrefixes = mode === "reference"
      ? [C.cidr(regionBase + 4 * 65536, 14)]
      : pools.map(p => p.cidr);
    const va = "Virtual Appliance";

    /* NVA management subnet: on-prem admin sessions must enter through the
       same inspector their replies return through (RT-NVA-Mgmt sends
       To-OnPremises to the East-West hop). Without this route the forward
       leg rides the intra-VNet system route while the reply is steered into
       the inspector, a one-sided flow a stateful firewall drops.          */
    const mgmtNets = isNVA ? [S.nvam && { route: "To-NVA-Mgmt", cidr: S.nvam.cidr, name: "Subnet-NVA-Management" },
                              mgmtSplit && S.nvamew && { route: "To-NVA-Mgmt-EW", cidr: S.nvamew.cidr, name: "Subnet-NVA-Management-EW" }].filter(Boolean) : [];
    const nvaMgmtRoutes = (to) => mgmtNets.map(m => route(m.route, m.cidr, va, to));

    const onpremRoutes = (hop) => onprem.map((o, i) =>
      route(onprem.length > 1 ? `To-OnPremises-${i + 1}` : "To-OnPremises", o.cidr, va, `${hop.ip} (${hop.label})`));

    /** one exact-prefix route per spoke VNet, equal prefix ties beat the
        peering system route. Scales to ~400 routes per table (1,000
        with AVNM-managed route tables).                                  */
    /* platform VNets are peered to the hub exactly like spokes, so
       hub-side tables need their exact prefix as well                             */
    const perPlatform = (toStr, except) => platformVnets.filter(v => v.key !== except).map(v => route(`To-${v.nameBase}`, v.cidr, va, toStr));
    const perSpoke = (toStr) => [...perPlatform(toStr), ...allAllocs.map(a => route(`To-${a.nameBase}`, a.cidr, va, toStr))];
    /* where identity / management clients come from, for NSG sources */
    const platSrc = platformVnets.map(v => v.cidr).join(", ");
    const hasPlat = platformVnets.length > 0;


    /* East-West / single-tier NVAs and chain bookkeeping */
    const ewTierKey = arch === "single" ? "fw" : "ew";
    const ewTierObj = tiers.find(t => t.key === ewTierKey);
    const ewChainedG = ewTierObj ? ewTierObj.groups.filter(g => !g.standalone) : [];
    const ewLastG = ewChainedG.length ? ewChainedG[ewChainedG.length - 1] : null;
    const nsTierObj = tiers.find(t => t.key === (arch === "single" ? "fw" : "ns"));
    const nsChainedG = nsTierObj && arch !== "single" ? nsTierObj.groups.filter(g => !g.standalone) : [];
    /* post-SNAT source seen by destinations of inspected lateral traffic:
       the LAST East-West chain NVA group's internal subnet (or the
       firewall subnet when Azure Firewall is the lateral engine)        */
    /* A chained Azure Firewall on a lateral path must translate too (always-SNAT), or the reply
       would go around it and it would drop the flow. When it closes the chain, destinations
       therefore see AzureFirewallSubnet; otherwise the last NVA group's internal subnet.      */
    const fwClosesLateral = chainLateral && chainPos === chainLast && !!S.azfw;
    const ewSnatRange = ewEngine === "nva" ? (fwClosesLateral ? S.azfw.cidr : (ewLastG && ewLastG.intSubnet))
      : (ewEngine === "azfw" ? (S.azfw && S.azfw.cidr) : null);
    /* every NVA internal subnet a spoke may need to reach directly
       (SNAT/DNAT return paths must bypass the inspection ILBs)          */
    const directReturnSubnets = [];
    [ewTierObj, arch !== "single" ? nsTierObj : null].forEach(t => {
      if (!t) return;
      t.groups.forEach(g => {
        if (g.intSubnet && !directReturnSubnets.includes(g.intSubnet)) directReturnSubnets.push(g.intSubnet);
      });
    });

    if (arch !== "none" && nsHop && ewHop) {
      const nsTo = `${egressHop.ip} (${egressHop.label})`;
      const ewTo = `${lateralHop.ip} (${lateralHop.label})`;
      const tierNsTo = `${nsHop.ip} (${nsHop.label})`;

      if (wantGw) {
        const r = [];
        r.push(...perSpoke(ewTo));
        r.push(...nvaMgmtRoutes(ewTo));
        rts.push({ name: "RT-GatewaySubnet", appliesTo: "GatewaySubnet", bgp: "Enabled", required: true, routes: r,
          note: "On-prem traffic arriving via VPN/ER is steered through the East-West inspector before reaching spokes or platform services. One route per spoke with the spoke's EXACT prefix, an equal-prefix UDR overrides the peering system route, a /14 summary would not (Section 7.0). " +
                (isNVA && S.nvam ? "To-NVA-Mgmt keeps on-prem admin sessions to the NVA management subnet symmetric with the replies RT-NVA-Mgmt steers back through the inspector (Section 7.7). " : "") +
                "Platform routes name only the subnets that host platform services, never the whole hub VNet or the GatewaySubnet's own range, which would capture the gateways' control traffic. 0.0.0.0/0 is NOT permitted here; BGP propagation must stay enabled." });
      }

      {
        const r = [route("To-Internet", "0.0.0.0/0", va, nsTo), ...perPlatform(ewTo)];
        spokesPrefixes.forEach((p, i) => r.push(route(spokesPrefixes.length > 1 ? `To-OtherSpokes-${i + 1}` : "To-OtherSpokes", p, va, ewTo)));
        r.push(...onpremRoutes(lateralHop));
        rts.push({ name: "RT-Spoke-Workloads", appliesTo: `every spoke subnet, instantiated per spoke as rt-<spoke>-<env>-${region}`, bgp: "Disabled", routes: r,
          note: "The hub holds connectivity only, so no route points at it: the DNS endpoints, Bastion and the inspectors' own addresses are reached over the peering system route and answer the same way. No direct-return exemption route is needed. Platform VNets are not peered to spokes, so they are reached through the inspector like any other spoke (Section 3.4)." });
      }

      /* ── Azure Firewall chain-slot route table ── */
      if (chain && chainPos < chainLast) {
        const elems = chainElems(chain === "fw" ? "fw" : chain);
        const fwIdx = elems.findIndex(e2 => e2.kind === "fw");
        const nxt = fwIdx >= 0 && elems[fwIdx + 1] ? elems[fwIdx + 1] : null;
        const to = nxt ? `${nxt.hop.ip} (${nxt.hop.label})` : tierNsTo;
        rts.push({
          name: "RT-AzureFirewallSubnet", appliesTo: "AzureFirewallSubnet", bgp: "Disabled",
          routes: chain === "ns"
            ? [route("To-Internet-via-NVA", "0.0.0.0/0", va, to)]
            : chain === "fw"
            ? [
                route("To-Internet-via-NVA", "0.0.0.0/0", va, to),
                ...perSpoke(to),
                ...nvaMgmtRoutes(to),
                ...onprem.map((o, i) => route(onprem.length > 1 ? `To-OnPremises-${i + 1}` : "To-OnPremises", o.cidr, va, to)),
              ]
            : [
                ...perSpoke(to),
                ...nvaMgmtRoutes(to),
                ...onprem.map((o, i) => route(onprem.length > 1 ? `To-OnPremises-${i + 1}` : "To-OnPremises", o.cidr, va, to)),
              ],
          note: `Chain hop ${chainPos}: the firewall's own subnet route table forwards to ${nxt ? nxt.label : "the next group"} (hop ${chainPos + 1}), fabric-routed, no appliance tricks. Spoke routes use exact prefixes to override peering routes. BGP propagation disabled. AzureFirewallManagementSubnet must keep Azure-managed routing (no UDR).`,
        });
      } else if (chain) {
        info("Azure Firewall is the last chain hop",
          chain === "ew"
            ? "No RT-AzureFirewallSubnet needed, the firewall delivers to destinations via VNet system/peering routes. The preceding group's chain-segment route table steers its inspected lateral traffic to the firewall's private IP."
            : "No RT-AzureFirewallSubnet needed, the firewall egresses to Internet natively (SNAT to its public IP). The preceding group's chain-segment route table steers internet-bound traffic to the firewall's private IP.");
      }

      /* ── North-South tier (dual): per-segment cascade ── */
      if (nsEngine === "nva" && arch !== "single" && nsTierObj) {
        rts.push({ name: "RT-NS-External", appliesTo: FW_EXT, bgp: "Disabled", routes: [
          ...perSpoke(tierNsTo),
        ], note: "Defensive cascade, not a loop: a stray internal-destined packet egressing the external NIC is re-entered at the chain entry for inspection. Exact spoke prefixes, summaries would lose to peering routes (Section 7.2)." });

        const nsElems = chainElems("ns");
        nsChainedG.forEach(g => {
          const p = nsElems.findIndex(e2 => e2.kind === "nva" && e2.group === g);
          const nxt = nsElems[p + 1] || null;
          const isBase = g.chainIdx === 1;
          const rtName = isBase ? "RT-NS-Internal" : `RT-NS-Internal-${g.chainIdx}`;
          /* a hop that also serves inbound passes workload-bound traffic to the next inbound hop.
             Hop 1 never does: it returns outbound replies to the workloads directly.          */
          const inFwd = !isBase && g.inNext ? perSpoke(`${g.inNext.hop.ip} (${g.inNext.hop.label})`) : [];
          rts.push({
            name: rtName, appliesTo: g.intName, bgp: "Disabled",
            routes: [...(nxt ? [route("To-NextChainHop", "0.0.0.0/0", va, `${nxt.hop.ip} (${nxt.hop.label})`)] : []), ...inFwd],
            note: (nxt
              ? `Chain segment ${p + 1}: inspected internet-bound traffic continues to ${nxt.label} (fabric-routed per-subnet UDR, Section 19). Returns toward Azure clients use specific destinations and bypass this 0.0.0.0/0 via LPM.`
              : inFwd.length ? "Last chain segment: internet-bound replies leave via the external NIC using system routing, no 0.0.0.0/0 here."
              : "Last chain segment: internet-bound replies leave via the external NIC using system routing, no 0.0.0.0/0 here, and no To-Spokes route: deliveries toward spokes use the peering system routes directly; a route back into the East-West ILB would create one-sided flows that a stateful inspector drops (Section 7.3). Kept (empty) so BGP propagation stays disabled on the subnet.") +
              (inFwd.length ? ` Inbound hop ${g.inIdx}: workload-bound traffic continues to ${g.inNext.display}, the next inbound hop, one exact route per VNet (Section 19.4).`
                : g.inMember && !isBase ? ` Inbound hop ${g.inIdx}, the last: it delivers to the workload over the peering, so no workload route here.` : ""),
          });
        });
      }

      /* ── East-West tier: entry anchor + forward subnet + segments ── */
      if (ewEngine === "nva" && arch !== "single" && ewTierObj) {
        if (ewExtOn) rts.push({ name: "RT-EW-External", appliesTo: "Subnet-EW-External", bgp: "Disabled", routes: [
          route("To-Internet", "0.0.0.0/0", va, nsTo),
        ], note: "No data-plane traffic uses this NIC. The one route gives it an explicit, inspected way out, because default outbound access is retired; everything else follows system routes (Section 7.4)." });

        const ewElems = chainElems("ew");
        const lateralPrefixes = (to) => [
          ...perSpoke(to),
          ...nvaMgmtRoutes(to),
          ...onprem.map((o, i) => route(onprem.length > 1 ? `To-OnPremises-${i + 1}` : "To-OnPremises", o.cidr, va, to)),
        ];

        ewChainedG.forEach(g => {
          const p = ewElems.findIndex(e2 => e2.kind === "nva" && e2.group === g);
          const nxt = ewElems[p + 1] || null;
          const isBase = g.chainIdx === 1;
          if (isBase) {
            /* group 1's In subnet keeps the base anchor semantics:
               deliveries/returns toward clients, BGP on for on-prem    */
            rts.push({ name: "RT-EW-Internal", appliesTo: "Subnet-EW-Internal", bgp: "Enabled", routes: [], note: "Group 1's client-facing subnet: returns and deliveries leave here over the peering system routes, and on-premises is reached over the prefixes the gateway propagates, which is why propagation stays on. No route is needed: a peering route is preferred over a propagated one even when that one is more specific (Section 7.5)." });
            if (nxt && S.ewintfwd) {
              rts.push({ name: "RT-EW-Forward", appliesTo: "Subnet-EW-Forward", bgp: "Disabled",
                routes: lateralPrefixes(`${nxt.hop.ip} (${nxt.hop.label})`),
                note: `Group 1's forward subnet: inspected lateral traffic continues to ${nxt.label} via fabric-routed UDRs (exact spoke prefixes override peering, Section 19.5). Kept separate from the client-facing subnet so forward steering can never capture group 1's return traffic.` });
            }
          } else if (nxt) {
            rts.push({ name: `RT-EW-Internal-${g.chainIdx}`, appliesTo: g.intName, bgp: "Disabled",
              routes: lateralPrefixes(`${nxt.hop.ip} (${nxt.hop.label})`),
              note: `Chain segment ${p + 1}: inspected lateral traffic continues to ${nxt.label} (fabric-routed per-subnet UDR, Section 19). Returns toward the previous segment use hub-internal destinations and are delivered by system routes.` });
          } else {
            rts.push({ name: `RT-EW-Internal-${g.chainIdx}`, appliesTo: g.intName, bgp: "Enabled", routes: [], note: "Last chain segment: delivers to destinations over the peering system routes, no route needed. BGP enabled so on-prem-bound deliveries reach the gateway (Section 7.5)." });
          }
        });
      }

      /* ── single tier: combined N-S + E-W cascade ── */
      if (arch === "single" && nsTierObj) {
        rts.push({ name: "RT-FW-External", appliesTo: FW_EXT, bgp: "Disabled", routes:
          perSpoke(ewTo),
          note: "Defensive: internal-destined packets leaking out the external NIC are steered back through the chain entry for inspection. Exact spoke prefixes." });

        const fwElems = chainElems("fw");
        const fwChainedG = nsTierObj.groups.filter(g => !g.standalone);
        const allPrefixes = (to) => [
          route("To-Internet-Chain", "0.0.0.0/0", va, to),
          ...perSpoke(to),
          ...nvaMgmtRoutes(to),
          ...onprem.map((o, i) => route(onprem.length > 1 ? `To-OnPremises-${i + 1}` : "To-OnPremises", o.cidr, va, to)),
        ];
        fwChainedG.forEach(g => {
          const p = fwElems.findIndex(e2 => e2.kind === "nva" && e2.group === g);
          const nxt = fwElems[p + 1] || null;
          const isBase = g.chainIdx === 1;
          if (isBase) {
            rts.push({ name: "RT-FW-Internal", appliesTo: FW_INT, bgp: "Enabled", routes: [], note: "The NVA delivers over the peering system routes, never back through its own ILB, so the table carries no route. BGP enabled for the on-prem return path (Section 7.5)." });
            if (nxt && S.nsintfwd) {
              rts.push({ name: "RT-FW-Forward", appliesTo: "Subnet-FW-Forward", bgp: "Disabled",
                routes: allPrefixes(`${nxt.hop.ip} (${nxt.hop.label})`),
                note: `Group 1's forward subnet: all inspected traffic continues to ${nxt.label} via fabric-routed UDRs (Section 19).` });
            }
          } else if (nxt) {
            rts.push({ name: `RT-FW-Internal-${g.chainIdx}`, appliesTo: g.intName, bgp: "Disabled",
              routes: allPrefixes(`${nxt.hop.ip} (${nxt.hop.label})`),
              note: `Chain segment ${p + 1}: continues to ${nxt.label} (fabric-routed per-subnet UDR, Section 19).` });
          } else {
            rts.push({ name: `RT-FW-Internal-${g.chainIdx}`, appliesTo: g.intName, bgp: "Enabled", routes: [], note: "Last chain segment: lateral deliveries over the peering system routes, no route needed; internet egress via the external NIC (system routing). BGP enabled for on-prem deliveries." });
          }
        });
      }

      /* one table per platform VNet. These VNets are peered only to the
         hub, so the spoke pools can be routed as summaries (no peering route competes)
         and the hub itself is reached over the peering route.                         */
      platformVnets.forEach(v => {
        rts.push({ name: `RT-Platform-${v.label}`, appliesTo: `every subnet of ${v.name}, deployed as ${v.rtName}`, bgp: "Disabled", routes: [
          route("To-Internet", "0.0.0.0/0", va, nsTo),
          ...perPlatform(ewTo, v.key),
          ...spokesPrefixes.map((p2, i) => route(spokesPrefixes.length > 1 ? `To-Spokes-${i + 1}` : "To-Spokes", p2, va, ewTo)),
          ...onpremRoutes(lateralHop),
          ...(v.subnets.some(x => x.key === "jump" && !x.reserved) ? nvaMgmtRoutes(ewTo) : []),
        ], note: `${v.name} is peered only to the hub. Spokes, the other platform VNet and on-premises are reached through the East-West inspector, and hub-side tables carry this VNet's exact prefix, so the return leg crosses the same hop (Section 6.7). No route points at the hub: DNS endpoints, Bastion and the inspectors' own addresses use the peering route. ` +
                 (isNVA && S.nvam && v.subnets.some(x => x.key === "jump" && !x.reserved) ? "To-NVA-Mgmt keeps admin sessions from the jump servers to the NVA management subnet symmetric with the replies RT-NVA-Mgmt steers back through the inspector. " : "") +
                 "(Section 3.4)" });
      });

      /* inbound-only groups with a subnet of their own (North-South and the single tier) */
      if (nsTierObj) nsTierObj.groups.filter(g => g.inbound && /^nsin\d+$/.test(g.intKey)).forEach(g => {
        rts.push({
          name: g.intName.replace(/^Subnet-/, "RT-"), appliesTo: g.intName, bgp: "Disabled",
          routes: g.inNext ? perSpoke(`${g.inNext.hop.ip} (${g.inNext.hop.label})`) : [],
          note: g.inNext
            ? `Inbound hop ${g.inIdx}: workload-bound traffic continues to ${g.inNext.display}, the next inbound hop, one exact route per VNet so each wins over its peering route. Replies return to this hop's own NIC address, which no route here covers (Section 19.4).`
            : `Inbound hop ${g.inIdx}, the last: it delivers to the workload over the peering system routes, so there is no route here. Kept (empty) so BGP propagation stays disabled on the subnet (Section 19.4).`,
        });
      });

      if (isNVA) {
        rts.push({ name: "RT-NVA-Mgmt", appliesTo: mgmtNets.map(m => m.name).join(", ") || "Subnet-NVA-Management", bgp: "Disabled", routes: [
          ...(mgmtOob ? [] : [route("To-Internet", "0.0.0.0/0", va, nsTo)]),
          ...onpremRoutes(lateralHop),
          ...perSpoke(ewTo),
        ], note: (mgmtOob
          ? "Out-of-band management egress: this table carries no 0.0.0.0/0, so licensing, updates and telemetry do not depend on the NVAs' own data plane. Give the subnet a NAT gateway (default outbound access is retired) and keep NSG-NVA-Mgmt tight. Management traffic to spokes, platform VNets and on-premises is still inspected (Section 7.7). "
          : "Management plane is inspected like any platform flow. If the vendor requires out-of-band management independent of the data-plane NVAs, remove 0.0.0.0/0 and document the exception (Section 7.7). ") +
          "On-prem admin sessions stay symmetric because RT-GatewaySubnet carries the matching To-NVA-Mgmt route: both directions cross the same inspector." });
      }

    } else if (arch === "none") {
      if (wantGw) {
        rts.push({ name: "(no route tables required)", appliesTo: "-", bgp: "-", routes: [],
          note: "System routes + VNet peering with gateway transit handle all reachability. Spokes learn on-prem prefixes via BGP automatically; spoke↔spoke needs direct peering per pair." });
      } else {
        rts.push({ name: "(no route tables required)", appliesTo: "-", bgp: "-", routes: [],
          note: "System routes handle everything. Add NAT Gateways for internet egress (default outbound access is retired)." });
      }
    }
    /* Online spokes: the Application Gateway subnet cannot share the workload route table,
       because v2 needs a direct Internet path for its management plane: 0.0.0.0/0 through a
       virtual appliance is unsupported and a BGP-learned default route breaks it. Only the
       default route differs. The private-prefix routes stay, or hub replies (DNS, Key Vault)
       would come back through an inspector that never saw the request (Section 6.7).       */
    if (onlineAllocs.length) {
      const wl = rts.find(r => r.name === "RT-Spoke-Workloads");
      const lateral = wl ? wl.routes.filter(r => r.prefix !== "0.0.0.0/0").map(r => Object.assign({}, r)) : [];
      rts.push({ name: "RT-Spoke-AppGateway", appliesTo: `Application Gateway subnet of every Online spoke, instantiated as rt-appgw-<spoke>-<env>-${region}`, bgp: "Disabled",
        routes: [route("To-Internet", "0.0.0.0/0", "Internet", "-"), ...lateral],
        note: "Application Gateway v2 must reach the Internet directly for its management plane: 0.0.0.0/0 through a virtual appliance or forced tunnelling is not supported, and a default route learned over BGP breaks it. This table pins 0.0.0.0/0 to Internet and keeps gateway route propagation off. " +
          (lateral.length
            ? "Every other route is the one RT-Spoke-Workloads carries: traffic to the platform VNets (domain controllers, Key Vault), to other spokes and to on-premises still crosses the inspector, so both legs use the same hop. Without them the replies would return through an inspector that never saw the request and be dropped. The DNS endpoints in the hub are reached directly. Only private prefixes are steered, never management-plane traffic. "
            : "There is no central inspection, so the hub is reached over the peering route. ") +
          "Backends in the same spoke are reached directly (VNet system route). Microsoft warns that UDRs on this subnet can turn backend health to Unknown: check it after associating the table (Section 7.9)." });
    }
    plan.routeTables = rts;

    plan.bgpRows = rts.filter(r => r.name && !r.name.startsWith("(")).map(r => ({
      name: r.name, bgp: r.bgp,
      reason: r.name === "RT-GatewaySubnet" ? "Required, disabling breaks the gateway (Section 8)"
        : r.name === "RT-Spoke-AppGateway" ? "Keeps a BGP-learned default route away from Application Gateway, whose management plane needs direct Internet (Section 7.9)"
        : r.bgp === "Enabled" ? "Learns the on-premises prefixes from the gateway: the inspector delivers and returns there directly"
        : r.routes.length ? "Force all traffic through inspection via explicit UDRs"
        : "Kept (empty) so BGP propagation stays disabled on the subnet",
    }));
    if (wantRS) plan.bgpRows.push({ name: "RouteServerSubnet", bgp: "N/A (Azure-managed)", reason: "No UDR or NSG supported" });

    /* ════════ 10 · NSGs ════════ */
    const nsgs = [];
    const onpremSrc = onprem.map(o => o.cidr).join(", ") || null;
    const spokesSrc = spokesPrefixes.join(", ");
    const platformSrc = mode === "reference" ? C.cidr(regionBase, 16) : hubRouteCidr;
    const bastionCidr = S.bastion && svc.bastion ? S.bastion.cidr : null;
    const bastionRule = bastionCidr ? rule(140, "AllowBastionInbound", "Inbound", bastionCidr, "Any", "22,3389", "TCP", "Allow") : null;
    /* A packet routed to an inspector keeps its own destination: the next hop of a route is
       not the packet's address. The inspector subnets' rules therefore scope the SOURCE and
       leave the destination open; a rule that named the subnet itself would match nothing
       but traffic addressed to the appliance, and DenyAllInbound would drop all transit.   */
    const TRANSIT = "Any";
    /* a design without routed spokes yet has no spoke range to admit */
    const fromSpokes = (prio, dst) => spokesSrc ? [rule(prio, "AllowFromSpokes", "Inbound", spokesSrc, dst, "Any", "Any", "Allow")] : [];
    const pairCidr = (a, b) => (a && b && b.base === a.base + 256 && a.base % 512 === 0) ? C.cidr(a.base, 23) : (a && b ? `${a.cidr}, ${b.cidr}` : null);

    if (svc.bastion) {
      nsgs.push({
        name: "NSG-Bastion", appliesTo: "AzureBastionSubnet", required: true,
        note: "Azure Bastion requires these exact rules, missing rules fail deployment. Four rules use protocol Any per the normative Microsoft summary table; do not tighten to TCP without lab validation (Section 9.1).",
        rules: [
          rule(120, "AllowHttpsInbound", "Inbound", "Internet", "*", "443", "TCP", "Allow"),
          rule(130, "AllowGatewayManagerInbound", "Inbound", "GatewayManager", "*", "443", "TCP", "Allow"),
          rule(140, "AllowAzureLoadBalancerInbound", "Inbound", "AzureLoadBalancer", "*", "443", "TCP", "Allow"),
          rule(150, "AllowBastionHostCommunication", "Inbound", "VirtualNetwork", "VirtualNetwork", "8080,5701", "Any", "Allow"),
          DENY_IN,
          rule(100, "AllowSshRdpOutbound", "Outbound", "*", "VirtualNetwork", "22,3389", "Any", "Allow"),
          rule(110, "AllowAzureCloudOutbound", "Outbound", "*", "AzureCloud", "443", "TCP", "Allow"),
          rule(120, "AllowBastionCommunication", "Outbound", "VirtualNetwork", "VirtualNetwork", "8080,5701", "Any", "Allow"),
          rule(130, "AllowHttpOutbound", "Outbound", "*", "Internet", "80", "Any", "Allow"),
          rule(4096, "DenyAllOutbound", "Outbound", "Any", "Any", "Any", "Any", "Deny"),
        ],
      });
    }

    if (wantNSNVA && S.nsext && S.nsint) {
      const extName = arch === "single" ? "NSG-FW-External" : "NSG-NS-External";
      nsgs.push({
        name: extName, appliesTo: FW_EXT,
        note: publicLbs.length
          ? `Inbound publishing through ${publicLbs[0].name}: keep only the ports the NVAs actually terminate, one per load-balancing rule. The destination is open on purpose: without Floating IP a packet arrives addressed to the NIC, with Floating IP, which several vendor templates turn on, to the public frontend address. HTTP(S) applications belong behind an Application Gateway (WAF) in an Online spoke. On-prem traffic never enters here; it arrives via the GatewaySubnet (Section 9.2).`
          : "No Internet inbound is planned through these NVAs, so nothing is allowed in: replies to outbound flows return on NSG flow state. Publishing inbound here adds a public load balancer and its rules (Section 9.2).",
        rules: publicLbs.length ? [
          rule(100, "AllowHTTPS-Inbound", "Inbound", "Internet", "Any", "443", "TCP", "Allow"),
          rule(110, "AllowHTTP-Inbound", "Inbound", "Internet", "Any", "80", "TCP", "Allow"),
          ALLOW_LB, DENY_IN,
        ] : [DENY_IN],
      });
      const intName = arch === "single" ? "NSG-FW-Internal" : "NSG-NS-Internal";
      const nsTier2 = tiers.find(t => t.key === (arch === "single" ? "fw" : "ns"));
      const nsInSubs = nsTier2 ? [...new Set(nsTier2.groups.map(g => g.intSubnet))] : [S.nsint.cidr];
      const nsInNames = nsTier2 ? [...new Set(nsTier2.groups.map(g => g.intName))] : [FW_INT];
      if (arch === "single" && S.nsintfwd) { nsInSubs.push(S.nsintfwd.cidr); nsInNames.push("Subnet-FW-Forward"); }
      const nsOwn = nsInSubs.join(", ");
      const intRules = [...fromSpokes(100, TRANSIT)];
      let prio = 110;
      if (hasPlat) { intRules.push(rule(prio, "AllowFromSharedServices", "Inbound", platSrc, TRANSIT, "Any", "Any", "Allow")); prio += 10; }
      if (nsInSubs.length > 1) {
        intRules.push(rule(115, "AllowFromChainSegments", "Inbound", nsOwn, TRANSIT, "Any", "Any", "Allow"));
      }
      if (ewEngine === "nva" && arch === "dual" && (S.ewext || !ewExtOn) && S.ewint) {
        const ewSrcs = [ewExtOn ? pairCidr(S.ewext, S.ewint) : S.ewint.cidr];
        (ewTierObj ? ewTierObj.groups : []).forEach(g => {
          if (g.intSubnet !== S.ewint.cidr && !ewSrcs.includes(g.intSubnet)) ewSrcs.push(g.intSubnet);
        });
        if (S.ewintfwd) ewSrcs.push(S.ewintfwd.cidr);
        intRules.push(rule(prio, "AllowFromEW", "Inbound", ewSrcs.join(", "), TRANSIT, "Any", "Any", "Allow")); prio += 10;
      }
      if ((ewEngine === "azfw" || chain === "ns" || chain === "fw") && S.azfw) {
        intRules.push(rule(prio, "AllowFromAzureFirewall", "Inbound", S.azfw.cidr, TRANSIT, "Any", "Any", "Allow")); prio += 10;
      }
      if (arch === "single") {
        intRules.push(rule(prio, "AllowFromPlatform", "Inbound", platformSrc, TRANSIT, "Any", "Any", "Allow")); prio += 10;
        /* the single tier is also the lateral inspector: sessions started on-premises enter here */
        if (onpremSrc) { intRules.push(rule(prio, "AllowFromOnPrem", "Inbound", onpremSrc, TRANSIT, "Any", "Any", "Allow")); prio += 10; }
      } else if (mgmtNets.length && !mgmtOob) {
        /* RT-NVA-Mgmt sends the appliances' licensing and update traffic to this tier */
        intRules.push(rule(prio, "AllowFromNvaMgmt", "Inbound", mgmtNets.map(m => m.cidr).join(", "), TRANSIT, "Any", "Any", "Allow")); prio += 10;
      }
      intRules.push(ALLOW_LB, DENY_IN);
      nsgs.push({ name: intName, appliesTo: nsInNames.join(", "),
        note: (arch === "single" ? "Entry point for all inspected traffic (ILB VIP lives here). " : "") +
              "Rules scope the source and leave the destination open: traffic routed here keeps its real destination, the Internet or a workload, never this subnet (Section 9.3). " +
              (nsInSubs.length > 1 ? "AllowFromChainSegments permits the fabric-routed hop-to-hop legs between chain-segment subnets (forward legs are new inbound flows at each hop; returns ride NSG flow state) (Section 19)." : ""),
        rules: intRules });
    }

    if (wantEWNVA && S.ewint) {
      const ewExtRules = !(ewExtOn && S.ewext) ? null : [
        ...fromSpokes(100, S.ewext.cidr),
        ...(hasPlat ? [rule(110, "AllowFromSharedServices", "Inbound", platSrc, S.ewext.cidr, "Any", "Any", "Allow")] : []),
        ...(nsEngine === "nva" && S.nsext && S.nsint ? [rule(120, "AllowFromNS", "Inbound", pairCidr(S.nsext, S.nsint), S.ewext.cidr, "Any", "Any", "Allow")] : []),
        rule(130, "AllowFromPlatform", "Inbound", platformSrc, S.ewext.cidr, "Any", "Any", "Allow"),
        ALLOW_LB, DENY_IN,
      ];
      if (ewExtRules) nsgs.push({ name: "NSG-EW-External", appliesTo: "Subnet-EW-External", rules: ewExtRules,
        note: "Management plane / future expansion only, no data-plane traffic in this design (Section 9.4)." });
      const ewInSubs = ewTierObj ? [...new Set(ewTierObj.groups.map(g => g.intSubnet))] : [S.ewint.cidr];
      const ewInNames = ewTierObj ? [...new Set(ewTierObj.groups.map(g => g.intName))] : ["Subnet-EW-Internal"];
      if (S.ewintfwd) { ewInSubs.push(S.ewintfwd.cidr); ewInNames.push("Subnet-EW-Forward"); }
      const ewDst = ewInSubs.join(", ");
      nsgs.push({
        name: "NSG-EW-Internal", appliesTo: ewInNames.join(", "),
        rules: [
          ...(ewExtOn && S.ewext ? [rule(100, "AllowFromEWExternal", "Inbound", S.ewext.cidr, ewDst, "Any", "Any", "Allow")] : []),
          ...fromSpokes(110, TRANSIT),
          ...(ewInSubs.length > 1 ? [rule(115, "AllowFromChainSegments", "Inbound", ewDst, TRANSIT, "Any", "Any", "Allow")] : []),
          ...(hasPlat ? [rule(120, "AllowFromSharedServices", "Inbound", platSrc, TRANSIT, "Any", "Any", "Allow")] : []),
          ...(chain === "ew" && S.azfw ? [rule(125, "AllowFromAzureFirewall", "Inbound", S.azfw.cidr, TRANSIT, "Any", "Any", "Allow")] : []),
          rule(130, "AllowFromPlatform", "Inbound", platformSrc, TRANSIT, "Any", "Any", "Allow"),
          /* sessions started on-premises arrive from the gateway with their own address */
          ...(onpremSrc ? [rule(135, "AllowFromOnPrem", "Inbound", onpremSrc, TRANSIT, "Any", "Any", "Allow")] : []),
          ALLOW_LB, DENY_IN,
        ],
        note: (ewHop && ewHop.kind === "ilb" ? `${ewHop.label} (${ewHop.ip}) is the single entry point for all East-West inspection: spokes, platform VNets and on-premises must be allowed in. ` : "") +
              "Rules scope the source and leave the destination open: traffic routed here keeps its real destination, another VNet or on-premises, never this subnet (Section 9.5). " +
              (ewInSubs.length > 1 ? "AllowFromChainSegments makes the hop-to-hop legs between chain-segment subnets explicit (also covered by AllowFromPlatform; kept narrow for auditability) (Section 19)." : ""),
      });
    }

    /* One NSG per VNet. An NSG belongs to one subscription, and Identity and Management are
       separate platform subscriptions, so the domain controllers and the monitoring
       collectors cannot share one object.                                              */
    const noOutNote = "No outbound rules: egress is governed at the inspector (the 0.0.0.0/0 route). Outbound allows without an outbound deny change nothing, so none are emitted; add them only together with an explicit DenyAllOutbound and the full dependency list (Section 9.6).";
    if (svc.dc && S.dc) {
      const adSrc = onpremSrc ? `${master.normalized}, ${onpremSrc}` : master.normalized;
      const r = [
        rule(100, "AllowAD-TCP", "Inbound", adSrc, S.dc.cidr, "53,88,135,389,445,464,636,3268,3269,49152-65535", "TCP", "Allow"),
        rule(105, "AllowAD-UDP", "Inbound", adSrc, S.dc.cidr, "53,88,123,389,464", "UDP", "Allow"),
      ];
      if (bastionRule) r.push(bastionRule);
      r.push(ALLOW_LB, DENY_IN);
      nsgs.push({ name: "NSG-DomainControllers", appliesTo: "Subnet-DomainControllers", rules: r,
        note: "Full AD port set incl. UDP Kerberos/DNS, RPC mapper + dynamic range, Global Catalog and W32Time, and on-prem sources, or DC replication/logons break (Section 9.6). Restrict the dynamic RPC range only if DCs pin a static port. " + noOutNote });
    }
    if (svc.mon && S.mon) {
      const r = [rule(100, "AllowMonitoring", "Inbound", master.normalized, S.mon.cidr, "443", "TCP", "Allow")];
      if (bastionRule) r.push(bastionRule);
      r.push(ALLOW_LB, DENY_IN);
      nsgs.push({ name: "NSG-Monitoring", appliesTo: "Subnet-Monitoring", rules: r,
        note: "Collectors receive on 443 from the estate. Narrow the source to the systems that really forward. " + noOutNote });
    }

    /* A chained lateral tier source-NATs at every hop (Section 19.1), so what it delivers to a
       platform or hub subnet arrives from the last hop's own range, not from the client. A
       lone group, and Azure Firewall on network rules, keep the client's address there.    */
    const viaChainSnat = ewEngine === "nva" && !!ewSnatRange && chainElems(ewTierKey).length > 1;
    const chainSnatNote = viaChainSnat ? ` This design chains the lateral inspectors, and every hop source-NATs: remote administrators arrive from ${ewSnatRange}, the last hop, so the rule admits that range and the inspectors decide who may pass (Section 19.1).` : "";

    if (svc.jump && S.jump) {
      const r = [];
      if (bastionRule) r.push(bastionRule);
      if (onpremSrc) r.push(viaChainSnat
        ? rule(100, "AllowAdminViaInspection", "Inbound", ewSnatRange, S.jump.cidr, "22,3389", "TCP", "Allow")
        : rule(100, "AllowAdminFromOnPrem", "Inbound", onpremSrc, S.jump.cidr, "22,3389", "TCP", "Allow"));
      r.push(ALLOW_LB, DENY_IN);
      nsgs.push({ name: "NSG-JumpServers", appliesTo: "Subnet-JumpServers", note: "Tighten the admin source to your PAW/management ranges, owner + expiry on any exception (guide Section 15.2)." + chainSnatNote, rules: r });
    }

    if (svc.mgmt || svc.backup) {
      const r = [];
      if (bastionRule) r.push(bastionRule);
      const mgmtSrc = [...hub.prefixes, ...platformVnets.map(v => v.cidr)].join(", ") || platformSrc;
      r.push(rule(100, "AllowFromPlatform", "Inbound", mgmtSrc, "Any", "443", "TCP", "Allow"));
      r.push(ALLOW_LB, DENY_IN);
      nsgs.push({ name: "NSG-Management", appliesTo: [svc.mgmt && "Subnet-AutomationWorkers", svc.backup && "Subnet-BackupServers"].filter(Boolean).join(", "), rules: r,
        note: "Source scoped to the declared prefixes of the hub and the platform VNets, never a plan block: least privilege over unassigned space." });
    }

    if (S.sectools && platformVnets.some(v => v.key === "security")) {
      const r = [];
      if (bastionRule) r.push(bastionRule);
      r.push(rule(100, "AllowLogCollection", "Inbound", [master.normalized, onpremSrc].filter(Boolean).join(", "), S.sectools.cidr, "514,6514", "Any", "Allow"));
      r.push(rule(110, "AllowFromPlatform", "Inbound", [...hub.prefixes, ...platformVnets.map(v => v.cidr)].join(", "), S.sectools.cidr, "443", "TCP", "Allow"));
      r.push(ALLOW_LB, DENY_IN);
      nsgs.push({ name: "NSG-Security", appliesTo: "Subnet-SecurityTools", rules: r,
        note: "A starting point for the Security subscription's own tooling. Syslog and CEF collectors for Microsoft Sentinel receive on 514 and 6514 from the estate; consoles are reached from the hub and the platform VNets. Narrow the log sources to the systems that really forward. Microsoft Sentinel and Defender for Cloud themselves need no subnet (Section 3.4)." });
    }

    if (isNVA) {
      const r = [];
      if (bastionRule) r.push(bastionRule);
      const mgmtSrcs = [S.jump && svc.jump ? S.jump.cidr : null, onpremSrc].filter(Boolean).join(", ");
      if (mgmtSrcs) r.push(rule(100, "AllowNVAMgmt", "Inbound", viaChainSnat ? ewSnatRange : mgmtSrcs, mgmtNets.map(m => m.cidr).join(", ") || "Subnet-NVA-Management", "22,443", "TCP", "Allow"));
      r.push(ALLOW_LB, DENY_IN);
      nsgs.push({ name: "NSG-NVA-Mgmt", appliesTo: mgmtNets.map(m => m.name).join(", ") || "Subnet-NVA-Management", rules: r,
        note: "Vendor consoles only from jump servers / on-prem admin ranges. VMSS tiers attach this NSG via the scale-set NIC profile." + chainSnatNote +
              (mgmtNets.length > 1 ? " The two management subnets are not admitted to each other: the tiers' management planes stay apart." : "") });
    }

    /* what a spoke NIC sees as the source of inspected traffic.
       NVA tiers SNAT toward spokes, so it is the inspectors' own ranges.
       Azure Firewall keeps the client's address on network rules (no SNAT toward
       private ranges by default) and presents its own subnet on application rules,
       DNAT and always-SNAT, so both must be admitted: the supernet (which contains
       AzureFirewallSubnet) plus on-prem. Without central inspection nothing is
       translated and the VNet tag is the scope.                                   */
    const inspectorRanges = [...new Set([ewSnatRange, ...directReturnSubnets, azfwDeployed && S.azfw ? S.azfw.cidr : null].filter(Boolean))].join(", ");
    const webSrcKind = arch === "none" || !inspectorRanges ? "vnet" : ewEngine === "azfw" ? "estate" : "inspector";
    const inspectedSrc = webSrcKind === "vnet" ? "VirtualNetwork"
      : webSrcKind === "estate" ? [master.normalized, onpremSrc].filter(Boolean).join(", ")
      : inspectorRanges;
    const spokeWeb = [
      rule(100, "AllowHTTPS", "Inbound", inspectedSrc, "ASG-WebServers", "443", "TCP", "Allow"),
      rule(110, "AllowHTTP", "Inbound", inspectedSrc, "ASG-WebServers", "80", "TCP", "Allow"),
      ...(webSrcKind === "inspector" ? [rule(115, "AllowFromOwnSpoke", "Inbound", "<own spoke VNet CIDR>", "ASG-WebServers", "80,443", "TCP", "Allow")] : []),
      rule(120, "AllowFromAppTier", "Inbound", "ASG-AppServers", "ASG-WebServers", "8080", "TCP", "Allow"),
    ];
    /* Online: the only way in is the spoke's own Application Gateway */
    const spokeWebOnline = [
      rule(100, "AllowFromAppGateway", "Inbound", "<own Application Gateway subnet>", "ASG-WebServers", "80,443", "TCP", "Allow"),
      rule(120, "AllowFromAppTier", "Inbound", "ASG-AppServers", "ASG-WebServers", "8080", "TCP", "Allow"),
    ];
    const spokeApp = [
      rule(100, "AllowFromWebTier", "Inbound", "ASG-WebServers", "ASG-AppServers", "8080,8443", "TCP", "Allow"),
      /* the former "AllowFromDataTier 1433 → app" rule was removed,
         NSGs are stateful (returns of app→data SQL sessions need no inbound
         rule) and no documented flow has the data tier initiating to the
         app tier on 1433. Dead rules widen the audit surface.            */
    ];
    const spokeData = [
      rule(100, "AllowSQL", "Inbound", "ASG-AppServers", "ASG-DataServers", "1433", "TCP", "Allow"),
      ...(svc.backup && S.backup ? [rule(110, "AllowBackupAgent", "Inbound", S.backup.cidr, "ASG-DataServers", "135,445,5718,5719,49152-65535", "TCP", "Allow")] : []),
    ];
    [spokeWeb, spokeWebOnline, spokeApp, spokeData].forEach(r => { if (bastionRule) r.push(bastionRule); r.push(ALLOW_LB, DENY_IN); });
    if (totalSpokes > 0) {
      const inst = (t) => `instantiated per spoke as nsg-${t}-<spoke>-<env>-${region}`;
      nsgs.push({ name: "NSG-Spoke-Web", appliesTo: `web tiers of Corp spokes, ${inst("web")}`, rules: spokeWeb,
        note: (webSrcKind === "vnet"
            ? "No central inspection, so nothing is translated: the source is the VirtualNetwork tag (this VNet, peered VNets and on-premises). "
            : webSrcKind === "estate"
            ? "The source is not Any. Azure Firewall network rules keep the client's own address (no SNAT toward private ranges by default), while application rules, DNAT publishing and always-SNAT present AzureFirewallSubnet, so the supernet and the on-prem prefixes are admitted. Narrow the source to AzureFirewallSubnet once the Firewall Policy forces SNAT (Section 9.7). "
            : "The source is not Any: traffic from other spokes and from on-premises reaches a spoke post-SNAT from the East-West inspector, and published Internet traffic from the North-South tier, so only the inspectors' own ranges and the spoke itself are admitted (Section 9.7). ") +
          (bastionRule ? "Rule 140 is mandatory: the custom DenyAllInbound at 4096 means the default AllowVnetInBound never fires, without it Bastion sessions are silently blocked (Section 9.7–9.9)." : "") });
      if (onlineAllocs.length) {
        nsgs.push({ name: "NSG-Spoke-Web-Online", appliesTo: `web tiers of Online spokes (the combined workload tier in Small spokes), ${inst("web")}`, rules: spokeWebOnline,
          note: "Online workloads are published only through the Application Gateway (WAF) in their own spoke, so the web tier admits the gateway subnet and nothing else. Substitute that spoke's Application Gateway subnet (Section 9.7)." });
        nsgs.push({ name: "NSG-Spoke-AppGateway", appliesTo: `Application Gateway subnet of Online spokes, ${inst("appgw")}`, required: true,
          rules: [
            rule(100, "AllowClients", "Inbound", "Internet", "<own Application Gateway subnet>", "80,443", "TCP", "Allow"),
            rule(110, "AllowGatewayManager", "Inbound", "GatewayManager", "Any", "65200-65535", "TCP", "Allow"),
            ALLOW_LB, DENY_IN,
          ],
          note: "Application Gateway v2 requires these rules: listener ports from the clients, GatewayManager on 65200-65535 for backend-health reporting, and the AzureLoadBalancer probes. No outbound rule may deny Internet: the default outbound allow must stay. Narrow the client source when Azure Front Door is the only entry (service tag AzureFrontDoor.Backend). A private frontend for internal clients needs one more rule on the listener ports, source " + inspectedSrc + " (Section 9.10)." });
      }
      nsgs.push({ name: "NSG-Spoke-App", appliesTo: `app tiers, ${inst("app")}`, rules: spokeApp, note: "" });
      nsgs.push({ name: "NSG-Spoke-Data", appliesTo: `data tiers, ${inst("data")}`, rules: spokeData, note: "" });
    }

    /* Private-endpoint subnets: one NSG per platform VNet that has one, and one template for
       the spokes. `own` marks the per-spoke template.                                    */
    {
      const peRules = (dst, own) => {
        const r = [];
        if (ewSnatRange) r.push(rule(100, "AllowFromInspection-SNAT", "Inbound", ewSnatRange, dst, "443", "TCP", "Allow"));
        /* Azure accepts priorities from 100 to 4096 */
        if (own) r.push(rule(105, "AllowFromOwnSpoke", "Inbound", "<own spoke VNet CIDR>", dst, "443", "TCP", "Allow"));
        /* platform clients reach a spoke's endpoints through the inspector, post-SNAT: rule 100.
           Only without an inspector can they arrive with their own address                    */
        if (hasPlat && (!own || !ewSnatRange)) r.push(rule(110, "AllowFromSharedServices", "Inbound", platSrc, dst, "443", "TCP", "Allow"));
        /* on-premises arrives post-SNAT like every other remote client, unless there is no inspector at all */
        if (!ewSnatRange) onprem.forEach((o, i) => r.push(rule(120 + i, `AllowFromOnPrem${onprem.length > 1 ? "-" + (i + 1) : ""}`, "Inbound", o.cidr, dst, "443", "TCP", "Allow")));
        r.push(DENY_IN);
        return r;
      };
      const snatNote = ewEngine === "azfw"
        ? "Rule 100 is AzureFirewallSubnet: it matches only when the firewall source-NATs toward private endpoints, through application rules or with SNAT forced for these subnets. Azure Firewall does not do so by default, and then the endpoint's reply also bypasses the firewall (Section 11.3). "
        : ewSnatRange ? "Rule 100 matches the post-SNAT source, the range the last lateral inspector forwards from: spokes, other platform VNets and on-premises all arrive that way, so no on-prem rule is needed (Section 11.3). " : "";
      const tail = "Extend ports beyond 443 per service (e.g., 1433 for SQL private endpoints). Requires privateEndpointNetworkPolicies = Enabled.";
      if (totalSpokes > 0) nsgs.push({ name: "NSG-Spoke-PE", appliesTo: `private-endpoint subnets of spokes, instantiated per spoke as nsg-pe-<spoke>-<env>-${region}`, rules: peRules("Subnet-PE", true),
        note: "Rule 105 carries that spoke's own VNet CIDR: traffic inside a spoke to its own private endpoints stays on the VNet system route and arrives un-SNAT'd. " + snatNote + tail });
      [["pe", "NSG-PrivateEndpoints-Platform", "Subnet-PrivateEndpoints-Platform", svc.pe && platformVnets.some(v => v.key === "management")],
       ["secpe", "NSG-PrivateEndpoints-Security", "Subnet-PrivateEndpoints-Security", platformVnets.some(v => v.key === "security")]].forEach(([k, name, subnet, on]) => {
        if (!on || !S[k]) return;
        nsgs.push({ name, appliesTo: subnet, rules: peRules(S[k].cidr, false),
          note: "Rule 110 admits the platform VNets: a client in the same VNet reaches the endpoint over the VNet system route, un-SNAT'd. " + snatNote + tail });
      });
    }
    plan.nsgs = nsgs;

    plan.asgs = [
      { name: "ASG-WebServers", purpose: "Web tier VMs", members: "IIS, Nginx, Apache" },
      { name: "ASG-AppServers", purpose: "Application tier VMs", members: "API servers, middleware" },
      { name: "ASG-DataServers", purpose: "Database tier VMs", members: "SQL Server, PostgreSQL" },
      { name: "ASG-JumpServers", purpose: "Administrative access", members: "Jump boxes" },
      { name: "ASG-DomainControllers", purpose: "AD infrastructure", members: "Domain controllers" },
    ];

    /* ════════ 11 · PEERING ════════ */
    plan.peering = {
      hubToSpoke: [
        { flag: "AllowVirtualNetworkAccess", value: "true", why: "Hub ↔ spoke VM connectivity (default)" },
        { flag: "AllowForwardedTraffic", value: "true", why: "Hub accepts forwarded traffic from spokes, kept true for symmetry/future-proofing" },
        { flag: "AllowGatewayTransit", value: hybrid ? "true" : "false", why: hybrid ? "Required, hub gateway serves the spokes" : "No gateway deployed" },
        { flag: "UseRemoteGateways", value: "false", why: "The hub owns the gateway" },
      ],
      spokeToHub: [
        { flag: "AllowVirtualNetworkAccess", value: "true", why: "Spoke ↔ hub VM connectivity (default)" },
        { flag: "AllowForwardedTraffic", value: "true", why: "REQUIRED, legalises un-SNAT'd NVA-forwarded traffic entering the spoke; without it Azure silently drops it (Section 4.3.2)" },
        { flag: "AllowGatewayTransit", value: "false", why: "Spokes host no gateway" },
        { flag: "UseRemoteGateways", value: hybrid ? "true" : "false", why: hybrid ? "Required, spoke reaches on-prem via the hub gateway" : "No gateway, must be false" },
      ],
      notes: [
        arch !== "none" ? "Direct spoke↔spoke peering is NOT permitted, all east-west traffic transits the hub inspection point (Section 4.3.3)." :
          "Without central inspection, spoke↔spoke connectivity requires explicit direct peering per pair (peering is non-transitive).",
        totalSpokes > 100 ? "At this scale manage peering + flag drift with Azure Virtual Network Manager connectivity configurations instead of per-spoke IaC (Section 4.3)." : null,
        "Hub address-space changes require a peering resync on every spoke, online, but budget it into the change window (Section 2.2).",
        platformVnets.length ? `Platform VNets (${platformVnets.map(v => v.name).join(", ")}) peer to the hub with the same flags as a spoke. They are never peered to spokes or to each other: that traffic transits the inspection point (Section 3.4).` : null,
      ].filter(Boolean),
    };

    /* ════════ 12 · DNS & PE panel ════════ */
    plan.dns = svc.dns ? {
      inbound: S.dnsin ? C.intToIp(S.dnsin.base + 4) : null,
      outbound: S.dnsout ? C.intToIp(S.dnsout.base + 4) : null,
      notes: [
        "Link every privatelink.* zone to the Hub VNet only; spokes resolve via the inbound endpoint (set as their VNet DNS server), no per-spoke zone-link sprawl (Section 11.5.2).",
        onprem.length ? "On-prem DNS: add a conditional forwarder per privatelink.* zone → the inbound endpoint (Section 11.5.3)." : null,
        "Forwarding ruleset: explicit on-prem domains only, wildcard \".\" rules are prohibited with an ER gateway in the same VNet (Section 3.2.1).",
        "The resolver subnets carry no route table: spokes, platform VNets and on-premises reach the endpoints over system routes and the replies return the same way, so DNS queries are not inspected (Section 3.4).",
      ].filter(Boolean),
      zones: ["privatelink.vaultcore.azure.net", "privatelink.blob.core.windows.net", "privatelink.database.windows.net", "privatelink.azurewebsites.net + scm", "privatelink.azurecr.io", "privatelink.monitor.azure.com (full AMPLS set)"],
    } : null;

    /* ════════ 13 · CAPACITY & GUARDRAILS ════════ */
    const peeredVnets = totalSpokes + platformVnets.length;          // every VNet peered to the hub
    const peerings = peeredVnets + (plan.region2 ? 1 : 0);
    const erPrefixes = hub.prefixes.length + peeredVnets;
    if (peeredVnets > 499) err("Hub peering limit exceeded", `${totalSpokes} spokes > the 500-peerings-per-VNet platform limit (practical ceiling ≈ 499). Plan a second hub VNet or Virtual WAN (Section 15.4).`);
    else if (peeredVnets >= 400) warn("Approaching hub peering ceiling", `${totalSpokes} spokes, at ~400 begin planning a second hub VNet (platform-growth space) or the Virtual WAN re-evaluation (Section 15.4).`);
    if (conn.expressRoute && erPrefixes > 1000) err("ER advertisement limit", `${erPrefixes} prefixes advertised to on-prem exceeds the 1,000 ER private-peering limit (Section 15.4). Keep spokes single-prefix, summarise the hub + spoke prefixes with the gateway's Advertised Gateway Prefixes (summarizedGatewayPrefixes), or split across hubs.`);
    else if (conn.expressRoute && erPrefixes > 800) info("ER advertisement approaching the limit, summarise with Advertised Gateway Prefixes",
      `${erPrefixes} prefixes (hub + 1 per spoke) advance toward the 1,000-prefix ER private-peering limit (Section 15.4). Set the VPN/ExpressRoute gateway's Advertised Gateway Prefixes (summarizedGatewayPrefixes) so it advertises a summary of the hub address space and covered spoke prefixes instead of every individual prefix, the sanctioned lever for staying under the limit without renumbering, especially where multiple hubs share the same ExpressRoute circuits (Section 2.1).`);

    /* per-spoke exact routes make UDRs-per-table a binding
       scale constraint alongside the 500-peering limit                 */
    const maxRoutes = rts.reduce((a, r) => Math.max(a, r.routes.length), 0);
    if (maxRoutes > 1000) err("Route-table limit exceeded",
      `${maxRoutes} routes in one table exceeds even the AVNM-managed maximum (1,000). Reduce spokes per hub or split hubs (Section 15.4).`);
    else if (maxRoutes > 400) warn("Route tables need AVNM management",
      `${maxRoutes} routes in one table exceeds the default 400-UDR limit, manage these route tables with Azure Virtual Network Manager (raises the limit to 1,000) (Section 15.4).`);

    plan.capacity = {
      cards: [
        { label: "Supernet", value: master.normalized, sub: `${C.fmt(master.size)} addresses` },
        { label: "Hub declared", value: hub.prefixes.length ? `${C.fmt(hub.declared)}` : "-", sub: hubTight ? (hub.prefixes.join(" + ") || "no hub") : hub.prefixes.length > 1 ? `${hub.prefixes.length} × /19 prefixes` : (hub.prefixes[0] || "no hub"), accent: false },
        { label: "Hub subnetted", value: C.fmt(hub.subnetted), sub: hub.declared ? `${Math.round(hub.subnetted / hub.declared * 100)}% of declared space` : "-" },
        { label: "Spokes", value: String(totalSpokes), sub: `${C.fmt(pools.reduce((a, p) => a + p.used, 0))} addresses allocated`, accent: true },
      ],
      guardrails: [
        { name: "VNet peerings on the hub", value: `${peerings} / 500`, status: peeredVnets > 499 ? "err" : peeredVnets >= 400 ? "warn" : "ok", note: `${totalSpokes} spoke peering${totalSpokes === 1 ? "" : "s"}${platformVnets.length ? ` + ${platformVnets.length} platform VNet${platformVnets.length === 1 ? "" : "s"}` : ""}${plan.region2 ? " + 1 reserved for the future Region-2 hub-hub peering (Section 2.1)" : ""}, binding platform constraint, practical ceiling ≈ 499 spokes per regional hub (Section 15.4)` },
        conn.expressRoute ? { name: "ER prefixes advertised to on-prem", value: `${erPrefixes} / 1,000`, status: erPrefixes > 1000 ? "err" : erPrefixes > 800 ? "warn" : "ok", note: `${hub.prefixes.length} hub prefix${hub.prefixes.length > 1 ? "es" : ""}${platformVnets.length ? ` + ${platformVnets.length} platform VNet${platformVnets.length === 1 ? "" : "s"}` : ""} + 1 per spoke, keep spokes single-prefix, or summarise with the gateway's Advertised Gateway Prefixes (summarizedGatewayPrefixes) (Section 15.4)` } : null,
        { name: "UDRs per route table (max)", value: `${maxRoutes} / ${maxRoutes > 400 ? "1,000 (AVNM)" : "400"}`, status: maxRoutes > 1000 ? "err" : maxRoutes > 400 ? "warn" : "ok",
          note: "Per-spoke exact-prefix routes grow hub-side tables by 1 route per spoke, default 400 UDRs/table, 1,000 with AVNM-managed route tables (Section 15.4)" },
        ...tiers.flatMap(t => {
          const bySub = new Map();
          t.groups.forEach(g => {
            const k2 = g.intName || t.intName;
            if (!bySub.has(k2)) bySub.set(k2, []);
            bySub.get(k2).push(g);
          });
          return [...bySub.entries()].map(([subName, gs]) => {
            const statics = gs.reduce((a, g) => a + (g.vmss ? 0 : g.count), 0);
            const vips = gs.filter(g => g.ha && g.vip).length;        // inbound hop 1 sits behind the public load balancer: no VIP here
            const dyn = gs.reduce((a, g) => a + (g.vmss ? g.scale.max : 0), 0);
            const need = statics + vips + dyn;
            const cap = C.usable(24);
            return { name: `${t.label}, ${subName} capacity`, value: `${need} / ${cap} IPs`,
                     status: need > cap || statics > 96 ? "err" : need > cap * 0.8 || statics > 76 ? "warn" : "ok",
                     note: `${gs.length} group${gs.length === 1 ? "" : "s"}: ${statics} static NICs (max 96, .4–.99) + ${vips} ILB VIP${vips === 1 ? "" : "s"} + ${dyn} VMSS dynamic NICs (Section 19.2)` };
          });
        }),
        ...pools.filter(p => p.allocs.length || mode === "reference").map(p => {
          const pct = Math.round(p.used / p.size * 100);
          return { name: `${p.name} pool utilisation`, value: `${pct}% of ${p.cidr}`, status: pct > 100 ? "err" : pct > 80 ? "warn" : "ok",
                   note: p.key === "ml" ? `max ${p.maxM} Medium or ${p.maxL} Large (each Large displaces 4 Mediums)` : p.maxS ? `max ${p.maxS} Small spokes` : p.note };
        }),
        svc.ddos ? { name: "DDoS Network Protection", value: "1 plan, all VNets", status: "ok", note: "Single plan in the Connectivity subscription, associated to hub + every spoke (Section 1.1)" } : null,
      ].filter(Boolean),
    };

    /* ════════ 14 · LANDING ZONE INVENTORY (CAF view) ════════
       One row per part of the landing zone, so every planned VNet, and every part
       that deliberately has none, is visible in one place.                       */
    {
      const names = (list) => list.filter(x => !x.reserved).map(x => x.name.replace(/^Subnet-/, "")).join(", ");
      const lz = [];
      lz.push({ zone: "Platform", area: "Connectivity", vnet: hub.prefixes.length ? hub.name : "none", cidr: hub.prefixes.join(" + ") || "-", kind: hub.prefixes.length ? "vnet" : "none",
        note: !hub.prefixes.length ? "No hub component selected" : "Hub: gateways, inspection, Bastion, DNS resolver. No workload" });
      [["identity", "Identity", "Domain controllers are"], ["management", "Management", "Monitoring collectors, jump servers, automation workers and platform private endpoints are"], ["security", "Security", ""]].forEach(([k, area, what]) => {
        const v = platformVnets.find(x => x.key === k);
        if (v) lz.push({ zone: "Platform", area, vnet: v.name, cidr: v.cidr, kind: "vnet", note: `Own VNet, peered to the hub only: ${names(v.subnets)}` });
        else lz.push({ zone: "Platform", area, vnet: "none", cidr: "-", kind: "none",
          note: k === "security" ? "No VNet selected. Microsoft Sentinel and Defender for Cloud need no address space; add the Security VNet when security tooling needs one (Section 3.4)"
            : `No VNet selected. ${what} not planned in Azure (Section 3.4)` });
      });
      const corp = allAllocs.filter(a => a.type !== "online");
      const poolsOf = (list) => [...new Set(pools.filter(q => q.allocs.some(a => list.includes(a))).map(q => q.cidr))].join(", ") || "-";
      lz.push({ zone: "Application", area: "Corp", vnet: `${corp.length} spoke VNet${corp.length === 1 ? "" : "s"}`, cidr: poolsOf(corp), kind: corp.length ? "vnets" : "none", note: "Peered to the hub, private, inspected (Section 22.1.2)" });
      lz.push({ zone: "Application", area: "Online", vnet: `${onlineAllocs.length} spoke VNet${onlineAllocs.length === 1 ? "" : "s"}`, cidr: poolsOf(onlineAllocs), kind: onlineAllocs.length ? "vnets" : "none", note: "Like Corp, plus an Application Gateway subnet for public inbound (Section 22.1.2)" });
      lz.push({ zone: "Sandbox", area: "Sandbox", vnet: `${sandboxIn.length} isolated VNet${sandboxIn.length === 1 ? "" : "s"}`, cidr: plan.sandbox ? `${plan.sandbox.block} (reused)` : "-", kind: sandboxIn.length ? "isolated" : "none", note: "Never peered, never routed, outside the address plan (Section 22.1.2)" });
      plan.landingZones = lz;
    }

    plan.summary = {
      arch: tierLabel,
      hybrid: [conn.expressRoute && "ExpressRoute", conn.vpn && "VPN"].filter(Boolean).join(" + ") || "None",
      totalSpokes,
      lockedSpokes: allAllocs.filter(a => a.locked).length,
      onlineSpokes: onlineAllocs.length,
      sandboxVnets: sandboxIn.length,
      onpremCount: onprem.length,
      region,
      nsHop: plan.nsHop, ewHop: plan.ewHop, mode,
      platformVnets: platformVnets.length,
      naming, hubTight, ewSingleArm: wantEWNVA && !ewExtOn, mgmtOob, mgmtSplit,
      inbound: plan.inbound,
    };

    if (naming === "caf") applyCafNames(plan, region);
    return plan;
  }

  /* ── CAF names for hub and platform objects ─────────────────────────
     The engine reasons with descriptive identifiers (RT-GatewaySubnet,
     NSG-Bastion, ILB-NS-Outbound, Subnet-NS-Internal). With naming "caf"
     the finished plan is rewritten in ONE pass, so every table, note,
     finding and export shows the same CAF name. Each object keeps its
     descriptive identifier in `id`. Names Azure mandates (GatewaySubnet,
     AzureFirewallSubnet, AzureBastionSubnet, RouteServerSubnet) never
     change, and neither do user-typed names.                            */
  const CAF_ABBR = { RT: "rt", NSG: "nsg", ILB: "lbi", ELB: "lbe", ASG: "asg", Subnet: "snet" };
  /* An object name continues with an upper-case letter after the prefix, and every further
     hyphenated part starts with an upper-case letter or a digit (RT-GatewaySubnet,
     NSG-EW-Internal, Subnet-EW-Internal-2). Prose that merely begins like a name, such as
     a hyphenated adjective, does not match and stays as written.                        */
  const NAME_TOKEN = /\b(RT|NSG|ILB|ELB|ASG|Subnet)-[A-Z][A-Za-z0-9]*(?:-[A-Z0-9][A-Za-z0-9]*)*/g;
  function cafName(token, region) {
    const m = /^(RT|NSG|ILB|ELB|ASG|Subnet)-(.+)$/.exec(token);
    if (!m) return token;
    /* a platform VNet's table is deployed under the VNet's own name */
    if (m[1] === "RT" && /^Platform-(Identity|Management|Security)$/.test(m[2])) return `rt-${m[2].slice(9).toLowerCase()}-${region}`;
    const kebab = m[2].replace(/([a-z0-9])([A-Z])/g, "$1-$2").replace(/([A-Z])([A-Z][a-z])/g, "$1-$2").toLowerCase();
    /* per-spoke templates carry no region: the deployed name adds spoke, environment and region */
    const template = /(^|-)Spoke(-|$)/.test(m[2]);
    const regional = (m[1] === "RT" || m[1] === "NSG" || m[1] === "ILB" || m[1] === "ELB") && !template;
    return `${CAF_ABBR[m[1]]}-${kebab}${regional ? "-" + region : ""}`;
  }
  function applyCafNames(plan, region) {
    /* never touched: the saved state, identifiers, and text the user typed (on-prem site
       names, environments, NVA group names, and a spoke's workload label)            */
    const SKIP = new Set(["state", "onprem", "id", "key", "intKey", "field", "cfg", "env", "display"]);
    const fix = (str) => str.replace(NAME_TOKEN, t => cafName(t, region));
    const tag = (list) => (list || []).forEach(o => { if (o && typeof o.name === "string" && o.id == null) o.id = o.name; });
    tag(plan.routeTables); tag(plan.nsgs); tag(plan.ilbs); tag(plan.publicLbs); tag(plan.asgs); tag(plan.hub && plan.hub.subnets);
    (plan.platformVnets || []).forEach(v => tag(v.subnets));
    const seen = new WeakSet();
    const walk = (node) => {
      if (!node || typeof node !== "object" || seen.has(node)) return;
      seen.add(node);
      if (Array.isArray(node)) { node.forEach((v, i) => { if (typeof v === "string") node[i] = fix(v); else walk(v); }); return; }
      Object.keys(node).forEach(k => {
        if (SKIP.has(k) || (k === "label" && "sizeKey" in node)) return;
        const v = node[k];
        if (typeof v === "string") node[k] = fix(v); else walk(v);
      });
    };
    walk(plan);
  }

  /* hasErrors: any ERR-level finding. Consumers (UI exports, CLI) must not
     emit artifacts from a plan that carries errors, even when it still
     renders (e.g. allocations that no longer fit the supernet).        */
  /* which input area a finding belongs to, derived from its title when the
     call site did not name a field. Ordered: first match wins.           */
  const FIELD_RULES = [
    [/Reference layout needs/i, "az-mode"],
    [/supernet|Forbidden range|RFC 6598|No room for Region 2/i, "az-cidr"],
    [/On-prem sites overlap/i, "onprem"],
    [/DNS forwarding|Empty hub/i, "services"],
    [/gateway|Gateways|FastPath|Route Server|ER advertisement/i, "conn"],
    [/spoke|pool|peering|Route-table limit|Route tables need/i, "spokes"],
    [/tier|NVA|chain|Azure Firewall|VMSS|egress|section \/19|architecture/i, "security"],
  ];
  function fieldFor(title) {
    const hit = FIELD_RULES.find(r => r[0].test(title));
    return hit ? hit[1] : null;
  }

  function buildPlanChecked(state) {
    const plan = buildPlan(state);
    plan.hasErrors = plan.msgs.some(m => m.level === "err");
    plan.msgs.forEach(m => { if (!m.field) m.field = fieldFor(m.title); });
    return plan;
  }

  return { buildPlan: buildPlanChecked, defaultState, groupNames, orderGroups, planGroups };
}));
