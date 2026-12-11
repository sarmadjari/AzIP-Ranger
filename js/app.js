/* ═══════════════════════════════════════════════════════════════
   AzIP-Ranger · app.js, UI state, rendering, SVG topology,
   exports, theming. Pure client-side.
   ═══════════════════════════════════════════════════════════════ */
(function () {
  "use strict";
  const C = window.LZ_CIDR, E = window.LZ_ENGINE, X = window.LZ_EXPORT;
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));
  const LS_STATE = "alz-designer-state-v1";
  const LS_THEME = "alz-designer-theme";

  let state = E.defaultState();
  let plan = null;
  let seq = 100;
  let diagramExpanded = false;

  /* UI-only preferences (never part of the saved design) */
  const LS_UI = "alz-designer-ui-v1";
  const ui = { step: "network", advanced: false, findingsOpen: false, view: "config" };
  try { Object.assign(ui, JSON.parse(localStorage.getItem(LS_UI) || "{}")); } catch (e) { /* private mode */ }
  ui.view = "config";
  const saveUi = () => { try { localStorage.setItem(LS_UI, JSON.stringify(ui)); } catch (e) { /* private mode */ } };
  let spokeFilter = "";
  let lastErrCount = 0;
  let prevCidrs = null;          // spoke id → range of the previous build
  let movedFrom = {};            // spoke id → old range, for spokes the last change moved
  const debounce = (fn, ms) => { let h; return () => { clearTimeout(h); h = setTimeout(fn, ms); }; };

  /* dropdown/value lists live in config.js, safe fallbacks here */
  const CFG = window.AZIP_CONFIG || {
    defaults: { region: "westeurope", environment: "prod" },
    regions: [], environments: [],
    spokeSizes: [{ name: "S /24", value: "S", prefix: 24 }, { name: "M /22", value: "M", prefix: 22 }, { name: "L /20", value: "L", prefix: 20 }],
    nvaVmCounts: [1, 2, 3],
  };
  const VM_MAX = Math.max(...(CFG.nvaVmCounts && CFG.nvaVmCounts.length ? CFG.nvaVmCounts : [3]));

  /* version + links — single source of truth is js/version.js */
  const V = window.LZ_VERSION || {
    app: "", ipPlan: "", designGuide: "", badge: "",
    repoUrl: "https://github.com/sarmadjari/AzIP-Ranger",
    siteUrl: "https://azip.sarmad.no/",
  };
  function applyVersion() {
    const badge = document.querySelector("#ver-badge");
    if (badge) {
      badge.textContent = V.badge;
      badge.title = `Engine v${V.app} · IP Plan v${V.ipPlan} · Network Design Guide v${V.designGuide}. ` +
        `If this badge looks stale, your browser is serving a cached build — hard-refresh (Ctrl/Cmd+Shift+R).`;
    }
    document.querySelectorAll("[data-repo-link]").forEach(a => a.setAttribute("href", V.repoUrl));
    // static labels that quote a doc version (e.g. "v5.3 Reference") are templates filled from version.js
    document.querySelectorAll("[data-ver-tpl]").forEach(el => {
      el.textContent = el.dataset.verTpl.replace(/\{(\w+)\}/g, (m, k) => V[k] || m);
    });
  }

  /* ───────────────────────── helpers ────────────────────────── */
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmt = C.fmt;
  /** truncate to a pixel budget (approx char width per font) */
  const fitPx = (s, px, charW) => {
    s = String(s ?? "");
    const max = Math.max(3, Math.floor(px / charW));
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  };

  /* Section references become linked tooltips into Microsoft Learn.
     Applied AFTER esc() on engine-generated notes/hints.            */
  const MS = "https://learn.microsoft.com/";
  const REFS = {
    "1":   ["Azure Landing Zone design principles", MS + "azure/cloud-adoption-framework/ready/landing-zone/design-principles"],
    "2":   ["CAF: plan for IP addressing", MS + "azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing"],
    "3":   ["CAF: traditional hub-and-spoke topology", MS + "azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology"],
    "3.0": ["CAF: plan for IP addressing, don't create large VNets", MS + "azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing"],
    "3.2": ["Azure DNS Private Resolver, requirements & constraints", MS + "azure/dns/dns-private-resolver-overview"],
    "4":   ["CAF: plan for IP addressing, spoke sizing", MS + "azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing"],
    "4.3": ["VNet peering, gateway transit & forwarded traffic", MS + "azure/virtual-network/virtual-network-peering-overview"],
    "5":   ["HA NVAs behind Standard Load Balancer", MS + "azure/architecture/networking/guide/network-virtual-appliance-high-availability"],
    "6":   ["HA NVAs, symmetry, SNAT", MS + "azure/architecture/networking/guide/network-virtual-appliance-high-availability"],
    "6.5": ["Azure Firewall SNAT private IP ranges", MS + "azure/firewall/snat-private-range"],
    "7":   ["User-defined routes overview", MS + "azure/virtual-network/virtual-networks-udr-overview"],
    "8":   ["VPN Gateway settings, BGP & route propagation", MS + "azure/vpn-gateway/vpn-gateway-about-vpn-gateway-settings"],
    "9":   ["Network security groups overview", MS + "azure/virtual-network/network-security-groups-overview"],
    "9.1": ["Azure Bastion, required NSG rules", MS + "azure/bastion/bastion-nsg"],
    "9.6": ["AD DS firewall port requirements", MS + "troubleshoot/windows-server/active-directory/config-firewall-for-ad-domains-and-trusts"],
    "10":  ["Application security groups", MS + "azure/virtual-network/application-security-groups"],
    "11":  ["Private endpoints overview", MS + "azure/private-link/private-endpoint-overview"],
    "11.5":["Private endpoint DNS integration", MS + "azure/private-link/private-endpoint-dns"],
    "12":  ["Virtual network service limits & hardening", MS + "azure/azure-resource-manager/management/azure-subscription-service-limits"],
    "12.6":["Default outbound access retirement", MS + "azure/virtual-network/ip-services/default-outbound-access"],
    "15":  ["Azure networking limits", MS + "azure/azure-resource-manager/management/azure-subscription-service-limits"],
    "16":  ["CAF: plan for IP addressing", MS + "azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing"],
    "17":  ["ALZ implementation guidance", MS + "azure/cloud-adoption-framework/ready/landing-zone/"],
    "19":  ["Azure route selection (LPM) & UDR rules", MS + "azure/virtual-network/virtual-networks-udr-overview#how-azure-selects-routes-for-traffic-routing"],
    "19.3":["HA NVA patterns / Gateway Load Balancer", MS + "azure/architecture/networking/guide/network-virtual-appliance-high-availability"],
    "20":  ["Azure Firewall in hub-and-spoke routing (hub-prefix UDR pitfalls)", MS + "azure/firewall/firewall-multi-hub-spoke"],
    "21":  ["Virtual Machine Scale Sets, Flexible orchestration", MS + "azure/virtual-machine-scale-sets/virtual-machine-scale-sets-orchestration-modes"],
    "22":  ["CAF resource abbreviations", MS + "azure/cloud-adoption-framework/ready/azure-best-practices/resource-abbreviations"],
    "24":  ["Azure subscription & service limits", MS + "azure/azure-resource-manager/management/azure-subscription-service-limits"],
  };
  function refFor(num) {
    let k = num;
    while (k) {
      if (REFS[k]) return REFS[k];
      const i = k.lastIndexOf(".");
      k = i > 0 ? k.slice(0, i) : "";
    }
    return null;
  }
  /** turn "Section x.y" / "Sections x-y" tokens into a linked ⓘ tooltip (visible text kept) */
  function refLinks(escaped) {
    return String(escaped).replace(/\bSections?\s+(\d[\d.]*)(?:\s*-\s*\d[\d.]*)?/g, (m, num) => {
      const r = refFor(num.replace(/\.$/, ""));
      if (!r) return m;
      return `${m} <a class="ref" href="${r[1]}" target="_blank" rel="noopener noreferrer" title="${esc(r[0])} (Microsoft Learn)">ⓘ</a>`;
    });
  }
  const noteHtml = (s) => refLinks(esc(s));

  function toast(msg, opts) {
    const t = $("#toast");
    t.textContent = "";
    const span = document.createElement("span");
    span.textContent = msg;
    t.appendChild(span);
    if (opts && opts.action) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "toast-action";
      b.textContent = opts.action;
      b.addEventListener("click", () => { clearTimeout(toast._h); t.classList.remove("show"); opts.onAction(); });
      t.appendChild(b);
    }
    t.classList.add("show");
    clearTimeout(toast._h);
    toast._h = setTimeout(() => t.classList.remove("show"), opts && opts.action ? 8000 : 2400);
  }

  /** apply a destructive change, then offer Undo (restores the whole design) */
  function withUndo(label, mutate, quiet) {
    const before = JSON.stringify(state);
    mutate();
    const n = quiet ? 0 : Object.keys(movedFrom).length;
    toast(n ? `${label} · ${n} unlocked spoke${n === 1 ? "" : "s"} moved` : label, { action: "Undo", onAction: () => {
      state = JSON.parse(before);
      writeInputs();
      recompute();
      toast("Restored");
    } });
  }

  function download(filename, content, mime) {
    const blob = new Blob([content], { type: mime || "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 200);
  }

  /* ───────────────────────── theme ──────────────────────────── */
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.content = theme === "dark" ? "#0a0a0a" : "#fafafa";
    try { localStorage.setItem(LS_THEME, theme); } catch (e) { /* private mode */ }
  }
  function initTheme() {
    let t = null;
    try { t = localStorage.getItem(LS_THEME); } catch (e) {}
    if (!t) t = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    applyTheme(t);
  }
  $("#btn-theme").addEventListener("click", () => {
    applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  });

  /* ───────────────────── state ⇄ DOM (config) ───────────────── */
  function readStaticInputs() {
    state.azure.cidr = $("#az-cidr").value;
    state.azure.region = $("#az-region").value;
    state.azure.mode = ($('input[name="az-mode"]:checked') || {}).value || "reference";
    state.azure.reserveRegion2 = $("#az-region2").checked;
    state.azure.headroom = $("#az-headroom").checked;
    state.azure.layout = "minimal";
    state.platform = { identity: $("#plat-identity").checked, management: $("#plat-management").checked, security: $("#plat-security").checked };
    state.azure.hubTight = $("#az-hubtight").checked;
    state.azure.naming = $("#az-caf").checked ? "caf" : "legacy";
    // hybrid gateways only make sense with at least one on-prem network
    const hasOnprem = (state.onprem || []).some(o => (o.cidr || "").trim());
    state.connectivity.expressRoute = hasOnprem && $("#conn-er").checked;
    state.connectivity.vpn = hasOnprem && $("#conn-vpn").checked;
    state.connectivity.routeServer = $("#conn-rs").checked;
    state.security.arch = ($('input[name="sec-arch"]:checked') || {}).value || "dual";
    // tiers are state-driven (group rows mutate state directly), just guarantee shape
    ["ns", "ew"].forEach(k => {
      const t = state.security[k];
      if (!t || !Array.isArray(t.groups) || !t.groups.length) {
        state.security[k] = { groups: [{ kind: "vm", count: 2, min: 2, max: 4, name: "", names: [] }] };
      }
    });
    state.security.azfwAdd = $("#azfw-add").checked;
    state.security.azfwTier = ($('input[name="azfw-tier"]:checked') || {}).value || "ns";
    state.security.azfwPos = clampInt($("#azfw-pos").value, 1, 999, state.security.azfwPos || 1);
    state.security.azfwReserve = $("#sec-azfw-reserve").checked;
    state.security.azfwMgmt = $("#azfw-mgmt").checked;
    state.security.ewSingleArm = $("#sec-ew-single").checked;
    state.security.nvaMgmtOob = $("#sec-mgmt-oob").checked;
    state.security.nvaMgmtSplit = $("#sec-mgmt-split").checked;
    state.services.bastion = $("#svc-bastion").checked;
    state.services.dns = $("#svc-dns").checked;
    state.services.dc = true;                       // domain controllers follow the Identity VNet tickbox
    state.services.mon = $("#svc-mon").checked;
    state.services.backup = $("#svc-backup").checked;
    state.services.jump = $("#svc-jump").checked;
    state.services.pe = $("#svc-pe").checked;
    state.services.mgmt = $("#svc-mgmt").checked;
    state.services.ddos = $("#svc-ddos").checked;
  }
  function clampInt(v, min, max, dflt) {
    const n = parseInt(v, 10);
    if (isNaN(n)) return dflt;
    return Math.min(max, Math.max(min, n));
  }

  /* what an NVA group does; older designs carry only `standalone` */
  function groupRole(g) {
    return g && ["chain", "both", "inbound", "proxy"].includes(g.role) ? g.role : (g && g.standalone ? "proxy" : "chain");
  }

  /* migrate older saved designs (count-based spokes, nsMode tiers) */
  function normalizeLegacy(st) {
    const s = st.security || (st.security = {});
    const mkGroup = (cfg) => {
      const o = Object.assign({ kind: "vm", count: 2, min: 2, max: 4, name: "", names: [] }, cfg || {});
      o.kind = o.kind === "vmss" ? "vmss" : "vm";
      o.count = clampInt(o.count, 1, VM_MAX, 2);
      o.min = clampInt(o.min, 1, 50, 2);
      o.max = Math.max(o.min, clampInt(o.max, 1, 50, 4));
      o.name = typeof o.name === "string" ? o.name : "";
      o.names = Array.isArray(o.names) ? o.names : [];
      o.role = groupRole(o);
      o.standalone = o.role === "inbound" || o.role === "proxy";
      return o;
    };
    const mk = (cfg, legacyCount, legacyMode) => {
      if (cfg && Array.isArray(cfg.groups) && cfg.groups.length) return { groups: cfg.groups.slice(0, 160).map(mkGroup) };
      if (cfg) return { groups: [mkGroup(cfg)] };
      const g = mkGroup({});
      if (legacyMode === "single") g.count = 1;
      else if (legacyCount != null) g.count = clampInt(legacyCount, 1, VM_MAX, 2);
      return { groups: [g] };
    };
    s.ns = mk(s.ns, s.nsCount, s.nsMode);
    s.ew = mk(s.ew, s.ewCount, s.ewMode);
    delete s.nsMode; delete s.ewMode; delete s.nsCount; delete s.ewCount;
    if (!["ns", "ew"].includes(s.azfwTier)) s.azfwTier = "ns";
    s.azfwAdd = !!s.azfwAdd;
    s.azfwPos = clampInt(s.azfwPos, 1, 999, 1);
    // legacy "mixed" (NVA one tier + AzFW the other) → nearest current shape:
    // dual-tier NVA with the firewall chained into the tier AzFW used to own
    if (s.arch === "mixed") {
      s.arch = "dual";
      s.azfwAdd = true;
      s.azfwTier = s.mixedNvaRole === "ns" ? "ew" : "ns";
    }
    delete s.mixedNvaRole;
    if (!["dual", "single", "azfw", "none"].includes(s.arch)) s.arch = "dual";
    if (!st.azure.region) st.azure.region = "westeurope";
    // a design saved while identity and management services were hub subnets is re-planned
    // with platform VNets: tell the user once that those addresses changed
    if (st.azure.layout !== "minimal") {
      setTimeout(() => toast("This design had identity and management services inside the hub. They are now planned in their own VNets: check the new addresses on the IP Plan tab."), 0);
    }
    st.azure.layout = "minimal";
    // IP Plan 6.5 corrected NSG rules and dropped route entries; no address moved. Say so once
    // for a design saved before it, because what was exported earlier no longer matches.
    if (st.azure.rev !== "6.5") {
      setTimeout(() => toast("IP Plan 6.5 changed NSGs and a few route tables in this design: inspector rules, one NSG per VNet. No address moved. Export again before you deploy."), 0);
    }
    st.azure.rev = "6.5";
    const pf = st.platform || {};
    st.platform = { identity: pf.identity !== false && st.services.dc !== false, management: pf.management !== false, security: pf.security === true };
    // IP Plan 6.2: Key Vault endpoints share the platform private-endpoint subnet, and the Backup
    // and Update Management subnets are planned no more. Say so once, for a design that had them.
    const sv = st.services || (st.services = {});
    if (("kv" in sv || !("backup" in sv)) && st.platform.management && (sv.kv || sv.mgmt)) {
      setTimeout(() => toast("Management VNet updated: Key Vault endpoints now share the platform private-endpoint subnet, and the Update Management and Backup subnets are no longer planned. Tick Backup servers if you run them."), 0);
    }
    delete sv.kv;
    sv.backup = sv.backup === true;
    // a 6.2 design ticked "publish inbound" instead of giving a group that direction: its
    // Internet-side hop takes both, unless an Azure Firewall closes the chain
    if (s.nsInbound && !s.ns.groups.some(g => g.role === "inbound" || g.role === "both")) {
      const outs = s.ns.groups.filter(g => g.role === "chain");
      const fwLast = s.azfwAdd && (s.arch === "single" || (s.arch === "dual" && s.azfwTier !== "ew")) && s.azfwPos >= outs.length + 1;
      if (outs.length && !fwLast) outs[outs.length - 1].role = "both";
    }
    delete s.nsInbound;
    // each path has its own order: groups are kept in display order, inbound positions numbered
    s.ns.groups = E.orderGroups(s.ns.groups);
    s.ew.groups = E.orderGroups(s.ew.groups);
    s.nvaMgmtSplit = !!s.nvaMgmtSplit;
    // ... and no naming field: it keeps the descriptive names it was deployed with
    st.azure.naming = st.azure.naming === "caf" ? "caf" : "legacy";
    if (!Array.isArray(st.spokes)) {
      const o = st.spokes || {};
      const arr = [];
      for (let i = 0; i < (o.prodM | 0); i++) arr.push({ id: ++seq, name: `app${i + 1}`, env: "prod", size: "M" });
      for (let i = 0; i < (o.prodL | 0); i++) arr.push({ id: ++seq, name: `big${i + 1}`, env: "prod", size: "L" });
      for (let i = 0; i < (o.dev | 0); i++) arr.push({ id: ++seq, name: `app${i + 1}`, env: "dev", size: "S" });
      for (let i = 0; i < (o.test | 0); i++) arr.push({ id: ++seq, name: `app${i + 1}`, env: "test", size: "S" });
      st.spokes = arr;
    }
    return st;
  }

  function writeInputs() {
    [...(state.spokes || []), ...(state.onprem || [])].forEach(x => { if (typeof x.id === "number" && x.id > seq) seq = x.id; });
    $("#az-cidr").value = state.azure.cidr;
    $("#az-region").value = state.azure.region || "westeurope";
    $$('input[name="az-mode"]').forEach(r => r.checked = r.value === state.azure.mode);
    $("#az-region2").checked = state.azure.reserveRegion2;
    $("#az-headroom").checked = state.azure.headroom;
    const pfw = state.platform || {};
    $("#plat-identity").checked = pfw.identity !== false;
    $("#plat-management").checked = pfw.management !== false;
    $("#plat-security").checked = pfw.security === true;
    $("#conn-er").checked = state.connectivity.expressRoute;
    $("#conn-vpn").checked = state.connectivity.vpn;
    $("#conn-rs").checked = state.connectivity.routeServer;
    $$('input[name="sec-arch"]').forEach(r => r.checked = r.value === state.security.arch);
    renderTierGroups("ns");
    renderTierGroups("ew");
    $("#azfw-add").checked = !!state.security.azfwAdd;
    $$('input[name="azfw-tier"]').forEach(r => r.checked = r.value === (state.security.azfwTier || "ns"));
    $("#sec-azfw-reserve").checked = state.security.azfwReserve;
    $("#azfw-mgmt").checked = state.security.azfwMgmt;
    $("#sec-ew-single").checked = !!state.security.ewSingleArm;
    $("#sec-mgmt-oob").checked = !!state.security.nvaMgmtOob;
    $("#sec-mgmt-split").checked = !!state.security.nvaMgmtSplit;
    $("#az-hubtight").checked = !!state.azure.hubTight;
    $("#az-caf").checked = state.azure.naming === "caf";
    $("#svc-bastion").checked = state.services.bastion;
    $("#svc-dns").checked = state.services.dns;
    $("#svc-mon").checked = state.services.mon;
    $("#svc-backup").checked = !!state.services.backup;
    $("#svc-jump").checked = state.services.jump;
    $("#svc-pe").checked = state.services.pe;
    $("#svc-mgmt").checked = state.services.mgmt;
    $("#svc-ddos").checked = state.services.ddos;
    renderOnpremRows();
    renderSpokeRows();
  }

  /* ── on-prem dynamic rows ── */
  const TRASH = `<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M3 4h10M6.5 4V2.5h3V4M5 4l.6 9.5A1 1 0 0 0 6.6 14.5h2.8a1 1 0 0 0 1-.95L11 4" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  function renderOnpremRows() {
    const wrap = $("#onprem-list");
    wrap.innerHTML = "";
    state.onprem.forEach((o) => {
      const row = document.createElement("div");
      row.className = "onprem-row";
      row.innerHTML =
        `<input type="text" autocomplete="off" spellcheck="false" placeholder="Site name…" aria-label="On-prem site name" value="${esc(o.name)}" data-f="name">` +
        `<input type="text" class="mono" autocomplete="off" spellcheck="false" placeholder="192.168.0.0/16…" aria-label="On-prem CIDR" value="${esc(o.cidr)}" data-f="cidr">` +
        `<button class="btn danger-ghost" type="button" aria-label="Remove ${esc(o.name || "site")}" title="Remove">${TRASH}</button>` +
        `<p class="row-msg hint err" hidden></p>`;
      row.querySelectorAll("input").forEach(inp => {
        inp.addEventListener("input", () => { o[inp.dataset.f] = inp.value; recompute(false); });
      });
      row.querySelector("button").addEventListener("click", () => {
        withUndo(`Removed ${o.name || "on-prem network"}`, () => {
          state.onprem = state.onprem.filter(x => x !== o);
          renderOnpremRows(); recompute();
        });
      });
      wrap.appendChild(row);
    });
    $("#onprem-empty").hidden = state.onprem.length > 0;
  }
  $("#btn-add-onprem").addEventListener("click", () => {
    state.onprem.push({ id: ++seq, name: "", cidr: "" });
    renderOnpremRows();
    const inputs = $("#onprem-list").querySelectorAll(".onprem-row:last-child input");
    if (inputs[0]) inputs[0].focus();
    recompute();
  });

  /* ── spoke dynamic rows (name · env · size · lock, with the allocation below) ── */
  const LOCK_OPEN = `<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><rect x="3" y="7.2" width="10" height="6.6" rx="1.4" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M5.4 7.2V5a2.6 2.6 0 0 1 5-1" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>`;
  const LOCK_SHUT = `<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><rect x="3" y="7.2" width="10" height="6.6" rx="1.4" fill="currentColor" fill-opacity=".18" stroke="currentColor" stroke-width="1.4"/><path d="M5.4 7.2V5a2.6 2.6 0 0 1 5.2 0v2.2" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>`;
  const allocById = () => {
    const m = {};
    ((plan && plan.pools) || []).forEach(p => p.allocs.forEach(al => { m[al.id] = al; }));
    return m;
  };
  const isNamed = (s) => String(s.name || "").trim() !== "";
  /* CAF archetype of a spoke: how it is connected and published */
  const TYPES = [
    ["corp", "Corp", "Corp: peered to the hub, routed, no public exposure"],
    ["online", "Online", "Online: like Corp, plus its own Application Gateway (WAF) subnet for public inbound"],
    ["sandbox", "Sandbox", "Sandbox: isolated, never peered or routed, not part of the address plan"],
  ];
  const typeOf = (s) => (TYPES.some(t => t[0] === s.type) ? s.type : "corp");
  /** lock = remember the range the spoke has right now; unlock = let the allocator place it again */
  function setLock(s, on) {
    if (!on) { delete s.locked; delete s.cidr; return true; }
    const al = allocById()[s.id];
    if (!al) return false;
    s.locked = true;
    s.cidr = al.cidr;
    return true;
  }
  const announceMoves = () => {
    const n = Object.keys(movedFrom).length;
    if (n) toast(`${n} unlocked spoke${n === 1 ? "" : "s"} got a new range`);
  };

  function renderSpokeRows() {
    const wrap = $("#spoke-list");
    wrap.innerHTML = "";
    const all = state.spokes || [];
    const q = spokeFilter.trim().toLowerCase();
    let shown = 0;
    all.forEach((s) => {
      if (q && !`${s.name} ${s.env} ${s.size} ${s.locked ? "locked " + (s.cidr || "") : ""}`.toLowerCase().includes(q)) return;
      shown++;
      const type = typeOf(s);
      const sandbox = type === "sandbox";
      const locked = !!s.locked && !sandbox;
      const row = document.createElement("div");
      row.className = "spoke-row" + (locked ? " locked" : "") + (sandbox ? " sandbox" : "");
      row.dataset.id = String(s.id);
      row.innerHTML =
        `<input type="text" autocomplete="off" spellcheck="false" placeholder="workload name…" aria-label="Spoke name" value="${esc(s.name)}" data-f="name">` +
        `<input type="text" autocomplete="off" spellcheck="false" placeholder="env…" aria-label="Environment" list="env-list" value="${esc(s.env)}" data-f="env">` +
        `<select aria-label="Spoke size" data-f="size"${locked ? ' disabled title="Unlock to change the size, or type a range with another prefix"' : ""}>` +
          (CFG.spokeSizes || []).map(z => `<option value="${esc(z.value)}"${s.size === z.value ? " selected" : ""}>${esc(z.name)}</option>`).join("") +
        `</select>` +
        `<button class="btn icon-btn lock-btn" type="button" aria-pressed="${locked ? "true" : "false"}"${sandbox ? " disabled" : ""} aria-label="${locked ? "Unlock" : "Lock"} the address range of ${esc(s.name || "this spoke")}" title="${sandbox ? "Sandbox VNets reuse one non-routable range: nothing to lock" : locked ? "Locked: this range never changes. Click to unlock." : "Lock this range so it never changes"}">${locked ? LOCK_SHUT : LOCK_OPEN}</button>` +
        `<button class="btn danger-ghost del-btn" type="button" aria-label="Remove spoke ${esc(s.name || "")}" title="Remove">${TRASH}</button>` +
        `<div class="spoke-meta">` +
          `<select class="type-sel" aria-label="Type of ${esc(s.name || "this spoke")}" title="${esc(TYPES.find(t => t[0] === type)[2])}">` +
            TYPES.map(t => `<option value="${t[0]}"${type === t[0] ? " selected" : ""}>${t[1]}</option>`).join("") +
          `</select>` +
          (locked
            ? `<input type="text" class="pin-cidr mono" autocomplete="off" spellcheck="false" aria-label="Locked address range of ${esc(s.name || "this spoke")}" value="${esc(s.cidr || "")}">`
            : `<b class="meta-cidr mono"></b>`) +
          `<span class="meta-name mono"></span><span class="meta-msg"></span>` +
        `</div>`;
      row.querySelectorAll("input[data-f]").forEach(inp => {
        inp.addEventListener("input", () => { s[inp.dataset.f] = inp.value; recompute(false); });
      });
      const sizeSel = row.querySelector('select[data-f="size"]');
      sizeSel.addEventListener("change", (ev) => { s.size = ev.target.value; recompute(); announceMoves(); });
      row.querySelector(".type-sel").addEventListener("change", (ev) => {
        s.type = ev.target.value;
        if (s.type === "sandbox") setLock(s, false);          // an isolated VNet has no planned range to keep
        renderSpokeRows(); recompute(); announceMoves();
        const again = $(`#spoke-list .spoke-row[data-id="${s.id}"] .type-sel`);
        if (again) again.focus();
      });
      const pin = row.querySelector(".pin-cidr");
      if (pin) pin.addEventListener("input", () => {
        s.cidr = pin.value.trim();
        const p = C.parseCidr(s.cidr);            // a typed /22 makes it a Medium, and so on
        const z = p.ok && (CFG.spokeSizes || []).find(x => x.prefix === p.prefix);
        if (z && z.value !== s.size) { s.size = z.value; sizeSel.value = z.value; }
        recompute(false);
      });
      row.querySelector(".lock-btn").addEventListener("click", () => {
        if (s.locked) setLock(s, false);
        else if (!setLock(s, true)) { toast(isNamed(s) ? "No range to lock yet: check the findings first" : "Name the spoke first, then lock it"); return; }
        renderSpokeRows(); recompute();
        if (!s.locked) announceMoves();
        const b = $(`#spoke-list .spoke-row[data-id="${s.id}"] .lock-btn`);
        if (b) b.focus();
      });
      row.querySelector(".del-btn").addEventListener("click", () => {
        withUndo(`Removed spoke ${s.name || ""}`.trim(), () => {
          state.spokes = state.spokes.filter(x => x !== s);
          renderSpokeRows(); recompute();
        });
      });
      wrap.appendChild(row);
    });
    $("#spoke-empty").hidden = all.length > 0;
    $("#spoke-filter-row").hidden = all.length <= 8 && !q;
    $("#spoke-count").textContent = q ? `${shown} of ${all.length}` : `${all.length} spokes`;
  }
  $("#btn-add-spoke").addEventListener("click", () => {
    spokeFilter = ""; $("#spoke-filter").value = "";
    state.spokes.push({ id: ++seq, name: "", env: (CFG.defaults && CFG.defaults.environment) || "prod", size: (CFG.spokeSizes && CFG.spokeSizes[1] && CFG.spokeSizes[1].value) || "M" });
    renderSpokeRows();
    const inputs = $("#spoke-list").querySelectorAll(".spoke-row:last-child input");
    if (inputs[0]) inputs[0].focus();
    recompute();
  });
  $("#spoke-filter").addEventListener("input", (ev) => { spokeFilter = ev.target.value; renderSpokeRows(); syncRowFeedback(); });
  $("#btn-lock-all").addEventListener("click", () => {
    const named = (state.spokes || []).filter(s => isNamed(s) && typeOf(s) !== "sandbox");
    if (named.length && named.every(s => s.locked)) {
      withUndo("Unlocked all spokes", () => { named.forEach(s => setLock(s, false)); renderSpokeRows(); recompute(); });
      return;
    }
    let n = 0;
    named.forEach(s => { if (!s.locked && setLock(s, true)) n++; });
    renderSpokeRows(); recompute();
    toast(n ? `Locked ${n} spoke${n === 1 ? "" : "s"}: their ranges will not change` : "Nothing to lock yet");
  });

  /* bulk add: one spoke per line, "name, env, size" (commas, tabs or spaces).
     A range on the line (10.4.8.0/22) adds the spoke LOCKED to it: existing VNets. */
  function parseSpokeLines(text) {
    const sizes = CFG.spokeSizes || [];
    const dfltEnv = (CFG.defaults && CFG.defaults.environment) || "prod";
    const dfltSize = (sizes[1] && sizes[1].value) || (sizes[0] && sizes[0].value) || "M";
    const words = { small: "S", medium: "M", large: "L" };
    const sizeOf = (tok) => {
      const t = tok.toLowerCase();
      const byValue = sizes.find(z => String(z.value).toLowerCase() === t);
      if (byValue) return byValue.value;
      const byPrefix = sizes.find(z => `/${z.prefix}` === t);
      if (byPrefix) return byPrefix.value;
      return words[t] && sizes.some(z => z.value === words[t]) ? words[t] : null;
    };
    const out = [];
    text.split(/\r?\n/).forEach((line, i) => {
      const toks = line.split(/[,;\t ]+/).map(x => x.trim()).filter(Boolean);
      if (!toks.length) return;
      if (i === 0 && /^(name|workload|spoke)$/i.test(toks[0])) return;        // header row
      const sp = { name: toks[0], env: null, size: null, cidr: null, type: null };
      toks.slice(1).forEach(tok => {
        const z = sizeOf(tok);
        const ty = TYPES.find(t => t[0] === tok.toLowerCase());
        if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(tok)) { if (!sp.cidr) sp.cidr = tok; }
        else if (ty && !sp.type) sp.type = ty[0];
        else if (z && !sp.size) sp.size = z;
        else if (!sp.env) sp.env = tok;
      });
      if (sp.type === "sandbox") { sp.cidr = null; if (!sp.env) sp.env = "sandbox"; }
      if (sp.cidr) {                                   // the range decides the size when it can
        const p = C.parseCidr(sp.cidr);
        const z = p.ok && sizes.find(x => x.prefix === p.prefix);
        if (z) sp.size = z.value;
      }
      const row = { name: sp.name, env: sp.env || dfltEnv, size: sp.size || dfltSize };
      if (sp.type && sp.type !== "corp") row.type = sp.type;
      if (sp.cidr) { row.locked = true; row.cidr = sp.cidr; }
      out.push(row);
    });
    return out;
  }
  function toggleBulk(open) {
    const panel = $("#bulk-panel");
    panel.hidden = !open;
    $("#btn-bulk-spokes").setAttribute("aria-expanded", open ? "true" : "false");
    if (open) $("#bulk-text").focus();
  }
  $("#btn-bulk-spokes").addEventListener("click", () => toggleBulk($("#bulk-panel").hidden));
  $("#bulk-cancel").addEventListener("click", () => toggleBulk(false));
  $("#bulk-text").addEventListener("input", () => {
    const n = parseSpokeLines($("#bulk-text").value).length;
    $("#bulk-add").textContent = n ? `Add ${n} spoke${n === 1 ? "" : "s"}` : "Add spokes";
  });
  $("#bulk-add").addEventListener("click", () => {
    const rows = parseSpokeLines($("#bulk-text").value);
    if (!rows.length) { toast("Nothing to add: one spoke per line"); return; }
    withUndo(`Added ${rows.length} spoke${rows.length === 1 ? "" : "s"}`, () => {
      rows.forEach(r => state.spokes.push(Object.assign({ id: ++seq }, r)));
      spokeFilter = ""; $("#spoke-filter").value = "";
      $("#bulk-text").value = ""; $("#bulk-add").textContent = "Add spokes";
      toggleBulk(false);
      renderSpokeRows(); recompute();
    });
  });

  /* which unlocked spokes the last change moved (size changes of the spoke itself do not count) */
  function trackMoves(immediate) {
    const now = {};
    const locked = {};
    ((plan && plan.pools) || []).forEach(p => p.allocs.forEach(al => { now[al.id] = al.cidr; locked[al.id] = al.locked; }));
    movedFrom = {};
    if (!plan.ok) return;
    if (prevCidrs && immediate !== false) {
      Object.keys(now).forEach(id => {
        const was = prevCidrs[id];
        if (was && was !== now[id] && !locked[id] && was.split("/")[1] === now[id].split("/")[1]) movedFrom[id] = was;
      });
    }
    prevCidrs = now;
  }

  /* per-row feedback that must not rebuild the rows (keeps typing focus):
     on-prem validation errors, and each spoke's address range, name and state */
  function syncRowFeedback() {
    $$("#onprem-list .onprem-row").forEach((row, i) => {
      const m = plan.msgs.find(x => x.level === "err" && x.field === `onprem:${i}`);
      const inp = row.querySelector('input[data-f="cidr"]');
      const msg = row.querySelector(".row-msg");
      inp.classList.toggle("invalid", !!m);
      if (m) inp.setAttribute("aria-invalid", "true"); else inp.removeAttribute("aria-invalid");
      msg.hidden = !m;
      msg.textContent = m ? m.text.replace(/\s*\(Section [\d.]+\)\.?\s*$/, "") : "";
    });
    const byId = allocById();
    ((plan.sandbox && plan.sandbox.vnets) || []).forEach(v => { byId[v.id] = v; });
    $$("#spoke-list .spoke-row").forEach(row => {
      const meta = row.querySelector(".spoke-meta");
      const s = (state.spokes || []).find(x => String(x.id) === row.dataset.id);
      if (!meta || !s) return;
      const al = byId[s.id];
      const e = plan.msgs.find(x => x.level === "err" && x.field === `spoke:${s.id}`);
      let cls = "spoke-meta", msg = "";
      if (!isNamed(s)) { cls += " draft"; msg = "Draft: give it a name to allocate a range"; }
      else if (e) { cls += " err"; msg = e.text.replace(/\s*Fix the range or unlock the spoke\.\s*$/, "").replace(/\s*\(Section [\d.]+\)\.?\s*$/, "."); }
      else if (!al) { cls += " err"; msg = plan.ok ? "Not allocated: see the findings" : "Waiting for a valid design"; }
      else if (al.type === "sandbox") { cls += " sandbox"; msg = "isolated: not peered, range reused"; }
      else if (movedFrom[s.id]) { cls += " moved"; msg = `moved from ${movedFrom[s.id]}`; }
      meta.className = cls;
      const cidrEl = meta.querySelector(".meta-cidr");
      if (cidrEl) cidrEl.textContent = al ? al.cidr : "";
      meta.querySelector(".meta-name").textContent = al ? al.name : "";
      meta.querySelector(".meta-msg").textContent = msg;
      const pin = meta.querySelector(".pin-cidr");
      if (pin) {
        pin.classList.toggle("invalid", !!e);
        if (e) pin.setAttribute("aria-invalid", "true"); else pin.removeAttribute("aria-invalid");
      }
    });
    const named = (state.spokes || []).filter(s => isNamed(s) && typeOf(s) !== "sandbox");
    const lockAll = $("#btn-lock-all");
    lockAll.hidden = named.length === 0;
    lockAll.textContent = named.length && named.every(s => s.locked) ? "Unlock all" : "Lock all";
  }

  /* ── ordered NVA group rows per tier (chained by sort order) ── */
  /* which paths a group is on */
  const onOut = (g) => ["chain", "both"].includes(groupRole(g));
  const onIn = (g) => ["inbound", "both"].includes(groupRole(g));
  /* put a group at a position on each path of its tier (1-based; 0 = not on that path).
     The other groups keep their order; E.orderGroups then renumbers and sorts for display. */
  function setGroupPaths(tier, g, out, inn) {
    const outs = tier.groups.filter(x => onOut(x) && x !== g);
    const ins = tier.groups.filter(x => onIn(x) && x !== g).sort((a, b) => (a.inPos || 0) - (b.inPos || 0));
    if (out > 0) outs.splice(Math.min(out - 1, outs.length), 0, g);
    if (inn > 0) ins.splice(Math.min(inn - 1, ins.length), 0, g);
    g.role = out > 0 ? (inn > 0 ? "both" : "chain") : (inn > 0 ? "inbound" : "proxy");
    g.standalone = out === 0;
    ins.forEach((x, i) => { x.inPos = i + 1; });
    if (inn === 0) delete g.inPos;
    tier.groups = E.orderGroups([...outs, ...tier.groups.filter(x => !outs.includes(x))]);
  }
  const tierNames = (k) => {
    const single = state.security.arch === "single";
    return E.groupNames(k === "ns" && single ? "fw" : k, k === "ew" ? "East-West" : single ? "Inspection" : "North-South", E.planGroups(state.security, k));
  };
  /* what the group rows depend on besides the groups themselves: the architecture, and whether
     an Azure Firewall closes the single tier (it then takes inbound, IP Plan 20)            */
  const tierShape = () => `${state.security.arch}|${E.planGroups(state.security, "ns").some(g => g.outboundOnly) ? "closed" : "open"}`;
  /* the two paths written out, in the order traffic crosses them */
  function renderTierPaths(k) {
    const el = $(`#${k}-paths`);
    if (!el) return;
    const named = tierNames(k);
    const seq = (f) => named.filter(n => n[f] !== null).sort((a, b) => a[f] - b[f]).map(n => esc(n.display));
    const outs = seq("chainIdx"), ins = k === "ns" ? seq("inIdx") : [];
    const single = state.security.arch === "single";
    if (k === "ew") { el.innerHTML = outs.length > 1 ? `<b>Chain</b> spokes, on-premises → ${outs.join(" → ")} → destination` : ""; return; }
    el.innerHTML = `<b>${single ? "Chain" : "Out"}</b> workloads → ${outs.join(" → ") || "no hop"} → ${single ? "Internet, spokes" : "Internet"}<br>` +
      `<b>In</b> ${ins.length ? `Internet → ${ins.join(" → ")} → workloads` : E.planGroups(state.security, "ns").some(g => g.outboundOnly) ? "Internet → Azure Firewall → workloads" : "not through these NVAs"}`;
  }

  function renderTierGroups(k) {
    const wrap = $(`#${k}-groups`);
    if (!wrap) return;
    const tier = state.security[k];
    if (!tier || !Array.isArray(tier.groups)) return;
    wrap.innerHTML = "";
    /* names and positions on both paths come from the engine, so a hint never drifts from the plan */
    const single = state.security.arch === "single";
    wrap.dataset.arch = tierShape();
    const internet = k === "ns";                       // the tier that faces the Internet
    tier.groups = E.orderGroups(tier.groups);          // display order: outbound hops, inbound-only groups, proxies
    const named = tierNames(k);
    renderTierPaths(k);
    const nOut = tier.groups.filter(onOut).length, nIn = named.filter(n => n.inIdx !== null).length;
    const opts = (n, cur) => `<option value="0"${cur ? "" : " selected"}>–</option>` +
      Array.from({ length: n }, (_, i) => `<option value="${i + 1}"${cur === i + 1 ? " selected" : ""}>${i + 1}</option>`).join("");
    tier.groups.forEach((g, gi) => {
      const row = document.createElement("div");
      row.className = "group-row";
      const kindName = `${k}-g${gi}-kind`;
      const n = named[gi];
      const gslug = n.group;
      const lastOut = n.chainIdx !== null && n.chainIdx === n.nChain;
      const pillTxt = n.role === "proxy" ? (internet ? "proxy" : "direct")
        : [n.chainIdx ? `hop ${n.chainIdx}` : "", n.inIdx ? `in ${n.inIdx}` : ""].filter(Boolean).join(" · ");
      const pillCls = n.role === "proxy" || n.role === "inbound" ? "info" : n.chainIdx === 1 ? "ok" : "neutral";
      /* a short label beside the positions, the full explanation as its tooltip */
      const outSide = n.chainIdx === null ? ["", ""]
        : n.nChain === 1 ? ["route tables point here", "Route tables send traffic to this group (VIP .100 of the tier's internal subnet)."]
        : n.chainIdx === 1 ? [internet && !single ? "workload side" : "first hop", "First hop: route tables send traffic here (VIP .100 of the tier's internal subnet)."]
        : lastOut ? [internet ? "Internet side" : "last hop", internet ? "Last outbound hop: traffic leaves to the Internet here." : "Last hop: delivers inspected traffic to its destination."]
        : ["middle hop", "Has its own /24 subnet (VIP .100). The route table of the hop before it forwards here."];
      const inSide = n.inIdx === null ? ["", ""]
        : n.inIdx === 1 ? ["inbound enters here", "Inbound hop 1: Internet traffic enters here through the public load balancer."]
        : n.inIdx === n.nIn ? ["delivers inbound", "Last inbound hop: receives from the hop before it and delivers to the workload."]
        : ["passes inbound on", "Receives inbound from the hop before it and hands it to the next inbound hop."];
      const [side, sideTip] = n.role === "proxy"
        ? ["clients address it directly", "On neither path: no route points here. Clients address it themselves, for example an explicit proxy."]
        : [[outSide[0], inSide[0]].filter(Boolean).join(" · "), [outSide[1], inSide[1]].filter(Boolean).join(" ")];
      const outPos = n.chainIdx || 0, inPos = n.inIdx || 0;
      /* the firewall closes this tier and faces the Internet: the group serves outbound only */
      const outOnly = internet && onIn(g) && n.inIdx === null;
      const inTip = outOnly ? "The Azure Firewall is the last hop of this tier and faces the Internet, so inbound lands on it. This group serves outbound only."
        : "Position on the inbound path, counted from the Internet. – takes the group off it.";
      const outLabel = internet ? (single ? "Chain" : "Out") : "Hop";
      row.innerHTML =
        `<div class="tier-head">
           <span class="pill ${pillCls} adv" title="${esc(sideTip)}">${pillTxt}</span>
           <input type="text" class="g-name adv" autocomplete="off" spellcheck="false" placeholder="group name… e.g. fortigate" aria-label="NVA group ${gi + 1} name" value="${esc(g.name || "")}">
           <div class="seg compact" role="radiogroup" aria-label="Group ${gi + 1} deployment model">
             <label class="seg-opt"><input type="radio" name="${kindName}" value="vm"${g.kind !== "vmss" ? " checked" : ""}><span>VMs</span></label>
             <label class="seg-opt"><input type="radio" name="${kindName}" value="vmss"${g.kind === "vmss" ? " checked" : ""}><span>VMSS</span></label>
           </div>
         </div>
         <div class="tier-head adv">
           <label class="pos-field" title="${internet ? "Position on the outbound path, counted from the workloads. – takes the group off it." : "Position in the chain. – takes the group out of it."}"><span>${outLabel}</span><select class="g-out" aria-label="Group ${gi + 1}, position on the ${internet ? "outbound path" : "chain"}">${opts(nOut + (outPos ? 0 : 1), outPos)}</select></label>
           ${internet ? `<label class="pos-field" title="${inTip}"><span>In</span><select class="g-in" aria-label="Group ${gi + 1}, position on the inbound path"${outOnly ? " disabled" : ""}>${opts(nIn + (inPos ? 0 : 1), inPos)}</select></label>` : ""}
           <span class="hint g-side" title="${esc(sideTip)}">${esc(side)}</span>
         </div>
         <div class="tier-controls">` +
        (g.kind === "vmss"
          ? `<label class="count-field"><span>Min</span><input type="number" class="g-min" min="1" max="50" step="1" value="${g.min}" inputmode="numeric"></label>
             <label class="count-field"><span>Max</span><input type="number" class="g-max" min="1" max="50" step="1" value="${g.max}" inputmode="numeric"></label>
             <span class="hint" style="align-self:center">vmss-${esc(gslug)}</span>`
          : `<label class="count-field"><span>NVAs</span><select class="g-count">${(CFG.nvaVmCounts && CFG.nvaVmCounts.length ? CFG.nvaVmCounts : [1, 2, 3]).map(n2 => `<option value="${n2}"${g.count === n2 ? " selected" : ""}>${n2}</option>`).join("")}</select></label>
             <div class="nva-names g-names adv">` +
              Array.from({ length: g.count }, (_, i) =>
                `<input type="text" autocomplete="off" spellcheck="false" placeholder="nva-${esc(gslug)}-0${i + 1}…" aria-label="Group ${gi + 1} NVA ${i + 1} name" value="${esc((g.names && g.names[i]) || "")}" data-i="${i}">`).join("") +
             `</div>`) +
        `<button class="btn danger-ghost g-del adv" type="button" aria-label="Remove group ${gi + 1}"${tier.groups.length === 1 ? " disabled" : ""}>✕</button>
         </div>`;
      row.querySelector(".g-name").addEventListener("input", (e) => { g.name = e.target.value; renderTierPaths(k); recompute(false); });
      row.querySelector(".g-out").addEventListener("change", (e) => { setGroupPaths(tier, g, +e.target.value, inPos); renderTierGroups(k); recompute(); });
      const gin = row.querySelector(".g-in");
      if (gin) gin.addEventListener("change", (e) => { setGroupPaths(tier, g, outPos, +e.target.value); renderTierGroups(k); recompute(); });
      row.querySelectorAll(`input[name="${kindName}"]`).forEach(r =>
        r.addEventListener("change", () => { g.kind = r.value; renderTierGroups(k); recompute(); }));
      const sel = row.querySelector(".g-count");
      if (sel) sel.addEventListener("change", () => { g.count = clampInt(sel.value, 1, VM_MAX, 2); renderTierGroups(k); recompute(); });
      row.querySelectorAll(".g-names input").forEach(inp =>
        inp.addEventListener("input", () => { g.names = g.names || []; g.names[+inp.dataset.i] = inp.value; recompute(false); }));
      const mn = row.querySelector(".g-min"), mx = row.querySelector(".g-max");
      if (mn) mn.addEventListener("input", () => { g.min = clampInt(mn.value, 1, 50, 2); recompute(); });
      if (mx) mx.addEventListener("input", () => { g.max = clampInt(mx.value, 1, 50, 4); recompute(); });
      row.querySelector(".g-del").addEventListener("click", () => {
        withUndo(`Removed NVA group ${g.name || gi + 1}`, () => { tier.groups.splice(tier.groups.indexOf(g), 1); renderTierGroups(k); recompute(); });
      });
      wrap.appendChild(row);
    });
  }

  /* ── conditional visibility in config ── */
  function syncConfigVisibility() {
    const arch = state.security.arch;
    // hybrid connectivity is only meaningful with an on-prem network
    const hasOnprem = (state.onprem || []).some(o => (o.cidr || "").trim());
    $("#card-conn").classList.toggle("dimmed", !hasOnprem);
    $("#conn-er").disabled = !hasOnprem;
    $("#conn-vpn").disabled = !hasOnprem;
    $("#conn-gate-hint").hidden = hasOnprem;
    // the Management VNet's services can only be chosen while that VNet is ticked
    const mgmtOn = $("#plat-management").checked;
    $$("#card-services .svc-sub").forEach(el => { el.classList.toggle("dimmed", !mgmtOn); el.querySelector("input").disabled = !mgmtOn; });
    // group rows are rebuilt only when the group count changes (keeps typing focus)
    ["ns", "ew"].forEach(k => {
      const t = state.security[k];
      const gw = $(`#${k}-groups`);
      if (t && Array.isArray(t.groups) && gw && (gw.childElementCount !== t.groups.length || gw.dataset.arch !== tierShape())) renderTierGroups(k);
    });
    $("#nva-config").hidden = !(arch === "dual" || arch === "single");
    $("#tier-ns").hidden = !(arch === "dual" || arch === "single");
    $("#tier-ew").hidden = arch !== "dual";
    $("#tier-ns-label").textContent = arch === "single" ? "NVA tier" : "North-South tier";
    $("#tier-ew-label").textContent = "East-West tier";
    ["ns", "ew"].forEach(k => {
      const t = state.security[k];
      const el = $(`#${k}-badge`);
      if (!el || !t || !Array.isArray(t.groups) || !t.groups.length) return;
      if (t.groups.length > 1) {
        const nOf = (rs) => t.groups.filter(g => rs.includes(groupRole(g))).length;
        const nCh = nOf(k === "ns" ? ["chain", "both"] : ["chain", "both"]), nIn = k === "ns" ? nOf(["inbound", "both"]) : 0;
        const nPx = k === "ns" ? nOf(["proxy"]) : t.groups.length - nCh;
        el.textContent = [(k === "ns" ? (arch === "dual" ? "Out: " : "") : "") + `${nCh} hop${nCh === 1 ? "" : "s"}`,
          nIn ? `In: ${nIn} hop${nIn === 1 ? "" : "s"}` : "", nPx ? `${nPx} ${k === "ns" ? "proxy" : "direct"}` : ""].filter(Boolean).join(" · ");
        el.className = "pill info";
      }
      else {
        const g = t.groups[0];
        if (g.kind === "vmss") { el.textContent = `VMSS ${g.min}–${g.max} · VIP .100`; el.className = "pill info"; }
        else if (g.count >= 2) { el.textContent = "HA (ILB) · VIP .100"; el.className = "pill ok"; }
        else { el.textContent = "Single, SPOF"; el.className = "pill warn"; }
      }
    });
    // supernet hint
    const p = C.parseCidr(state.azure.cidr);
    const hint = $("#az-cidr-hint");
    const input = $("#az-cidr");
    if (p.ok) {
      input.classList.remove("invalid");
      input.removeAttribute("aria-invalid");
      const rfc = C.isRfc1918(p.base, p.prefix);
      const shared = !rfc && C.isRfc6598(p.base, p.prefix);
      hint.className = "hint";
      hint.innerHTML = `<b>${fmt(p.size)}</b> addresses · ${rfc ? "RFC 1918 ✓" : shared ? "RFC 6598 shared space (private in Azure)" : "⚠ not RFC 1918"}${p.exact ? "" : ` · normalized to <code>${p.normalized}</code>`}`;
    } else {
      input.classList.add("invalid");
      input.setAttribute("aria-invalid", "true");
      hint.className = "hint err";
      hint.textContent = p.error;
    }
    $("#region2-cidr").textContent = plan && plan.region2 ? plan.region2.cidr : "-";
    /* effective layout mode: the engine falls back to Auto when the supernet
       cannot hold the reference /13 template. Show what is really in effect
       (and its headroom toggle) instead of only the radio the user picked. */
    const effMode = (plan && plan.mode) || state.azure.mode;
    const forcedAuto = state.azure.mode === "reference" && effMode === "auto";
    $("#row-headroom").style.display = effMode === "auto" ? "" : "none";
    $("#row-hubtight").style.display = effMode === "auto" ? "none" : "";      // Auto is already right-sized
    $$('input[name="az-mode"]').forEach(r => {
      const opt = r.closest(".seg-opt");
      if (!opt) return;
      opt.classList.toggle("unavailable", forcedAuto && r.value === "reference");
      opt.classList.toggle("effective", forcedAuto && r.value === "auto");
    });
    const modeHint = $("#mode-hint");
    modeHint.className = forcedAuto ? "hint warn" : "hint";
    modeHint.textContent = forcedAuto
      ? "Reference needs a /13 or larger supernet. Auto right-size is in effect for this supernet."
      : "Reference = the documented /13-per-region template. Auto = packs only what you enable into the smallest aligned blocks.";
    // chained Azure Firewall (dual: pick the tier · single: no tier choice)
    const chained = (arch === "dual" || arch === "single") && state.security.azfwAdd;
    $("#azfw-add-block").hidden = !(arch === "dual" || arch === "single");
    $("#row-ew-single").hidden = arch !== "dual";
    $("#row-mgmt-split").hidden = arch !== "dual";
    $("#row-mgmt-oob").hidden = !(arch === "dual" || arch === "single");
    $("#azfw-add-arch").textContent = arch === "single" ? "single" : "dual";
    $("#azfw-tier-row").hidden = !(chained && arch === "dual");
    $("#azfw-chain-hint").hidden = !chained;
    $("#azfw-chain-badge").textContent = chained && plan && plan.azfw ? `AzFW ${plan.azfw.ip}` : "-";
    // firewall position within the chosen tier's chain
    $("#azfw-pos-row").hidden = !chained;
    if (chained) {
      const tierKey = arch === "single" ? "ns" : (state.security.azfwTier === "ew" ? "ew" : "ns");
      const gs = ((state.security[tierKey] && state.security[tierKey].groups) || []).filter(g => ["chain", "both"].includes(groupRole(g)));
      /* a chain that carries lateral traffic (East-West, single tier) cannot start with the
         firewall: its own route table would send replies back into the chain (IP Plan 20) */
      const first = (arch === "single" || tierKey === "ew") && gs.length ? 2 : 1;
      const cur = clampInt(state.security.azfwPos, first, gs.length + 1, first);
      state.security.azfwPos = cur;
      const nameOf = (g, i) => (g && g.name && g.name.trim()) || `group ${i + 1}`;
      $("#azfw-pos").innerHTML = Array.from({ length: gs.length + 2 - first }, (_, i) => {
        const pp = i + first;
        const lbl = pp === 1 ? `1, first hop (before ${nameOf(gs[0], 0)})`
          : pp === gs.length + 1 ? `${pp}, last hop (after ${nameOf(gs[gs.length - 1], gs.length - 1)})`
          : `${pp}, after ${nameOf(gs[pp - 2], pp - 2)}`;
        return `<option value="${pp}"${pp === cur ? " selected" : ""}>${esc(lbl)}</option>`;
      }).join("");
    }
    $("#azfw-config").hidden = !(arch === "azfw" || chained);
    $("#row-azfw-reserve").hidden = !((arch === "dual" || arch === "single") && !state.security.azfwAdd);
  }

  /* ── pool meters in config ── */
  function renderPoolMeters() {
    const wrap = $("#pool-meters");
    const pools = (plan && plan.pools || []).filter(p => p.allocs.length);
    if (!pools.length) { wrap.innerHTML = ""; return; }
    wrap.innerHTML = pools.map(p => {
      const pct = Math.min(100, Math.round(p.used / p.size * 100));
      const over = p.used > p.size;
      const cls = over ? "err" : pct > 80 ? "warn" : "";
      return `<div class="meter"><div class="meter-top"><span>${esc(p.name)} · <code>${p.cidr}</code></span><b>${over ? "OVER" : pct + "%"}</b></div>
        <div class="meter-bar"><div class="meter-fill ${cls}" style="width:${Math.min(100, pct)}%"></div></div></div>`;
    }).join("");
  }

  /* ═══════════════════ RESULT RENDERING ═══════════════════════ */

  const ICONS = {
    ok: '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M5.2 8.3 7.2 10.2 10.9 6" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    err: '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 4.8v3.8M8 11.2v.1" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
    warn: '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M8 2.2 14.5 13.5H1.5L8 2.2Z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 6.5v3M8 11.8v.1" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
    info: '<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 7.4v3.8M8 4.7v.1" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
  };

  /* ── where a finding lives in the inputs ── */
  function fieldTarget(field) {
    if (!field) return null;
    if (field.startsWith("onprem:")) {
      return { step: "network", sel: `#onprem-list .onprem-row:nth-child(${Number(field.slice(7)) + 1}) input[data-f="cidr"]` };
    }
    if (field.startsWith("spoke:")) {
      const row = `#spoke-list .spoke-row[data-id="${field.slice(6)}"]`;
      const el = document.querySelector(row);
      return { step: "workloads", sel: !el ? "#card-spokes" : el.querySelector(".pin-cidr") ? `${row} .pin-cidr` : `${row} input[data-f="name"]` };
    }
    return ({
      "az-cidr":  { step: "network", sel: "#az-cidr" },
      "az-mode":  { step: "network", sel: 'input[name="az-mode"]:checked' },
      "onprem":   { step: "network", sel: "#card-onprem" },
      "conn":     { step: "hub", sel: "#card-conn" },
      "security": { step: "hub", sel: "#card-security" },
      "services": { step: "hub", sel: "#card-services" },
      "spokes":   { step: "workloads", sel: "#card-spokes" },
    })[field] || null;
  }
  function gotoField(field) {
    const t = fieldTarget(field);
    if (!t) return;
    setView("config");
    openStep(t.step);
    const el = $(t.sel);
    if (!el) return;
    el.scrollIntoView({ block: "center" });
    const focusEl = el.matches("input, select, button") ? el : el.querySelector("input:not([disabled]), select, button");
    if (focusEl) focusEl.focus({ preventScroll: true });
    const flash = el.closest(".card") || el;
    flash.classList.remove("flash");
    void flash.offsetWidth;                 // restart the animation
    flash.classList.add("flash");
  }

  /* one status chip instead of a stack of banners; the drawer lists the
     findings and links each one to the input it is about               */
  function renderHealth() {
    const order = { err: 0, warn: 1, info: 2 };
    const msgs = [...plan.msgs].sort((x, y) => order[x.level] - order[y.level]);
    const n = { err: 0, warn: 0, info: 0 };
    msgs.forEach(m => { n[m.level]++; });
    const plural = (c, w) => `${c} ${w}${c === 1 ? "" : "s"}`;
    const level = n.err ? "err" : n.warn ? "warn" : "ok";
    const label = n.err ? [plural(n.err, "error"), n.warn ? plural(n.warn, "warning") : ""].filter(Boolean).join(" · ")
      : n.warn ? `Valid · ${plural(n.warn, "warning")}` : "Valid design";
    if (n.err && !lastErrCount) ui.findingsOpen = true;      // errors always surface
    lastErrCount = n.err;
    const open = ui.findingsOpen && msgs.length > 0;
    const chip = $("#health-chip");
    chip.className = `health-chip ${level}`;
    chip.disabled = !msgs.length;
    chip.setAttribute("aria-expanded", open ? "true" : "false");
    chip.innerHTML = `${ICONS[level]}<span class="health-label">${esc(label)}</span>` +
      (n.info ? `<span class="health-notes">${plural(n.info, "note")}</span>` : "") +
      (msgs.length ? `<svg class="chev" viewBox="0 0 16 16" width="11" height="11" aria-hidden="true"><path d="M6 3.5 10.5 8 6 12.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>` : "");
    const live = $("#health-live");
    if (live.textContent !== label) live.textContent = label;
    const box = $("#findings");
    box.hidden = !open;
    box.innerHTML = msgs.map(m =>
      `<div class="alert ${m.level}">${ICONS[m.level]}<div class="alert-body"><b>${esc(m.title)}.</b> ${noteHtml(m.text)}` +
      (fieldTarget(m.field) ? ` <button type="button" class="link-btn goto" data-field="${esc(m.field)}">Show input</button>` : "") +
      `</div></div>`).join("");
    const vs = $("#viewbar-status");
    vs.className = `viewbar-status ${level}`;
    vs.textContent = n.err ? plural(n.err, "error") : n.warn ? plural(n.warn, "warning") : "";
  }
  $("#health-chip").addEventListener("click", () => { ui.findingsOpen = !ui.findingsOpen; saveUi(); renderHealth(); });
  $("#findings").addEventListener("click", (ev) => {
    const b = ev.target.closest(".goto");
    if (b) gotoField(b.dataset.field);
  });

  function statCard(label, value, sub, accent) {
    return `<div class="stat${accent ? " accent" : ""}"><div class="stat-label">${esc(label)}</div><div class="stat-value">${value}</div>${sub ? `<div class="stat-sub">${sub}</div>` : ""}</div>`;
  }

  function renderSummary() {
    const s = plan.summary;
    const hops = [];
    if (plan.nsHop) hops.push(`Internet egress → <code>${plan.nsHop.ip}</code>`);
    if (plan.inbound && plan.inbound.lb) hops.push(`Internet inbound → <code>${esc(plan.inbound.lb)}</code>`);
    if (plan.ewHop && (!plan.nsHop || plan.ewHop.ip !== plan.nsHop.ip)) hops.push(`East-West → <code>${plan.ewHop.ip}</code>`);
    $("#summary-cards").innerHTML =
      statCard("Architecture", `<small>${esc(s.arch)}</small>`, hops.join(" · ") || "system routing only") +
      statCard("Hybrid", `<small>${esc(s.hybrid)}</small>`, `${s.onpremCount} on-prem prefix${s.onpremCount === 1 ? "" : "es"}`) +
      statCard("Hub VNet", plan.hub.prefixes.length ? `${fmt(plan.hub.declared)}<small> addrs</small>` : "-",
        `<code>${esc(plan.hub.name)}</code>` + (plan.hub.tight ? ` · only the space in use` : "") +
        (plan.platformVnets && plan.platformVnets.length ? ` · + ${plan.platformVnets.length} platform VNet${plan.platformVnets.length === 1 ? "" : "s"}` : "")) +
      statCard("Spokes", String(s.totalSpokes), `region <code>${esc(s.region)}</code> · ${esc(s.mode === "reference" ? `v${V.ipPlan} layout` : "auto right-sized")}`, true);
  }

  function tbl(headers, rowsHtml) {
    return `<div class="tbl-wrap"><table><thead><tr>${headers.map(h => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rowsHtml}</tbody></table></div>`;
  }
  const pill = (txt, cls) => `<span class="pill ${cls}">${txt}</span>`;

  function renderCapacity() {
    const g = plan.capacity.guardrails;
    $("#capacity").innerHTML = tbl(["Guardrail", "Value", "Status", "Note"],
      g.map(r => `<tr><td>${esc(r.name)}</td><td class="mono">${esc(r.value)}</td><td>${pill(r.status.toUpperCase(), r.status)}</td><td class="muted">${noteHtml(r.note)}</td></tr>`).join(""));
  }

  /* every part of the landing zone (CAF) and the VNet planned for it */
  function renderLandingZones() {
    const rows = plan.landingZones || [];
    $("#lz-plan").innerHTML =
      `<p class="hint">Every part of the landing zone and the VNet planned for it. CAF gives each platform function its own subscription and a VNet cannot span subscriptions, so each part that needs addresses gets its own VNet.</p>` +
      tbl(["Landing zone", "Part (CAF)", "VNet", "Address space", "Notes"], rows.map(r =>
        `<tr class="${r.kind === "none" ? "row-reserved" : ""}"><td>${esc(r.zone)}</td><td><b>${esc(r.area)}</b></td><td class="mono">${esc(r.vnet)}${r.kind === "vnet" && r.area !== "Connectivity" ? " " + pill("platform", "info") : ""}</td><td class="mono">${esc(r.cidr)}</td><td class="muted">${noteHtml(r.note)}</td></tr>`).join(""));
  }

  /* platform VNets (connectivity-only hub): Identity and Management, peered to the hub */
  function renderPlatform() {
    const pvs = plan.platformVnets || [];
    $("#panel-platform").hidden = !pvs.length;
    $("#platform-plan").innerHTML = pvs.map(v =>
      `<h3 style="margin-top:10px">${esc(v.label)} VNet · <span class="mono">${esc(v.name)}</span> ${pill(esc(v.subscription) + " subscription", "info")}</h3>` +
      `<p class="hint"><code>${v.cidr}</code>, ${fmt(v.declared)} addresses declared, ${fmt(v.subnetted)} subnetted. Peered to the hub only, never to spokes; every subnet takes <code>${esc(v.rtName)}</code>.</p>` +
      tbl(["Subnet", "CIDR", "Usable", "Purpose", "Route Table", "NSG"], v.subnets.map(x =>
        `<tr class="${x.reserved ? "row-reserved" : ""}"><td>${esc(x.name)}</td><td class="mono">${x.cidr}</td><td class="mono">${x.reserved ? "-" : fmt(x.usable)}</td><td>${esc(x.purpose)}</td><td class="mono">${esc(x.rt)}</td><td class="mono">${esc(x.nsg)}</td></tr>`).join(""))).join("");
  }

  function renderMaster() {
    $("#master-plan").innerHTML = tbl(["Block", "CIDR", "Addresses", "Notes"],
      plan.masterRows.map(r =>
        `<tr class="${r.kind === "reserved" || r.kind === "free" ? "row-reserved" : ""}"><td>${r.name}</td><td class="mono">${esc(r.cidr)}</td><td class="mono">${fmt(r.addresses)}</td><td class="muted">${noteHtml(r.note)}</td></tr>`
      ).join(""));
  }

  function renderHub() {
    const h = plan.hub;
    if (!h.subnets.length) {
      $("#hub-plan").innerHTML = `<p class="hint">No hub components selected.</p>`;
      return;
    }
    let html = `<p class="hint"><code>${esc(h.name)}</code> · <code>addressSpace.addressPrefixes</code> = ${h.prefixes.map(p => `<code>${p}</code>`).join(" + ")}, ${fmt(h.declared)} addresses declared, ${fmt(h.subnetted)} subnetted${plan.mode === "reference" ? " (remaining plan space stays unassigned per CAF, never declare an idle /16)" : ""}.</p>`;

    const sections = plan.mode === "reference"
      ? [["conn", "Connectivity"]]
      : [[null, null]];
    let rows = "";
    sections.forEach(([key, label], i) => {
      const subs = h.subnets.filter(s => !key || s.section === key);
      if (!subs.length) return;
      if (key) rows += `<tr class="row-section"><td colspan="6">${label}, <span class="mono">${esc((h.sections.find(x => x.name === label) || {}).cidr || "not declared")}</span></td></tr>`;
      rows += subs.map(s =>
        `<tr class="${s.reserved ? "row-reserved" : ""}"><td>${esc(s.name)}${s.delegation ? ` <span class="muted">⌁ ${esc(s.delegation)}</span>` : ""}</td><td class="mono">${s.cidr}</td><td class="mono">${s.reserved ? "-" : fmt(s.usable)}</td><td>${esc(s.purpose)}</td><td class="mono">${esc(s.rt)}</td><td class="mono">${esc(s.nsg)}</td></tr>`
      ).join("");
    });
    html += tbl(["Subnet", "CIDR", "Usable", "Purpose", "Route Table", "NSG"], rows);

    const pubLbs = plan.publicLbs || [];
    if (plan.ilbs.length || pubLbs.length) {
      html += `<h3 style="margin-top:14px">Load balancers</h3>`;
      html += tbl(["Load balancer", "Frontend", "Subnet", "Backend Pool", "Purpose"],
        pubLbs.map(l => `<tr><td>${esc(l.name)} <span class="muted">public</span></td><td>${esc(l.frontend)}</td><td>${esc(l.subnet)}</td><td>${esc(l.pool)}</td><td class="muted">${esc(l.purpose)}</td></tr>`).join("") +
        plan.ilbs.map(l => `<tr><td>${esc(l.name)}</td><td class="mono">${l.vip}</td><td>${esc(l.subnet)}</td><td>${esc(l.pool)}</td><td class="muted">${esc(l.purpose)}</td></tr>`).join(""));
      html += `<p class="hint" style="margin-top:6px">${pubLbs.length ? "Public: one load-balancing rule per published port, NVAs source-NAT to their internal NIC. " : ""}Internal: Standard SKU with <b>HA ports</b>. Floating IP stays off: traffic is routed through the load balancer, not addressed to it, so an NVA needs no loopback address. Turn it on only where the vendor's design asks for it. <a class="ref" href="${MS}azure/architecture/networking/guide/network-virtual-appliance-high-availability" target="_blank" rel="noopener noreferrer" title="HA NVAs behind Standard Load Balancer, Microsoft Learn">ⓘ</a> 5-tuple session persistence for stateful inspection. Choosing a pattern (HA Ports vs Gateway Load Balancer vs SNAT vs Azure Firewall)? See the <a class="ref" href="${V.repoUrl}/blob/main/docs/highly-available-nvas.md" target="_blank" rel="noopener noreferrer" title="Highly Available NVAs, pattern-selection deep-dive">HA NVA guide</a>.</p>`;
    }

    if (plan.nva && plan.nva.tiers.length) {
      html += `<h3 style="margin-top:14px">NVA Inventory</h3>`;
      let rows2 = "";
      plan.nva.tiers.forEach(t => {
        t.groups.forEach((g, gi) => {
          const posBits = [g.chainIdx && t.nChain > 1 ? `hop ${g.chainIdx} of ${t.nChain}` : "",
            g.inMember ? (t.nIn > 1 ? `inbound hop ${g.inIdx} of ${t.nIn}` : g.role === "inbound" ? "inbound only" : "inbound and outbound") : "",
            g.role === "proxy" ? "outside the chain" : ""].filter(Boolean);
          const pos = posBits.length ? posBits.join(" · ") + " · " : "";
          const behind = [g.ilbName ? `behind ${esc(g.ilbName)} (VIP ${g.hop.ip})` : "", g.plbName ? `behind ${esc(g.plbName)} (public)` : ""].filter(Boolean).join(" and ");
          const head = g.vmss
            ? `VMSS Flex · autoscale ${g.scale.min}–${g.scale.max} ${behind}`
            : `${g.count}× ${g.ha ? `active-active ${behind}` : g.plbName ? `single instance ${behind}` : "single instance · next hop = NIC IP"}`;
          rows2 += `<tr class="row-section"><td colspan="4">${esc(g.display)}, ${esc(t.label)} tier · ${pos}${head}</td></tr>`;
          if (g.vmss) {
            rows2 += `<tr><td class="mono">${esc(g.vmssName)}</td><td class="mono">${g.extSubnet ? `dynamic <span class="muted">${g.extSubnet}${g.extIdle ? " · idle" : ""}</span>` : `<span class="muted">none (single-arm)</span>`}</td><td class="mono">dynamic <span class="muted">${g.intSubnet || t.intSubnet}</span></td><td class="mono">dynamic${t.mgmtSubnet ? ` <span class="muted">${t.mgmtSubnet}</span>` : ""}</td></tr>`;
          } else {
            rows2 += g.instances.map(x =>
              `<tr><td class="mono">${esc(x.name)}</td><td class="mono">${x.ext ? `${x.ext} <span class="muted">${g.extSubnet || t.extSubnet}${g.extIdle ? " · idle" : ""}</span>` : `<span class="muted">none (single-arm)</span>`}</td><td class="mono">${x.int} <span class="muted">${g.intSubnet || t.intSubnet}</span></td><td class="mono">${x.mgmt ? `${x.mgmt} <span class="muted">${t.mgmtSubnet || ""}</span>` : "-"}</td></tr>`).join("");
          }
        });
      });
      html += tbl(["NVA", "External NIC", "Internal NIC", "Mgmt NIC"], rows2);
      html += `<p class="hint" style="margin-top:6px">VM tiers get static NIC IPs from the first usable host (.4, .5, .6…). VMSS tiers receive dynamic NICs from the same subnets, the ILB VIP is the only stable address, so routing never changes on scale events.</p>`;
    }
    $("#hub-plan").innerHTML = html;
  }

  function renderSpokes() {
    const wrap = $("#spoke-plan");
    const allAllocs = plan.pools.flatMap(p => p.allocs.map(a => ({ ...a, pool: p.name })));
    const sandboxHtml = plan.sandbox
      ? `<h3 style="margin-top:14px">Sandbox VNets, isolated</h3>` +
        `<p class="hint">Never peered to the hub, never routed, never advertised: they are not part of the address plan and count against no limit. Every sandbox reuses the non-routable block <code>${esc(plan.sandbox.block)}</code>. Outbound access needs the sandbox's own NAT gateway.</p>` +
        tbl(["VNet (CAF name)", "Workload", "Env", "Size", "CIDR (reused)", "Peering", "Route table"],
          plan.sandbox.vnets.map(v => `<tr><td class="mono">${esc(v.name)}</td><td>${esc(v.label)}</td><td>${esc(v.env)}</td><td>${esc(v.size)}</td><td class="mono">${v.cidr}</td><td>${pill("none", "neutral")}</td><td class="muted">none</td></tr>`).join(""))
      : "";
    if (!allAllocs.length) { wrap.innerHTML = (plan.sandbox ? "" : `<p class="hint">No spokes yet, add workloads in the Spoke VNets card.</p>`) + sandboxHtml; return; }
    let html = "";

    plan.pools.filter(p => p.allocs.length).forEach(p => {
      const pct = Math.min(100, Math.round(p.used / p.size * 100));
      html += `<div class="meter" style="margin-bottom:10px"><div class="meter-top"><span><b>${esc(p.name)}</b> pool · <code>${p.cidr}</code> · ${p.allocs.length} spoke${p.allocs.length === 1 ? "" : "s"}</span><b>${pct}% used</b></div><div class="meter-bar"><div class="meter-fill ${pct > 80 ? "warn" : ""}" style="width:${pct}%"></div></div></div>`;
    });

    const MAXROWS = 300;
    html += tbl(["VNet (CAF name)", "Workload", "Env", "Type", "Size", "CIDR", "Route table"],
      allAllocs.slice(0, MAXROWS).map(a =>
        `<tr><td class="mono">${esc(a.name)}</td><td>${esc(a.label)}</td><td>${esc(a.env)}</td><td>${a.type === "online" ? pill("Online", "info") : "Corp"}</td><td>${esc(a.size)}</td><td class="mono">${a.cidr}${a.locked ? " " + pill("locked", "info") : ""}</td><td class="mono">${esc(a.rtName)}</td></tr>`).join(""));
    if (allAllocs.length > MAXROWS) html += `<p class="hint">…and ${fmt(allAllocs.length - MAXROWS)} more, the CSV / Markdown exports contain the full list.</p>`;

    // template breakdowns, worked example per template kind with real CAF names
    const kinds = [["std22", "Medium /22 spoke template"], ["std24", "Small /24 spoke template"], ["large20", "Large /20 spoke"],
      ["std22-online", "Medium /22 Online spoke template"], ["std24-online", "Small /24 Online spoke template"], ["large20-online", "Large /20 Online spoke"]];
    kinds.forEach(([k, label]) => {
      const sample = allAllocs.find(a => a.template === k);
      if (!sample) return;
      const t = plan.templates[k];
      html += `<details class="block" style="margin-top:10px"${blockAttrs("tpl:" + k)}><summary><svg class="chev" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M6 3.5 10.5 8 6 12.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>${esc(label)}<span class="sum-sub">example: ${esc(sample.name)} = ${sample.cidr}</span></summary><div class="block-body">` +
        tbl(["Subnet", "CIDR", "Usable", "Purpose", "NSG"],
          t.map(s => {
            const snet = s.reserved || s.tier.startsWith("(") ? s.tier : `snet-${s.tier}-${sample.nameBase}`;
            const nsg = s.reserved || s.tier.startsWith("(") ? "-" : `nsg-${s.tier}-${sample.nameBase}`;
            return `<tr class="${s.reserved ? "row-reserved" : ""}"><td class="mono">${esc(snet)}</td><td class="mono">${C.cidr(sample.base + s.off, s.prefix)}</td><td class="mono">${s.reserved || s.prefix === 20 ? "-" : fmt(C.usable(s.prefix))}</td><td>${esc(s.purpose)}</td><td class="mono">${esc(nsg)}</td></tr>`;
          }).join("")) +
        `<p class="hint" style="margin-top:8px">All subnets associate <code>${esc(sample.rtName)}</code> (the RT-Spoke-Workloads route set)${t.some(s => s.rt === "appgw") ? `, except the Application Gateway subnet, which takes <code>rt-appgw-${esc(sample.nameBase)}</code> (RT-Spoke-AppGateway: same routes, default route to Internet)` : ""}.${k === "std22" ? ` Effective usable across the five subnets ≈ 487. <a class="ref" href="${MS}azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing" target="_blank" rel="noopener noreferrer" title="CAF: plan for IP addressing, Azure reserves 5 IPs per subnet">ⓘ</a>` : ""}</p>` +
        `</div></details>`;
    });
    wrap.innerHTML = html + sandboxHtml;
  }

  /* open/closed state of every collapsible block survives re-renders */
  const openBlocks = new Set();
  document.addEventListener("toggle", (ev) => {
    const d = ev.target;
    if (!(d instanceof HTMLDetailsElement) || !d.dataset.key) return;
    if (d.open) openBlocks.add(d.dataset.key); else openBlocks.delete(d.dataset.key);
  }, true);
  const blockAttrs = (key) => ` data-key="${esc(key)}"${openBlocks.has(key) ? " open" : ""}`;
  const CHEV = `<svg class="chev" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M6 3.5 10.5 8 6 12.5" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  document.addEventListener("click", (ev) => {
    const b = ev.target.closest("[data-blocks]");
    if (!b) return;
    const open = b.dataset.open === "1";
    $$(`${b.dataset.blocks} details.block`).forEach(d => {
      d.open = open;
      if (open) openBlocks.add(d.dataset.key); else openBlocks.delete(d.dataset.key);
    });
  });

  function renderRoutes() {
    const wrap = $("#route-tables");
    const real = plan.routeTables.filter(rt => !rt.name.startsWith("("));
    $("#rt-count").textContent = real.length ? `${real.length} route table${real.length === 1 ? "" : "s"}, ${fmt(real.reduce((t, rt) => t + rt.routes.length, 0))} routes` : "";
    wrap.innerHTML = plan.routeTables.map(rt => {
      const bgpPill = rt.bgp === "Enabled" ? pill("BGP ✓ Enabled", "ok") : rt.bgp === "Disabled" ? pill("BGP ✕ Disabled", "neutral") : "";
      const countPill = rt.name.startsWith("(") ? "" : pill(`${rt.routes.length} route${rt.routes.length === 1 ? "" : "s"}`, "neutral");
      const body = rt.routes.length
        ? tbl(["Route", "Address Prefix", "Next Hop Type", "Next Hop"],
            rt.routes.map(r => `<tr><td>${esc(r.name)}</td><td class="mono">${esc(r.prefix)}</td><td>${esc(r.type)}</td><td class="mono">${esc(r.nextHop)}</td></tr>`).join(""))
        : "";
      return `<details class="block"${blockAttrs("rt:" + rt.name)}><summary>${CHEV}${esc(rt.name)}<span class="sum-sub">${esc(rt.appliesTo)}</span>${countPill}${bgpPill}</summary><div class="block-body">${body}${rt.note ? `<p class="hint">${noteHtml(rt.note)}</p>` : ""}</div></details>`;
    }).join("");

    $("#bgp-table").innerHTML = plan.bgpRows.length
      ? tbl(["Route table / subnet", "BGP propagation", "Reason"],
          plan.bgpRows.map(r => `<tr><td class="mono">${esc(r.name)}</td><td>${r.bgp === "Enabled" ? pill("Enabled", "ok") : r.bgp === "Disabled" ? pill("Disabled", "neutral") : pill(esc(r.bgp), "info")}</td><td class="muted">${esc(r.reason)}</td></tr>`).join(""))
      : `<p class="hint">No route tables in this design.</p>`;
  }

  function renderNsgs() {
    const wrap = $("#nsg-list");
    $("#nsg-count").textContent = plan.nsgs.length ? `${plan.nsgs.length} NSG${plan.nsgs.length === 1 ? "" : "s"}, ${fmt(plan.nsgs.reduce((t, x) => t + x.rules.length, 0))} rules` : "";
    if (!plan.nsgs.length) {
      wrap.innerHTML = `<div class="panel"><p class="hint">No NSGs generated, enable hub services or spokes.</p></div>`;
    } else {
      wrap.innerHTML = plan.nsgs.map(n => {
        const inbound = n.rules.filter(r => r.dir === "Inbound");
        const outbound = n.rules.filter(r => r.dir === "Outbound");
        const sec = (label, rules) => rules.length
          ? `<p class="hint" style="margin:8px 0 4px"><b>${label}</b></p>` + tbl(["Pri", "Name", "Source", "Destination", "Ports", "Proto", "Action"],
              rules.map(r => `<tr><td class="mono">${r.prio}</td><td>${esc(r.name)}</td><td class="mono">${esc(r.src)}</td><td class="mono">${esc(r.dst)}</td><td class="mono">${esc(r.port)}</td><td>${esc(r.proto)}</td><td>${r.action === "Deny" ? pill("Deny", "err") : pill("Allow", "ok")}</td></tr>`).join(""))
          : "";
        return `<details class="block"${blockAttrs("nsg:" + n.name)}><summary>${CHEV}${esc(n.name)}<span class="sum-sub">${esc(n.appliesTo)}</span>${pill(`${n.rules.length} rules`, "neutral")}${n.required ? pill("required", "info") : ""}</summary><div class="block-body">${sec("Inbound", inbound)}${sec("Outbound", outbound)}${n.note ? `<p class="hint">${noteHtml(n.note)}</p>` : ""}</div></details>`;
      }).join("");
    }
    $("#asg-table").innerHTML = tbl(["ASG", "Purpose", "Example members"],
      plan.asgs.map(x => `<tr><td class="mono">${esc(x.name)}</td><td>${esc(x.purpose)}</td><td class="muted">${esc(x.members)}</td></tr>`).join("")) +
      `<p class="hint" style="margin-top:6px">ASGs give dynamic membership and self-documenting rules; same region as the NIC, no cross-VNet mixing in a single rule (Section 10).</p>`;
  }

  function renderOps() {
    const p = plan.peering;
    $("#peering").innerHTML =
      `<p class="hint"><b>Hub → Spoke</b> (configured on the hub VNet)</p>` +
      tbl(["Flag", "Value", "Reason"], p.hubToSpoke.map(f => `<tr><td class="mono">${esc(f.flag)}</td><td class="mono">${f.value === "true" ? pill("true", "ok") : pill("false", "neutral")}</td><td class="muted">${noteHtml(f.why)}</td></tr>`).join("")) +
      `<p class="hint" style="margin-top:10px"><b>Spoke → Hub</b> (configured on each spoke VNet)</p>` +
      tbl(["Flag", "Value", "Reason"], p.spokeToHub.map(f => `<tr><td class="mono">${esc(f.flag)}</td><td class="mono">${f.value === "true" ? pill("true", "ok") : pill("false", "neutral")}</td><td class="muted">${noteHtml(f.why)}</td></tr>`).join("")) +
      p.notes.map(n => `<p class="hint" style="margin-top:8px">• ${noteHtml(n)}</p>`).join("");

    const d = plan.dns;
    $("#dns-pe").innerHTML = d
      ? tbl(["Endpoint", "Static IP", "Role"], [
          `<tr><td>DNS Resolver, Inbound</td><td class="mono">${d.inbound || "-"}</td><td class="muted">Spoke VNet DNS server + on-prem conditional-forwarder target</td></tr>`,
          `<tr><td>DNS Resolver, Outbound</td><td class="mono">${d.outbound || "-"}</td><td class="muted">Forwards on-prem domains out via the firewall</td></tr>`,
        ].join("")) +
        `<p class="hint" style="margin-top:8px"><b>Common privatelink zones:</b> ${d.zones.map(z => `<code>${esc(z)}</code>`).join(" ")}</p>` +
        d.notes.map(n => `<p class="hint" style="margin-top:6px">• ${noteHtml(n)}</p>`).join("")
      : `<p class="hint">DNS Private Resolver disabled, point spokes at your DNS servers and link privatelink zones to wherever resolution happens. Private Endpoint subnets still require <code>privateEndpointNetworkPolicies = Enabled</code> for NSG enforcement. <a class="ref" href="${MS}azure/private-link/private-endpoint-overview" target="_blank" rel="noopener noreferrer" title="Private endpoints overview, Microsoft Learn">ⓘ</a></p>`;
  }

  /* ───────────────────── SVG topology diagram ─────────────────
     Layout: on-prem/internet column (x24,w156) · hub (x256,w312)
     · spokes (x624,w188). Every text is truncated to its box and
     long chip subtitles wrap to a second line. "+N more spokes"
     toggles full expansion.                                      */
  function renderDiagram() {
    const s = plan.summary;
    const arch = state.security.arch;
    const hubSubs = plan.hub.subnets.filter(x => !x.reserved);
    const allSpokes = [
      ...(plan.platformVnets || []).map(v => ({ name: v.name, cidr: v.cidr, size: v.label, type: "platform", env: "platform",
        subs: v.subnets.filter(x => !x.reserved).map(x => x.name.replace(/^Subnet-/, "")).join(", ") })),
      ...plan.pools.flatMap(p => p.allocs),
    ];
    const COLLAPSED = 5 + (plan.platformVnets || []).length;
    const spokes = diagramExpanded ? allSpokes : allSpokes.slice(0, COLLAPSED);
    const more = allSpokes.length - spokes.length;

    const W = 824;
    const hubX = 256, hubW = 312, hubY = 70;
    const spX = 624, spW = 188;
    const CH_LABEL = 6.6, CH_SUB = 6.0, CH_TINY = 5.4;   // px per char approximations

    /* chips: a title and subtitle lines. Every chip names the subnet range(s) it lives in,
       so the hub reads like the VNets on the right: a name and its addresses.            */
    const chips = [];
    const chipW = hubW - 28;
    const subBudget = chipW - 24;
    const wrapSub = (txt) => {
      txt = String(txt ?? "");
      const maxChars = Math.floor(subBudget / CH_SUB);
      if (txt.length <= maxChars) return [txt];
      // wrap at the last separator before the budget
      let cut = txt.lastIndexOf(" · ", maxChars);
      if (cut < maxChars * 0.4) cut = txt.lastIndexOf(" ", maxChars);
      if (cut < maxChars * 0.4) cut = maxChars;
      const l1 = txt.slice(0, cut).trim();
      const l2 = txt.slice(cut).replace(/^[\s·]+/, "").trim();
      return [l1, fitPx(l2, subBudget, CH_SUB)];
    };
    /* cls: "" | "dg-ns" | "dg-ew", colors the chip border per traffic plane */
    const addChip = (label, sub, cls, opts) => chips.push({
      label: fitPx(label, chipW - 28, CH_LABEL),
      subs: [].concat(sub || []).filter(Boolean).flatMap(wrapSub),
      cls: cls || "",
      tip: [label].concat(sub || []).filter(Boolean).join(", ") + (opts && opts.note ? ". " + opts.note : ""),
      gw: !!(opts && opts.gw),
      egress: !!(opts && opts.egress),
      egName: (opts && opts.egName) || "",
      inbound: !!(opts && opts.inbound),
      inName: (opts && opts.inName) || "",
    });

    if (state.connectivity.expressRoute || state.connectivity.vpn) {
      const g = hubSubs.find(x => x.key === "gw");
      addChip("Gateway subnet, " + [state.connectivity.expressRoute && "ER", state.connectivity.vpn && "VPN"].filter(Boolean).join(" + "), g ? g.cidr : "", "", { gw: true });
    }
    const subOf = (k) => hubSubs.find(x => x.key === k);
    /* the subnets an NVA group's NICs live in: internal, and external or forward when it has one */
    const groupNets = (g) => `int ${g.intSubnet}` + (g.extSubnet ? ` · ${/forward/i.test(g.extName || "") ? "fwd" : "ext"} ${g.extSubnet}${g.extIdle ? " (idle)" : ""}` : "");
    const idleNote = (g) => g && g.extIdle ? "The external NIC is idle: East-West traffic enters and leaves through the internal NIC, and no route points at the external subnet. Tick East-West NVAs single-arm to plan without it" : "";
    const fwNets = () => {
      const a = subOf("azfw"), m = state.security.azfwMgmt !== false ? subOf("azfwm") : null;
      return a ? `AzureFirewallSubnet ${a.cidr}` + (m ? ` · mgmt ${m.cidr}` : "") : "";
    };
    if (plan.nva.tiers.length) {
      const grpTxt = (g) => g.vmss ? `VMSS ${g.scale.min}–${g.scale.max}` : `${g.count}× ${g.ha ? "HA" : "single"}`;
      const inb = plan.inbound;
      plan.nva.tiers.forEach(t => {
        const cls = arch === "dual" ? (t.key === "ns" ? "dg-ns" : "dg-ew") : "";
        const internet = t.key === "ns" || t.key === "fw";
        // a chained firewall renders at its slot among the outbound hops
        const fwHere = plan.azfw && plan.azfw.chain &&
          (plan.azfw.chain === "ew" ? t.key === "ew" : internet);
        const seq = t.groups.filter(g => g.chainIdx != null).map(g => ({ azfw: false, g }));
        if (fwHere) seq.splice((plan.azfw.chainPos || 1) - 1, 0, { azfw: true });
        const numbered = seq.length > 1;             // outbound hops are numbered in the order traffic crosses them
        /* every NVA chip names all three arms: internal, external or forward, management */
        const nets = (g) => groupNets(g) + (t.mgmtSubnet ? ` · mgmt ${t.mgmtSubnet}` : "");
        /* where a group stands on the inbound path */
        const inLine = (g) => !g.inMember ? "" : (t.nIn > 1 ? `inbound hop ${g.inIdx} of ${t.nIn}` : "inbound enters here") + (g.plbName ? ` · ${g.plbName}` : "");
        const hopChip = (si) => {
          const item = seq[si], last = si === seq.length - 1;
          const suffix = !last ? ` → hop ${si + 2}`
            : arch === "single" ? (numbered ? " → Internet / spokes" : ", all inspection")
            : (internet ? " → Internet" : " → spokes/on-prem");
          const isEgress = last && internet;
          const name = item.azfw ? "Azure Firewall" : (item.g.cfg && item.g.cfg.name ? item.g.display : t.label);
          const full = item.azfw ? "Azure Firewall" : item.g.display;      // "North-South hop 3", or the typed name
          // inbound enters at inbound hop 1, or at the firewall when it closes the chain and no NVA takes inbound
          const entry = item.azfw ? !!(isEgress && inb && inb.via === "azfw") : !!item.g.faces;
          const opts = { egress: isEgress, egName: full, inbound: entry, inName: item.azfw ? "Azure Firewall (DNAT)" : full, note: idleNote(item.g) };
          const num = numbered ? `${si + 1}. ` : "";
          if (item.azfw) addChip(`${num}Azure Firewall${suffix}`, [`private IP ${plan.azfw.ip}`, fwNets()], cls, opts);
          else addChip(`${num}${name} (${grpTxt(item.g)})${suffix}`, [`${item.g.hop.label} ${item.g.hop.ip}`, inLine(item.g), nets(item.g)], cls, opts);
        };
        /* chips follow the list, workload side first, so the outbound chain reads down and the inbound path up */
        const fwAt = seq.findIndex(x => x.azfw);
        let fwDone = fwAt < 0;
        t.groups.forEach(g => {
          const si = seq.findIndex(x => x.g === g);
          if (si >= 0) {
            if (!fwDone && fwAt < si) { hopChip(fwAt); fwDone = true; }
            hopChip(si);
          } else if (g.role === "proxy") {
            addChip(`${g.display} (${grpTxt(g)}) · ${internet ? "explicit proxy" : "direct access"}`, [`${g.hop.label} ${g.hop.ip}`, nets(g)], cls, { note: idleNote(g) });
          } else {
            addChip(`${g.display} (${grpTxt(g)})`, [inLine(g), g.hop.ip ? `${g.hop.label} ${g.hop.ip}` : "", nets(g)], cls, { inbound: !!g.faces, inName: g.display });
          }
        });
        if (!fwDone) hopChip(fwAt);
      });
    }
    if (plan.azfw && !plan.azfw.chain) {
      addChip(`Azure Firewall, ${plan.azfw.role}`, [`private IP ${plan.azfw.ip}`, fwNets()], "", arch === "azfw" ? { egress: true, egName: "Azure Firewall", inbound: true, inName: "Azure Firewall (DNAT)" } : null);
    }
    /* the hub box lists only what lives in the hub; platform VNets are drawn on the right */
    const svcLines = [
      state.services.bastion && subOf("bastion") && `Bastion ${subOf("bastion").cidr}`,
      state.services.dns && subOf("dnsin") && `DNS Resolver ${subOf("dnsin").cidr}${subOf("dnsout") ? " + " + subOf("dnsout").cidr : ""}`,
      subOf("rs") && `Route Server ${subOf("rs").cidr}`,
    ].filter(Boolean);
    if (svcLines.length) addChip("Hub services", svcLines);

    const chipH = (c) => 22 + c.subs.length * 12;
    const legendH = arch === "dual" ? 14 : 0;         // N-S / E-W colour legend, under the chips
    const hubH = Math.max(80, 30 + chips.reduce((a, c) => a + chipH(c) + 8, 0) + 8 + legendH);
    // spokes are centered against the hub's height
    const nSandboxDg = plan.sandbox ? plan.sandbox.vnets.length : 0;
    const nPlatDg = spokes.filter(sp => sp.type === "platform").length;
    const platGap = nPlatDg ? 28 : 0;                 // room for the spokes caption below the platform VNets
    const spokesBlockH = Math.max(spokes.length, 1) * 52 + (allSpokes.length > COLLAPSED ? 30 : 0) + (nSandboxDg ? 20 : 0) + platGap;
    const spStart = Math.max(36, hubY + hubH / 2 - spokesBlockH / 2);
    const yOfSpoke = (i) => spStart + i * 52 + (i >= nPlatDg ? platGap : 0);
    let H = Math.max(300, hubY + hubH + 40, spStart + spokesBlockH + 40);

    let inner = "", iy = hubY + 26;
    let egressY = null, egressName = null, inboundY = null, inboundName = null, gwY = null;
    chips.forEach(c => {
      const h = chipH(c);
      if (c.gw) gwY = iy + h / 2;
      if (c.egress) { egressY = iy + h / 2; egressName = c.egName; }
      if (c.inbound && inboundY == null) { inboundY = iy + h / 2; inboundName = c.inName; }
      inner += `<g><title>${esc(c.tip)}</title>
        <rect x="${hubX + 14}" y="${iy}" width="${chipW}" height="${h}" rx="6" class="dg-box ${c.cls}"></rect>
        ${c.cls ? `<circle cx="${hubX + 21}" cy="${iy + h / 2}" r="2.6" class="dgc-${c.cls === "dg-ns" ? "ns" : "ew"}"></circle>` : ""}
        <text x="${hubX + 28}" y="${iy + 15}" class="dg-label">${esc(c.label)}</text>` +
        c.subs.map((l, i) => `<text x="${hubX + 28}" y="${iy + 27 + i * 12}" class="dg-sub">${esc(l)}</text>`).join("") +
        `</g>`;
      iy += h + 8;
    });

    /* left column. On-Premises sits level with the gateway subnet, where its links land;
       the Internet box sits level with the element that egresses. The gateway chip is always
       above the inspection chips, so On-Premises is the upper box and no line crosses another. */
    const leftW = 156, netH = 56, boxGap = 22;
    const hasOp = !!s.onpremCount;
    const opH = hasOp ? 34 + Math.min(plan.onprem.length, 3) * 14 + (plan.onprem.length > 3 ? 14 : 0) : 0;
    const netAnchor = egressY != null ? egressY : inboundY != null ? inboundY : hubY + hubH / 2;
    let netY = netAnchor - netH / 2, opY = 0;
    if (hasOp) {
      opY = (gwY != null ? gwY : hubY + 44) - opH / 2;
      const clash = opY + opH + boxGap - netY;
      if (clash > 0) { opY -= clash / 2; netY += clash / 2; }      // share the shift, so both links stay gentle
      if (opY < 16) { netY += 16 - opY; opY = 16; }
    }
    netY = Math.max(16, netY);
    H = Math.max(H, netY + netH + 24);
    /* outbound and inbound are different paths: name where each one meets the hub */
    const nOnline = s.onlineSpokes || 0;
    const outSub = arch === "none" ? "out: NAT GW / public IPs" : egressName ? `out: ${egressName}` : "out: no egress path";
    const inHops = plan.inbound && plan.inbound.lb ? plan.inbound.groups : [];
    const inSub = inboundName ? `in: ${inboundName}${inHops.length > 1 ? ` (1 of ${inHops.length})` : ""}` : nOnline ? `in: ${nOnline} Online spoke${nOnline === 1 ? "" : "s"}` : "in: none planned";
    const inTip = inHops.length ? `Internet inbound: ${plan.inbound.lb} → ${inHops.join(" → ")} → workload`
      : inboundName ? "Internet inbound enters at the Azure Firewall public IP, through DNAT rules"
      : nOnline ? "Internet inbound enters only through the Application Gateway of each Online spoke, never through the hub"
      : "No Internet inbound is planned: no public load balancer in the hub and no Online spoke";
    let left = `<g><title>${esc((arch === "none" ? "Internet egress via per-subnet NAT Gateways / public IPs (no central inspection)" : egressName ? `Internet egress leaves the hub at ${egressName}` : "No element currently provides internet egress") + ". " + inTip)}</title>
      <rect x="24" y="${netY}" width="${leftW}" height="${netH}" rx="8" class="dg-box"></rect>
      <text x="${24 + leftW / 2}" y="${netY + 19}" text-anchor="middle" class="dg-label">Internet</text>
      <text x="${24 + leftW / 2}" y="${netY + 33}" text-anchor="middle" class="dg-tiny">${esc(fitPx(outSub, leftW - 12, CH_TINY))}</text>
      <text x="${24 + leftW / 2}" y="${netY + 46}" text-anchor="middle" class="dg-tiny">${esc(fitPx(inSub, leftW - 12, CH_TINY))}</text></g>`;
    /* a link from a left box to the hub edge: straight when both ends are level, a soft curve otherwise */
    const gapL = 24 + leftW, gapR = hubX, midX = (gapL + gapR) / 2;
    const link = (y0, y1, cls, tip, label, labelDy) =>
      `<g><title>${esc(tip)}</title><path class="dg-line ${cls}" d="M${gapL} ${y0} C ${gapL + 30} ${y0}, ${gapR - 30} ${y1}, ${gapR} ${y1}"></path>` +
      (label ? `<text x="${midX}" y="${(y0 + y1) / 2 + labelDy}" text-anchor="middle" class="dg-tiny">${esc(fitPx(label, gapR - gapL - 10, CH_TINY))}</text>` : "") + `</g>`;
    let leftLines = "";
    {
      // one line leaves from the middle of the box; two lines share it, 9 px either side
      const both = egressY != null && inboundY != null;
      const same = both && Math.abs(egressY - inboundY) < 1;
      const mid = netY + netH / 2;
      if (egressY != null) leftLines += link(mid - (both ? 9 : 0), egressY - (same ? 5 : 0), "dashed", `Outbound path, exits at ${egressName || ""}`);
      if (inboundY != null) leftLines += link(mid + (both ? 9 : 0), inboundY + (same ? 5 : 0), "accent", inTip);
    }
    if (hasOp) {
      left += `<rect x="24" y="${opY}" width="${leftW}" height="${opH}" rx="8" class="dg-box"></rect>
        <text x="${24 + leftW / 2}" y="${opY + 18}" text-anchor="middle" class="dg-label">On-Premises</text>` +
        plan.onprem.slice(0, 3).map((o, i) => `<text x="${24 + leftW / 2}" y="${opY + 32 + i * 14}" text-anchor="middle" class="dg-sub">${esc(fitPx(o.cidr, leftW - 14, CH_SUB))}</text>`).join("") +
        (plan.onprem.length > 3 ? `<text x="${24 + leftW / 2}" y="${opY + 32 + 3 * 14}" text-anchor="middle" class="dg-tiny">+${plan.onprem.length - 3} more</text>` : "");
      // hybrid links end at the gateway subnet: ER solid; VPN dashed when it backs ER up, solid when alone
      const er = state.connectivity.expressRoute, vpn = state.connectivity.vpn;
      const opMid = opY + opH / 2, gwAt = gwY != null ? gwY : opMid;
      if (er && vpn) {
        leftLines += link(opMid - 9, gwAt - 5, "accent", "ExpressRoute, primary path, to the gateway subnet", "ER", -5) +
                     link(opMid + 9, gwAt + 5, "accent dashed", "VPN, backup path, to the gateway subnet", "VPN · backup", 14);
      } else if (er || vpn) {
        leftLines += link(opMid, gwAt, "accent", `${er ? "ExpressRoute" : "VPN"}, primary path, to the gateway subnet`, er ? "ER" : "VPN", -5);
      }
    }

    /* right: spokes (expandable) */
    let right = "", rightLines = "";
    spokes.forEach((sp, i) => {
      const y = yOfSpoke(i);
      const isPlat = sp.type === "platform";
      right += `<g><title>${isPlat ? `${esc(sp.name)} · ${esc(sp.cidr)} · ${esc(sp.size)} platform VNet, peered to the hub · ${esc(sp.subs)}` : `${esc(sp.name)} · ${esc(sp.cidr)} · ${esc(sp.size)} · env ${esc(sp.env)}`}</title>
        <rect x="${spX}" y="${y}" width="${spW}" height="40" rx="7" class="dg-box${isPlat ? " dg-plat" : ""}"></rect>
        <text x="${spX + 10}" y="${y + 17}" class="dg-label">${esc(fitPx(sp.name, spW - 20, CH_LABEL))}</text>
        <text x="${spX + 10}" y="${y + 30}" class="dg-sub">${esc(sp.cidr)} · ${esc(sp.type === "online" ? "Online" : fitPx(sp.size, 70, CH_SUB))}</text></g>`;
      rightLines += `<path class="dg-line" d="M${hubX + hubW} ${hubY + hubH / 2} C ${hubX + hubW + 28} ${hubY + hubH / 2}, ${spX - 28} ${y + 20}, ${spX} ${y + 20}"></path>`;
    });
    if (allSpokes.length > COLLAPSED) {
      const y = spStart + spokes.length * 52 + 16 + platGap;
      const txt = diagramExpanded ? "− show fewer spokes" : `+${fmt(more)} more spoke${more === 1 ? "" : "s"}, show all`;
      right += `<text id="dg-more" x="${spX + spW / 2}" y="${y}" text-anchor="middle" class="dg-link" role="button" tabindex="0">${esc(txt)}</text>`;
    }
    if (allSpokes.length === (plan.platformVnets || []).length) right += `<text x="${spX + spW / 2}" y="${yOfSpoke(nPlatDg) + (nPlatDg ? 14 : 24)}" text-anchor="middle" class="dg-tiny">no spokes yet</text>`;
    if (nSandboxDg) {
      const ySb = spStart + Math.max(spokes.length, 1) * 52 + (allSpokes.length > COLLAPSED ? 34 : 6) + platGap;
      right += `<text x="${spX + spW / 2}" y="${ySb}" text-anchor="middle" class="dg-tiny"><title>Sandbox VNets are isolated: never peered to the hub, never routed</title>${esc(fitPx(`+ ${nSandboxDg} sandbox VNet${nSandboxDg === 1 ? "" : "s"}, isolated (not peered)`, spW + 40, CH_TINY))}</text>`;
    }

    const svg = `<svg viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Network topology diagram">
      ${leftLines}${rightLines}
      <rect x="${hubX}" y="${hubY}" width="${hubW}" height="${hubH}" rx="10" class="dg-box dg-hub"><title>${esc(plan.hub.name)}, ${esc(plan.hub.prefixes.join(" + "))}</title></rect>
      <text x="${hubX + 14}" y="${hubY + 18}" class="dg-label">${esc(fitPx("Hub VNet · " + plan.hub.name, hubW - 112, CH_LABEL))}<title>${esc(plan.hub.name)}, Connectivity subscription</title></text>
      <text x="${hubX + hubW - 14}" y="${hubY + 18}" text-anchor="end" class="dg-sub"><title>Address space of the hub VNet</title>${esc((plan.hub.prefixes[0] || "") + (plan.hub.prefixes.length > 1 ? ` +${plan.hub.prefixes.length - 1}` : ""))}</text>
      ${legendH ? `<text x="${hubX + hubW - 14}" y="${hubY + hubH - 8}" text-anchor="end" class="dg-sub"><tspan class="dgc-ns">●</tspan> N-S <tspan class="dgc-ew">●</tspan> E-W</text>` : ""}
      ${inner}${left}${right}
      ${nPlatDg ? `<text x="${spX + spW / 2}" y="${Math.max(16, spStart - 12)}" text-anchor="middle" class="dg-tiny">${esc(fitPx("platform VNets, peered to the hub", spW + 40, CH_TINY))}</text>` : ""}
      <text x="${spX + spW / 2}" y="${nPlatDg ? yOfSpoke(nPlatDg) - 10 : Math.max(16, spStart - 12)}" text-anchor="middle" class="dg-tiny">${esc(fitPx(`spokes, peered, ${arch !== "none" ? "transit via hub inspection" : "no transit"}`, spW + 40, CH_TINY))}</text>
    </svg>`;
    $("#diagram").innerHTML = svg;
    const moreEl = $("#dg-more");
    if (moreEl) {
      const toggle = () => { diagramExpanded = !diagramExpanded; renderDiagram(); };
      moreEl.addEventListener("click", toggle);
      moreEl.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    }
  }

  /* ═══════════════════════ EXPORTS ═══════════════════════════ */

  /* Markdown / CSV / JSON serializers live in js/export.js (LZ_EXPORT)
     so the browser, the Node regeneration tool and the unit tests all
     produce identical artifacts.                                      */
  const buildMarkdown = () => X.buildMarkdown(plan, state);
  const csvAll = () => X.csvAll(plan);
  const csvSubnets = () => X.csvSubnets(plan);
  const csvRoutes = () => X.csvRoutes(plan);
  const csvNsg = () => X.csvNsg(plan);
  const designJson = () => X.designJson(state);

  $("#exp-md").addEventListener("click", () => { download("azip-ranger-design.md", buildMarkdown(), "text/markdown"); toast("Markdown report downloaded"); });
  $("#exp-csv-all").addEventListener("click", () => { download("azip-ranger-all.csv", csvAll(), "text/csv"); toast("Combined CSV downloaded"); });
  $("#exp-csv-subnets").addEventListener("click", () => { download("azip-ranger-subnets.csv", csvSubnets(), "text/csv"); toast("Subnets CSV downloaded"); });
  $("#exp-csv-routes").addEventListener("click", () => { download("azip-ranger-route-tables.csv", csvRoutes(), "text/csv"); toast("Route tables CSV downloaded"); });
  $("#exp-csv-nsg").addEventListener("click", () => { download("azip-ranger-nsg-rules.csv", csvNsg(), "text/csv"); toast("NSG rules CSV downloaded"); });
  $("#exp-json").addEventListener("click", () => { download("azip-ranger-design.json", designJson(), "application/json"); toast("Design file downloaded"); });

  $("#btn-save").addEventListener("click", () => { download("azip-ranger-design.json", designJson(), "application/json"); toast("Design saved as azip-ranger-design.json"); });
  $("#btn-load").addEventListener("click", () => $("#file-load").click());
  $("#file-load").addEventListener("change", (e) => {
    const f = e.target.files[0];
    if (!f) return;
    const rd = new FileReader();
    rd.onload = () => {
      try {
        const data = JSON.parse(rd.result);
        if (!data || !data.state || !data.state.azure) throw new Error("not a designer file");
        withUndo(`Loaded ${f.name}`, () => {
          state = normalizeLegacy(Object.assign(E.defaultState(), data.state));
          state.onprem = Array.isArray(data.state.onprem) ? data.state.onprem : [];
          prevCidrs = null;
          writeInputs();
          recompute();
        }, true);
      } catch (err) {
        toast("Could not load: " + err.message);
      }
      e.target.value = "";
    };
    rd.readAsText(f);
  });
  $("#btn-reset").addEventListener("click", () => {
    withUndo(`Reset to v${V.ipPlan} reference defaults`, () => {
      state = E.defaultState();
      diagramExpanded = false;
      spokeFilter = ""; $("#spoke-filter").value = "";
      prevCidrs = null;
      writeInputs();
      recompute();
    }, true);
  });

  /* ───────────────────────── tabs ─────────────────────────────
     Only the visible tab is rendered; the others are marked dirty
     and rendered when opened. The active tab lives in the URL hash. */
  const TABS = ["overview", "plan", "routing", "security", "ops", "export"];
  const RENDER = {
    overview: () => { renderSummary(); renderDiagram(); renderCapacity(); },
    plan:     () => { renderLandingZones(); renderMaster(); renderHub(); renderPlatform(); renderSpokes(); },
    routing:  () => { renderRoutes(); },
    security: () => { renderNsgs(); },
    ops:      () => { renderOps(); },
    export:   () => {},
  };
  const dirty = {};
  let activeTab = "overview";
  function renderTab(id) {
    if (!plan || !plan.ok || !dirty[id]) return;
    RENDER[id]();
    dirty[id] = false;
  }
  function selectTab(id, opts) {
    if (!TABS.includes(id)) id = "overview";
    activeTab = id;
    $$(".tab").forEach(b => {
      const on = b.id === `tabbtn-${id}`;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    });
    $$("[role=tabpanel]").forEach(p => { p.hidden = p.id !== `tab-${id}`; });
    renderTab(id);
    const btn = $(`#tabbtn-${id}`);
    if (opts && opts.focus) btn.focus();
    if (btn.scrollIntoView) btn.scrollIntoView({ block: "nearest", inline: "nearest" });
    if (!opts || opts.hash !== false) { try { history.replaceState(null, "", `#${id}`); } catch (e) { /* file:// */ } }
  }
  $$(".tab").forEach(btn => btn.addEventListener("click", () => selectTab(btn.id.replace("tabbtn-", ""))));
  $(".tabs").addEventListener("keydown", (ev) => {
    const i = TABS.indexOf(activeTab);
    const next = ev.key === "ArrowRight" ? TABS[(i + 1) % TABS.length]
      : ev.key === "ArrowLeft" ? TABS[(i - 1 + TABS.length) % TABS.length]
      : ev.key === "Home" ? TABS[0] : ev.key === "End" ? TABS[TABS.length - 1] : null;
    if (!next) return;
    ev.preventDefault();
    selectTab(next, { focus: true });
  });
  window.addEventListener("hashchange", () => selectTab(location.hash.slice(1), { hash: false }));

  /* ───────────────────── input steps (accordion) ────────────── */
  function openStep(name) {
    ui.step = name || "";
    saveUi();
    $$(".step").forEach(st => {
      const open = st.dataset.step === ui.step;
      st.classList.toggle("open", open);
      st.querySelector(".step-head").setAttribute("aria-expanded", open ? "true" : "false");
      st.querySelector(".step-body").hidden = !open;
    });
  }
  $$(".step-head").forEach(hd => hd.addEventListener("click", () => {
    const name = hd.closest(".step").dataset.step;
    openStep(ui.step === name ? "" : name);
  }));
  function syncSteps() {
    const eff = (plan && plan.mode) || state.azure.mode;
    const nOn = (state.onprem || []).filter(o => (o.cidr || "").trim()).length;
    $("#sum-network").textContent = [state.azure.cidr.trim() || "no supernet", state.azure.region || "", eff === "auto" ? "Auto" : "Reference", `${nOn} on-prem`].filter(Boolean).join(" · ");
    const archName = { dual: "Dual NVA tier", single: "Single NVA tier", azfw: "Azure Firewall", none: "No inspection" }[state.security.arch] || "";
    const hyb = [state.connectivity.expressRoute && "ER", state.connectivity.vpn && "VPN"].filter(Boolean).join(" + ") || "no gateway";
    const svcOn = Object.values(state.services).filter(Boolean).length;
    const pfs = state.platform || {};
    const nPlat = [pfs.identity !== false, pfs.management !== false, pfs.security === true].filter(Boolean).length;
    $("#sum-hub").textContent = `${archName} · ${hyb} · ${nPlat} platform VNet${nPlat === 1 ? "" : "s"}`;
    const namedSp = (state.spokes || []).filter(s => String(s.name || "").trim());
    const nSandbox = namedSp.filter(s => s.type === "sandbox").length;
    const nSp = namedSp.length - nSandbox;
    const nOnline = namedSp.filter(s => s.type === "online").length;
    const nLocked = namedSp.filter(s => s.locked && s.type !== "sandbox").length;
    $("#sum-workloads").textContent = [`${nSp} spoke${nSp === 1 ? "" : "s"}`, nOnline ? `${nOnline} online` : "", nSandbox ? `${nSandbox} sandbox` : "", nLocked ? `${nLocked} locked` : ""].filter(Boolean).join(" · ");
    const worst = {};
    plan.msgs.forEach(m => {
      const t = fieldTarget(m.field);
      if (!t || m.level === "info") return;
      if (m.level === "err" || !worst[t.step]) worst[t.step] = m.level;
    });
    $$(".step").forEach(st => {
      st.classList.toggle("has-err", worst[st.dataset.step] === "err");
      st.classList.toggle("has-warn", worst[st.dataset.step] === "warn");
    });
  }

  /* ─────────── inspection: basic view vs advanced options ─────── */
  function advancedInUse() {
    const s = state.security;
    if (!(s.arch === "dual" || s.arch === "single")) return false;
    /* the basic view shows a tier as one group in its default direction: both for North-South, the chain for East-West */
    const tierAdv = (t, dflt) => !!t && Array.isArray(t.groups) && (t.groups.length > 1 ||
      t.groups.some(g => (g.name || "").trim() || groupRole(g) !== dflt || (g.names || []).some(x => (x || "").trim())));
    return tierAdv(s.ns, "both") || (s.arch === "dual" && tierAdv(s.ew, "chain")) || !!s.azfwAdd || s.azfwReserve === false ||
      (s.arch === "dual" && !!s.ewSingleArm) || !!s.nvaMgmtOob || (s.arch === "dual" && !!s.nvaMgmtSplit);
  }
  function syncAdvanced() {
    const inUse = advancedInUse();
    const show = ui.advanced || inUse;
    const nva = state.security.arch === "dual" || state.security.arch === "single";
    $("#card-security").classList.toggle("show-adv", show);
    const btn = $("#sec-adv-toggle");
    btn.hidden = !nva;
    btn.disabled = inUse;
    btn.setAttribute("aria-expanded", show ? "true" : "false");
    btn.querySelector("span").textContent = inUse ? "Advanced options are in use"
      : show ? "Hide advanced options" : "Advanced: chains, naming, Azure Firewall chaining";
  }
  $("#sec-adv-toggle").addEventListener("click", () => { ui.advanced = !ui.advanced; saveUi(); syncAdvanced(); });

  /* ─────────── phones / tablets: inputs or design, one at a time ── */
  function setView(v) {
    const next = v === "results" ? "results" : "config";
    const changed = ui.view !== next;
    ui.view = next;
    $("#layout").dataset.view = next;
    $$(".viewbar-btn").forEach(b => {
      const on = b.dataset.view === next;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    if (changed && getComputedStyle($("#viewbar")).display !== "none") window.scrollTo(0, 0);
  }
  $$(".viewbar-btn").forEach(b => b.addEventListener("click", () => setView(b.dataset.view)));
  // "Skip to results" must also work when the results pane is the hidden one
  $(".skip-link").addEventListener("click", () => setView("results"));

  /* ─────────────────────── recompute ──────────────────────────
     The engine and the input-side feedback always run at once (about a
     millisecond). Rendering the results is the expensive part: only the
     visible tab is drawn, and while typing it is debounced.            */
  function renderResults() {
    if (plan.ok) { renderTab(activeTab); return; }
    const placeholder = `<p class="hint err">Fix the configuration errors to generate the design.</p>`;
    $("#summary-cards").innerHTML = ""; $("#diagram").innerHTML = placeholder;
    $("#capacity").innerHTML = ""; $("#master-plan").innerHTML = placeholder;
    $("#hub-plan").innerHTML = ""; $("#spoke-plan").innerHTML = ""; $("#lz-plan").innerHTML = ""; $("#platform-plan").innerHTML = "";
    $("#route-tables").innerHTML = placeholder; $("#bgp-table").innerHTML = "";
    $("#nsg-list").innerHTML = placeholder; $("#asg-table").innerHTML = "";
    $("#peering").innerHTML = placeholder; $("#dns-pe").innerHTML = "";
    $("#rt-count").textContent = ""; $("#nsg-count").textContent = "";
  }
  const renderResultsSoon = debounce(() => renderResults(), 120);

  function recompute(immediate) {
    readStaticInputs();
    plan = E.buildPlan(state);
    syncConfigVisibility();
    syncAdvanced();
    renderHealth();
    syncSteps();
    trackMoves(immediate);
    syncRowFeedback();
    renderPoolMeters();
    syncExportGate();
    TABS.forEach(t => { dirty[t] = true; });
    if (immediate === false) renderResultsSoon(); else renderResults();
    try { localStorage.setItem(LS_STATE, JSON.stringify(state)); } catch (e) {}
  }

  /* Reports are only emitted from an error-free plan. The design file
     (.json) stays available so unfinished work can always be saved.     */
  function syncExportGate() {
    const errs = plan ? plan.msgs.filter(m => m.level === "err").length : 0;
    const blocked = !plan || !plan.ok || errs > 0;
    ["#exp-md", "#exp-csv-all", "#exp-csv-subnets", "#exp-csv-routes", "#exp-csv-nsg"].forEach(sel => {
      const b = $(sel);
      if (b) { b.disabled = blocked; b.setAttribute("aria-disabled", blocked ? "true" : "false"); }
    });
    const gate = $("#export-gate");
    if (gate) {
      gate.hidden = !blocked;
      gate.textContent = blocked
        ? `Reports are locked: fix ${errs || "the"} configuration error${errs === 1 ? "" : "s"} first (open the status chip above for the list). The design file (.json) can still be saved.`
        : "";
    }
    const tabBtn = $("#tabbtn-export");
    if (tabBtn) tabBtn.classList.toggle("has-error", blocked);
  }

  // bind every static input (dynamic rows bind their own listeners);
  // typing is debounced on the results side, clicks render at once
  $$(".config input, .config select").forEach(el => {
    if (el.id === "spoke-filter") return;                       // filters the list, not the design
    const typing = el.tagName !== "SELECT" && (el.type === "text" || el.type === "number");
    el.addEventListener(typing ? "input" : "change", () => recompute(typing ? false : undefined));
  });

  /* ─────────────────────── boot ─────────────────────────────── */
  function populateConfigLists() {
    const fill = (sel, items) => { const el = $(sel); if (el) el.innerHTML = (items || []).map(i => `<option value="${esc(i.value)}">${esc(i.name)}</option>`).join(""); };
    fill("#region-list", CFG.regions);
    fill("#env-list", CFG.environments);
    ["ns", "ew"].forEach(k => {
      const b = $(`#${k}-add-group`);
      if (b) b.addEventListener("click", () => {
        state.security[k].groups.push({ kind: "vm", count: 2, min: 2, max: 4, name: "", names: [] });
        state.security[k].groups = E.orderGroups(state.security[k].groups);      // a new group is the next hop of the chain
        renderTierGroups(k);
        recompute();
      });
    });
  }
  populateConfigLists();
  initTheme();
  applyVersion();
  try {
    const saved = localStorage.getItem(LS_STATE);
    if (saved) {
      const s = JSON.parse(saved);
      if (s && s.azure) { state = normalizeLegacy(Object.assign(E.defaultState(), s)); state.onprem = Array.isArray(s.onprem) ? s.onprem : []; }
    }
  } catch (e) { /* ignore corrupt saves */ }
  writeInputs();
  openStep(["network", "hub", "workloads"].includes(ui.step) ? ui.step : (ui.step === "" ? "" : "network"));
  setView("config");
  selectTab(location.hash.slice(1) || "overview", { hash: false });
  recompute();
}());
