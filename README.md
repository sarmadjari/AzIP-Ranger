# AzIP-Ranger: Azure Landing Zone Network Designer

> **Interactive Hub & Spoke IP Planning, Routing, and Security Catalogs**
>
> ⚡ *100% client-side, zero server dependencies, runs entirely in your browser.*

[![Aesthetics](https://img.shields.io/badge/Aesthetics-Modern-blueviolet)](#)
[![Tech Stack](https://img.shields.io/badge/Tech--Stack-Vanilla%20JS%20%2F%20CSS-blue)](#)
[![Deployment](https://img.shields.io/badge/Deployment-GitHub%20Pages-success)](#)

---

**AzIP-Ranger** is a free, lightweight helper tool to plan your Azure Landing Zone IP ranges. It is designed to be used completely as-is. The utility turns a few structured inputs into a complete, validated Azure landing zone network architecture, automating Microsoft Cloud Adoption Framework (CAF) guidelines for IP addressing, routing tables, and security boundaries.
> **Live demo:** https://azip.sarmad.no/

## 🚀 Key Features

* **Flexible Architectures**: Choose from dual-tier NVA (North-South & East-West), single-tier NVA, Azure Firewall-only, or direct routing. You can also chain Azure Firewall right into your NVA setup.
* **Auto-Assigned IPs**: The engine handles all the tricky VIP layouts (`.100`, `.101`, etc.) and static NIC assignments (`.4` to `.99`) for HA clusters and VMSS.
* **Spoke Sizing**: Use standard `S` (`/24`), `M` (`/22`), or `L` (`/20`) sizes, or switch to "Auto Right-Size" mode to pack spokes as tightly as possible. **Lock** a spoke to freeze its address range: everything unlocked re-packs around it, so a deployed VNet never renumbers. Existing VNets can be brought in locked to their real range.
* **CAF Archetypes**: Each spoke is Corp (hub-routed, private), Online (adds an Application Gateway subnet with the route table and NSG that v2 requires) or Sandbox (isolated: never peered, never routed, outside the address plan).
* **CAF-style Naming**: Spoke VNets, subnets, NSGs, route tables and chain load balancers use CAF abbreviations (`vnet-`, `snet-`, `nsg-`, `rt-`, `lbi-`, `vmss-`). Hub and platform objects use them too in new designs (`rt-gateway-subnet-<region>`, `nsg-bastion-<region>`, `lbi-ns-outbound-<region>`, `snet-ns-internal`); a design saved earlier keeps its descriptive names (`RT-GatewaySubnet`, `NSG-Bastion`). Azure-mandated subnet names never change.
* **CAF Platform Landing Zone**: The hub (Connectivity) holds gateways, firewall or NVAs, Bastion and DNS only. Identity, Management and Security each get their own VNet, optional and predefined, peered to the hub, so spoke route tables need no hub routes. The IP Plan tab lists every part of the landing zone with its VNet.
* **Azure-native by default**: New designs start with Azure Firewall. NVA tiers stay one click away, with options for single-arm East-West appliances, out-of-band management egress and a hub that declares only the address space it uses.
* **Inbound and outbound, each a path**: a North-South group has a position on the outbound path, on the inbound path, on both, or on neither (an explicit proxy). Each path has its own order and reads the way traffic crosses it: for example inbound A → B → C → D with outbound E → B → F, or two shared layers crossed inner-then-outer going out and outer-then-inner coming in. The public load balancer, the per-hop subnets, route tables and load balancers are planned, and what cannot be routed is refused with the fix. HTTP(S) still belongs behind an Application Gateway in an Online spoke.
* **Management networks**: every NVA chip shows its internal, external and management subnet. Manage all appliances from one subnet, or give North-South and East-West their own, closed to each other.
* **Guided Inputs**: Three steps (Network, Platform, Workloads). Advanced options such as NVA chains stay out of the way until needed. One status chip lists every finding and jumps to the input it is about; each spoke shows its address range and name as you type. Destructive actions (remove, reset, load) offer Undo.
* **Visual Topology**: See your design live with an interactive SVG diagram that shows traffic flow, routing paths, and spoke details.
* **Export Options**: Save your work as JSON, download a Markdown report, or grab CSVs for subnets, route tables, and NSG rules.

## 📂 Project Structure

```text
AzIP-Ranger/
├── index.html        # Main application UI (header badge shows engine + plan version)
├── README.md         # Project documentation (this file)
├── LICENSE           # MIT License terms
├── .nojekyll         # Disables Jekyll processing on GitHub Pages
├── css/
│   └── styles.css    # Premium, responsive theme styles (light/dark)
├── js/
│   ├── version.js    # SINGLE SOURCE OF TRUTH for versions (app, IP plan, guide, links)
│   ├── app.js        # DOM event binding & UI state coordination
│   ├── engine.js     # IP allocation, routing/NSG generation, rule verification
│   ├── export.js     # Markdown / CSV / JSON serializers
│   ├── cidr.js       # IPv4 CIDR math and subnet arithmetic
│   └── config.js     # Default regions, environments, and dropdown values
├── tests/
│   ├── run.js        # Engine tests + effective-route (LPM) simulator: `node tests/run.js`
│   ├── sweep.js      # Design sweep: thousands of option combinations, each checked for overlaps, Azure rules and packet admission hop by hop: `node tests/sweep.js`
│   └── fixtures/     # Pinned design files the tests replay
├── tools/
│   ├── generate.js       # Headless export from a saved design (.json → .md / .csv)
│   └── sync-version.js   # Pins the ?v= cache-busting tags in index.html to js/version.js
├── .github/workflows/tests.yml   # CI: runs the tests and the version-sync check
└── docs/
    ├── why-azip-ranger.md                         # Plain-language value companion (start here)
    ├── azure-landing-zone-ip-plan.md              # IP Plan, reference: addresses, routes, NSGs, limits (v6.5)
    ├── azure-landing-zone-ip-plan-rationale.md    # IP Plan, rationale: CAF/ALZ alignment, deviations, guardrails, flows
    ├── azure-landing-zone-ip-plan-runbook.md      # IP Plan, runbook: implementation checklist & troubleshooting
    ├── azure-landing-zone-network-design-guide.md # Design principles & golden rules (v1.3)
    └── highly-available-nvas.md                   # HA NVA patterns & symmetry deep-dive (v1.0)
```

## 🛠️ Getting Started & Usage

### Running Locally
Since AzIP-Ranger is completely serverless and static, simply open `index.html` in any web browser to run the application.

### Tests
No dependencies, plain Node:

```bash
node tests/run.js
node tests/sweep.js
```

The suite replays the generated route tables through a longest-prefix-match simulator and checks that every documented flow is inspected and symmetric (forward and return leg through the same hop). Report exports are blocked while a design has errors.



## 📖 Architecture Documentation
For details on the specifications and constraints driving the engine:
* [Why AzIP-Ranger](docs/why-azip-ranger.md), what the project is good at and what it helps with (start here)
* [Azure Landing Zone IP Plan](docs/azure-landing-zone-ip-plan.md), Reference architecture (NVA arm concept in Section 6.1.1). One specification in three files with shared section numbers: [reference](docs/azure-landing-zone-ip-plan.md), [rationale & governance](docs/azure-landing-zone-ip-plan-rationale.md) (CAF/ALZ alignment, deviation register), [runbook](docs/azure-landing-zone-ip-plan-runbook.md) (checklist, troubleshooting).
* [Network Design Guide](docs/azure-landing-zone-network-design-guide.md), Landing zone connectivity guidelines and golden rules.
* [Highly Available NVAs](docs/highly-available-nvas.md), HA NVA patterns, traffic symmetry, and when to use Azure Firewall.

## ⚖️ License & Disclaimer

This tool is free to use and released under the **MIT License**.

> ⚠️ **Disclaimer:** This is not an official product. This is a personal tool I created in my free time for experimenting. It is provided "as-is" without warranty of any kind. Always validate your final network designs against your organization's specific requirements and live Microsoft documentation before deploying.
