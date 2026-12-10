# Azure Landing Zone IP Plan – Design Rationale, CAF Alignment & Governance

## Document Control
- **Version:** 6.4
- **Created:** 2025-07-04
- **Last updated:** 2026-12-10

## Document set

The IP Plan is **one specification published as three files**. Section numbers are global: "Section 12.7" means the same section wherever it is cited, in these files, in the [Network Design Guide](azure-landing-zone-network-design-guide.md) and in AzIP-Ranger's notes.

| File | Sections | Read it when |
|---|---|---|
| [IP Plan: reference](azure-landing-zone-ip-plan.md) | 1, 1.1, 2–11, 14–16, 19–25 | You need an address, a subnet, a route, an NSG rule or a limit |
| **IP Plan: rationale & governance** (this file) | 1.2, 12, 13 | You need to know why: CAF/ALZ alignment, deviation register, platform constraints, policy guardrails, traffic flows |
| [IP Plan: runbook](azure-landing-zone-ip-plan-runbook.md) | 17, 18 | You are deploying or troubleshooting |

---

> Why the plan looks the way it does. Addresses, routes and NSG rules themselves are in the [reference](azure-landing-zone-ip-plan.md); deployment steps are in the [runbook](azure-landing-zone-ip-plan-runbook.md).

## 1.2 CAF / Azure Landing Zone Alignment

This design is the **network topology and connectivity design area** of an Azure Landing Zone, aligned explicitly with the Cloud Adoption Framework pages: [What is an Azure landing zone?](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/), [Design principles](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-principles), [Network topology and connectivity](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/network-topology-and-connectivity), [Define an Azure network topology](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/define-an-azure-network-topology), [Traditional Azure networking topology](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology), and [Plan for IP addressing](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing).

### 1.2.1 Topology Decision Record: why traditional hub-and-spoke, not Virtual WAN

Per *Define an Azure network topology*, the traditional customer-managed topology is the right fit when **all** of the following hold, and they do here:

| CAF criterion (traditional topology) | This design |
|---|---|
| Resources in one (or a few) Azure regions; no full-mesh global transit needed | Single region today; two-region template defined (Section 2.1) |
| Fewer than ~30 IPsec site-to-site tunnels per region | ExpressRoute is the primary hybrid path; VPN is backup only |
| Full control and granularity over routing policy | The entire design is granular UDR + NSG control (Sections 7-9) |
| Dependency on centralized NVAs and granular routing | Dual-tier NS/EW third-party NVAs are the security core |

**Re-evaluation triggers** (migrate to a Virtual WAN-based topology when any becomes true): hub-and-spoke needed across **more than two** Azure regions with global transit between landing zones; **> 30** branch sites needing native IPsec termination / large-scale SD-WAN integration; or required **VPN ↔ ExpressRoute transitive routing** at a scale where hub Route Server + NVA management overhead exceeds the value of full control.

### 1.2.2 Subscription & management-group mapping (ALZ reference architecture)

VNets cannot span subscriptions; peering crosses them. The mapping below follows the ALZ reference architecture: one **platform landing zone** (Security, Management, Identity and Connectivity subscriptions) and many **workload (application) landing zones** under the Corp and Online management groups, plus the Sandbox, Decommissioned and Local management groups ([management groups](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/resource-org-management-groups)):

| ALZ construct | What lands there in this design |
|---|---|
| **Connectivity subscription** (Platform LZ, Connectivity MG) | The **Hub VNet** (`vnet-hub-<region>`, `10.0.0.0/19`) and everything in it: GatewaySubnet (ER/VPN gateways), Route Server, Azure Firewall subnets, Bastion, NS/EW NVAs + ILBs and the DNS Private Resolver. Always planned. Also the home of the DDoS plan and the Private DNS zones. |
| **Identity subscription** (Platform LZ) | `vnet-identity-<region>` (`10.1.0.0/24`): the AD DS domain controllers (Subnet-DomainControllers `10.1.0.0/26`), peered to the hub. The ALZ reference implementation gives the identity subscription its own virtual network peered to the hub ([identity and access for landing zones](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/identity-access-landing-zones)). Optional: clear it when no domain controllers run in Azure (Section 3.3). |
| **Management subscription** (Platform LZ) | `vnet-management-<region>` (`10.1.2.0/23`): the platform private endpoints (Key Vault, Azure Monitor private link, Automation), monitoring collectors, jump servers and automation workers; backup servers on request. The PaaS estate itself (Log Analytics, Automation accounts, Recovery Services vaults, Update Manager) needs no address space and gets no subnet; this VNet holds its network touchpoints and the admin hosts. Optional (Section 3.3). |
| **Corp management group** (Application LZs) | Every Prod/Dev/Test **spoke VNet** in this plan: internal-facing, hub-routed, no direct Internet exposure. One application landing zone (subscription) per workload **per environment**, vended with a spoke from the Section 4 pools. |
| **Online management group** (Application LZs) | Public-facing workloads. Pattern: an Online spoke peers to the hub like any Corp spoke for east-west/egress, but its **inbound** L7 path is its own **Application Gateway (with WAF) deployed inside the spoke**: per CAF, L7 inbound NVAs are *not* shared hub services (Section 5 inbound note). Azure Front Door fronts multi-region/global entry. |
| **Security subscription** (Platform LZ) | Microsoft Sentinel, Defender for Cloud and security tooling. They need no address space, so **no VNet is planned by default**. Select `vnet-security-<region>` (`10.1.4.0/24`) when the security team runs its own log collectors, scanners or private endpoints (Section 3.3). |
| **Sandbox management group** | **Never part of this plan.** CAF requires sandbox subscriptions to stay isolated: no peering to the hub or to any landing zone, no ExpressRoute/VPN ([sandbox environments](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/considerations/sandbox-environments)). Sandbox VNets take nothing from the Section 4 pools: in AzIP-Ranger give the spoke the type **Sandbox** (Section 22.1.2) and it is planned isolated, with a reused non-routable range, no peering, no routes and no place in any limit. Enforce the isolation with the *deny cross-subscription peering* policy. A spoke that only carries the `sandbox` environment label but is typed Corp or Online is flagged, because the plan would connect it. |
| **Decommissioned management group** | A cancelled landing zone releases its IPAM reservation, its hub peering and its exact-prefix routes in the same change (Section 4.4, Section 17 Phase 5 vending step) **before** the subscription moves here. |
| **Local management group** (Azure Local) | Out of scope: Azure Local clusters use on-premises address space. Treat their ranges as on-prem prefixes (Section 2.2 overlap gate). |
| **Policy inheritance** | Spokes inherit ALZ policy assignments from their MG (Corp/Online); Section 12.7 lists the network guardrails this document expects as policy-as-code. |

### 1.2.3 Design-principles alignment

| ALZ design principle | How this design implements it |
|---|---|
| **Subscription democratization** | Spokes are vended per workload per environment from pre-planned, non-overlapping pools using the **T-shirt catalog** (Section 4.1.1) and IPAM API integration (Section 4.4), application teams self-serve address space without platform-team bottlenecks. |
| **Policy-driven governance** | Network invariants are enforced as Azure Policy + plan-time checks in the vending pipeline, not tribal knowledge: Section 12.7 catalog + Section 4.4. |
| **Single control and management plane** | Everything here is ARM-native (VNets, UDRs, NSGs, peering, DNS) managed via IaC (AVM Terraform/Bicep); **Azure Virtual Network Manager** is the sanctioned at-scale option for peering/security-admin configuration, and **Network Watcher network insights/topology** for monitoring, no custom portals. |
| **Application-centric service model** | One spoke = one application landing zone; environments (Dev/Test/Prod) are separated by **subscription** (the spoke pool is chosen by size, not by environment, Section 4.1), with identical NSG/RT semantics across environments (Section 4.2/Section 4.2.1) so promotion testing exercises production security behaviour. |
| **Azure-native design alignment** | **Documented deviation (D-1, Section 1.2.4)**: third-party NVAs are used instead of Azure Firewall for NS/EW inspection (vendor feature requirements: TLS inspection depth, vendor SD-WAN integration, existing operational expertise). The native exit ramp is pre-provisioned, `AzureFirewallSubnet` + `AzureFirewallManagementSubnet` are reserved (Section 3.1) and Section 6.5/Section 12.3 already document Azure Firewall SNAT/UDR behaviour, so replacing NVAs with Azure Firewall Premium is a routing cut-over, not a re-design. |

### 1.2.4 Deviation register

Every place this design knowingly departs from Microsoft's default guidance, with the reason and the way back. Review it at each design revision.

| # | Deviation | Microsoft guidance | Why it is accepted here | Exit ramp |
|---|---|---|---|---|
| D-1 | Third-party NVAs inspect North-South and East-West | ALZ *Azure-native design alignment*; decide native versus third-party first (Design Guide Section 10.2) | Vendor feature requirements (TLS inspection depth, SD-WAN integration, existing operations) | `AzureFirewallSubnet` and its management subnet are reserved (Section 3.1); moving to Azure Firewall Premium is a routing cut-over (Section 20) Azure Firewall is the tool's default for new designs; third-party NVA tiers are a choice, no longer the starting point. |
| D-2 | *(closed)* Platform workloads in the hub VNet | *Avoid placing workloads in the hub; deploy them in a dedicated spoke for shared services* ([Azure Firewall hub-and-spoke routing](https://learn.microsoft.com/en-us/azure/firewall/firewall-multi-hub-spoke#hub-virtual-network-workloads)). The ALZ reference places AD DS in an Identity-subscription VNet peered to the hub | No longer applies: the hub holds connectivity only, and identity, management and security each have their own optional VNet (Section 3) | - |
| D-3 | The hub VNet declares a `/19` (8,192 addresses) while roughly one fifth is subnetted (Section 15.2) | *Don't create large virtual networks* ([Plan for IP addressing](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing)) | Stable anchors and a single hub prefix advertised over ExpressRoute; adding a prefix later costs a peering resync on every spoke (Section 2.2) | Use the tight declaration option, which declares only the space in use (Section 3.0). AzIP-Ranger's Auto mode already sizes the hub this way |
| D-4 | NVA management-plane egress (licensing, updates) is routed through the data-plane NVAs (`RT-NVA-Mgmt`, Section 7.7) | Vendor HA guidance usually expects an out-of-band management path | Management traffic is inspected like any platform flow | If the appliance must license or update before its data plane forwards (first boot, failed upgrade), remove `0.0.0.0/0` from `RT-NVA-Mgmt`, give the subnet its own egress (NAT gateway) and record the exception the out-of-band management option removes the dependency (Section 7.7). |
| D-5 | East-West NVAs keep an External NIC and `Subnet-EW-External` that carry no data-plane traffic (Section 5) | The HA-NVA load-balancer pattern works for East-West with a single data NIC behind an internal load balancer with HA ports | Vendor images and licensing commonly assume a two-arm layout; the arm keeps parity with the North-South tier | Where the vendor supports one-arm deployment, drop the External NIC and the subnet (saves a `/24` and one NIC per instance). No route in Section 7 depends on it the single-arm East-West option removes the idle arm (Section 6.1.1). |

---

## 12. Platform Subnet Hardening

### 12.1 GatewaySubnet

| Constraint | Requirement | Reference |
|------------|-------------|-----------|
| NSG | Not supported – cannot associate NSG | [ExpressRoute Gateway](https://learn.microsoft.com/en-us/azure/expressroute/expressroute-about-virtual-network-gateways#gateway-subnet) |
| UDR with 0.0.0.0/0 | Not supported – blocks gateway creation | [VPN Gateway Settings](https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-about-vpn-gateway-settings#gateway-subnet) |
| BGP Propagation | Must remain enabled – disabling breaks gateway | Same reference |
| Minimum Size | /27 (recommended /26 for coexistence) | [ExpressRoute Gateway](https://learn.microsoft.com/en-us/azure/expressroute/expressroute-about-virtual-network-gateways#gateway-subnet-size) |

### 12.2 RouteServerSubnet

| Constraint | Requirement | Reference |
|------------|-------------|-----------|
| NSG | Not supported – cannot associate NSG | [Route Server FAQ](https://learn.microsoft.com/en-us/azure/route-server/route-server-faq#limitations) |
| UDR | Not supported | Same reference |
| Minimum Size | /26 | [Route Server Quickstart](https://learn.microsoft.com/en-us/azure/route-server/quickstart-create-route-server-cli) |
| Naming | Must be named exactly `RouteServerSubnet` | Same reference |

**Operational guardrails (apply if/when Route Server is deployed):**

| Guardrail | Detail | Reference |
|---|---|---|
| NVA ASN | Must differ from **65515** (Route Server's fixed ASN) and avoid all Azure-reserved ASNs (private: 65515, 65517–65520; public: 8074, 8075, 12076) and IANA-reserved ASNs (23456, 64496–64511, 65535–65551). Only **16-bit ASNs** are supported. | [Route Server FAQ, Routing](https://learn.microsoft.com/en-us/azure/route-server/route-server-faq) |
| Peer scale | Max **16 BGP peers** per Route Server; max **4,000 routes per peer**: exceeding the route limit tears down the BGP session. | [Route Server FAQ, Limitations](https://learn.microsoft.com/en-us/azure/route-server/route-server-faq#limitations) |
| Dual sessions | Each NVA must establish **two identical BGP sessions** (same ASN, AS-path, route set) to both Route Server peer IPs, with **eBGP multi-hop enabled** (NVA and Route Server sit in different subnets). | [Troubleshoot Route Server](https://learn.microsoft.com/en-us/azure/route-server/troubleshoot-route-server) |
| Control plane is not data plane | Route Server **never forwards data traffic**: it only exchanges routes. Do **not** attempt to steer the Route Server ↔ NVA BGP/TCP-179 control plane through the EW/NS NVA data path: the RouteServerSubnet accepts no UDR, and Route Server needs its public-IP management plane reachable. Peering rides intra-VNet system routes. | [Route Server FAQ](https://learn.microsoft.com/en-us/azure/route-server/route-server-faq#limitations), [Secure Route Server](https://learn.microsoft.com/en-us/azure/route-server/secure-route-server) |
| Branch-to-branch | Route Server does **not** propagate routes between NVAs and VNet gateways by default, enable **branch-to-branch** explicitly if the NVAs must learn gateway routes (and note the 1,000-prefix advertisement cap toward ExpressRoute when enabled). | [Secure Route Server](https://learn.microsoft.com/en-us/azure/route-server/secure-route-server) |
| Route propagation control | Tag NVA-advertised routes with the `no-advertise` community (**65535:65282**) where propagation must be contained; avoid advertising routes carrying the Azure-reserved community `65517:65517`. | Same reference |
| DDoS | Enable Azure DDoS Protection on the Hub VNet, Route Server exposes public IPs for its management plane. | [Protect Route Server with DDoS](https://learn.microsoft.com/en-us/azure/route-server/tutorial-protect-route-server-ddos) |

### 12.3 AzureFirewallSubnet

| Constraint | Requirement |
|------------|-------------|
| NSG | Not supported |
| UDR | Supported. Two sanctioned uses: **(a)** forced tunneling (requires AzureFirewallManagementSubnet), and **(b)** a mandatory `0.0.0.0/0 → Internet` override route whenever on-prem advertises a default route over BGP/ExpressRoute, without it the firewall's own Internet egress (and SNAT path) is hijacked toward on-prem. |
| Minimum Size | /26 |

> **UDR note**: per the [Azure Firewall known issues/limitations](https://learn.microsoft.com/en-us/azure/firewall/firewall-known-issues) and FAQ guidance, when a default route is learned from on-prem via BGP, you **must** attach a route table to AzureFirewallSubnet with `0.0.0.0/0` next-hop `Internet` to preserve direct egress. This design's `RT-GatewaySubnet` does not propagate a default route to the firewall subnet today (no Azure Firewall is deployed, NVAs are used), but the constraint matters if Azure Firewall is ever added alongside or instead of the NVAs.

### 12.4 AzureBastionSubnet

| Constraint | Requirement | Reference |
|------------|-------------|-----------|
| NSG | Required – must use exact rules per Section 9.1 | [Bastion NSG](https://learn.microsoft.com/en-us/azure/bastion/bastion-nsg) |
| UDR | Not supported | Same reference |
| Minimum Size | /26 | [Bastion Configuration](https://learn.microsoft.com/en-us/azure/bastion/configuration-settings) |
| Naming | Must be named exactly `AzureBastionSubnet` | Same reference |

### 12.5 DNS Resolver Subnets (Subnet-DNS-Inbound, Subnet-DNS-Outbound)

| Constraint | Requirement | Reference |
|------------|-------------|-----------|
| Delegation | Must be delegated to `Microsoft.Network/dnsResolvers` | [DNS Private Resolver](https://learn.microsoft.com/en-us/azure/dns/dns-private-resolver-overview) |
| NSG | Not required; conservative practice in this design is to omit. Current MS docs do not explicitly prohibit NSGs on DNS Resolver subnets; validate against live docs at deployment time. | Same reference |
| Other Resources | No other resources can be deployed | Same reference |
| Size | Minimum /28, Maximum /24 | Same reference |
| IPv6 | Not supported | Same reference |
| Separate Subnets | Inbound and Outbound endpoints require separate subnets | Same reference |
| ExpressRoute FastPath | **Not compatible**: do not enable FastPath on the ER gateway if on-prem uses the inbound endpoint for resolution | Same reference |
| Azure Lighthouse | Not compatible | Same reference |
| VNet encryption | Not supported on the hosting VNet | Same reference |

### 12.6 Default Outbound Access: Retirement & Private Subnets

Azure is retiring **default outbound access** (the implicit, unowned SNAT IP a VM gets when no explicit egress method exists). Per [Default outbound access in Azure](https://learn.microsoft.com/en-us/azure/virtual-network/ip-services/default-outbound-access), **VNets created through an API version released after 31 March 2026 default to private subnets**: VMs in them get no implicit Internet egress at all.

**Impact on this design, none functional, by construction:**

| Subnet family | Explicit egress method already present |
|---|---|
| Spoke workloads | UDR `0.0.0.0/0 → ILB-NS-Outbound` (Section 7.1); NS NVA owns public IPs |
| Platform VNets (identity, management, security) | UDR `0.0.0.0/0 → ILB-NS-Outbound` (Section 7.6) |
| NS NVA external NICs | Instance-level Public IPs (Section 6) |
| Gateway/Bastion/Firewall subnets | Azure-managed egress; not affected |

**Recommendations:**
1. Set **`defaultOutboundAccess = false`** explicitly on every new subnet (Terraform `azurerm_subnet.default_outbound_access_enabled = false`) so behaviour is identical regardless of API version, and intent is auditable.
2. Add an **Azure Policy** denying subnets with implicit outbound enabled, this turns a future platform behaviour change into a no-op.
3. Treat any workload that "worked in dev but not in the landing zone" as a likely implicit-egress dependency, the fix is the UDR/NVA path, never re-enabling default outbound.

### 12.7 Azure Policy Guardrail Catalog (CAF policy-driven governance)

Every invariant in this document that a workload team could accidentally violate is enforced as **Azure Policy at the management-group scope** (Corp/Online inherit them, Section 1.2.2), complementing the plan-time checks in the vending pipeline (Section 4.4). Start from the [ALZ policy assignments](https://aka.ms/alz/policies) baseline, then layer these design-specific guardrails:

| # | Guardrail (effect) | Enforces | Scope |
|---|---|---|---|
| G-1 | **Deny** VNet creation whose address space is outside the IPAM-reserved CIDR for that subscription (with AVNM IPAM: require an allocation from the designated pool, [sample policy](https://learn.microsoft.com/en-us/azure/virtual-network-manager/prevent-overlapping-ip-address-space-policy-ipam)) | Section 2/Section 4.4, no rogue address space, no overlaps | Corp + Online |
| G-2 | **Deny** subnets without an NSG (exempt: GatewaySubnet, RouteServerSubnet, AzureFirewall*, DNS-resolver delegated subnets) | Section 9, Sections 12.1-12.5 | All LZ MGs |
| G-3 | **Deny/Modify** route tables on GatewaySubnet containing `0.0.0.0/0`, or with BGP propagation disabled | Section 7.0, Section 12.1 | Connectivity |
| G-4 | **Deny** spoke route tables with BGP propagation **enabled**, and **DeployIfNotExists** the `RT-Spoke-Workloads` route set + association on every spoke subnet | Section 7.1, Section 8, Section 2.1 rule 2 | Corp + Online |
| G-5 | **Deny** VNet peerings missing the Section 4.3 flag combination (spoke side: `useRemoteGateways=true`, `allowForwardedTraffic=true`); **Deny** spoke↔spoke peerings entirely | Section 4.3, Section 4.3.3 | Corp + Online |
| G-6 | **Deny** subnets with `defaultOutboundAccess` enabled | Section 12.6 | All LZ MGs |
| G-7 | **Deny** public IP addresses in **Corp** landing zones (Online exempted for AppGW/LB frontends) | Section 1.2.2 Corp definition | Corp |
| G-8 | **Deny** DNS forwarding-ruleset rules named `.` (wildcard), and **Deny** Private DNS zone creation/links outside the Connectivity subscription | Section 3.2.1 wildcard caveat, Section 11.5 hub-only linkage | Tenant root / Connectivity |
| G-9 | **DeployIfNotExists** DDoS Network Protection plan association on every VNet | Section 1.1 DDoS row | All MGs |
| G-10 | **DeployIfNotExists** `privateEndpointNetworkPolicies = Enabled` on PE subnets | Section 11.4 | Corp + Online |
| G-11 | **Audit** NSG rules denying `AzurePlatformDNS` / `AzurePlatformIMDS` / `AzurePlatformLKM` service tags (legitimate only with documented justification) | Section 9 platform-VIP hygiene | All LZ MGs |
| G-12 | **Audit** any subnet delegated to `Microsoft.Network/dnsResolvers` carrying an NSG | Section 3.2/Section 12.5 conservative stance | Connectivity |

> Pair G-1…G-12 with **AVNM security admin rules** for the small set of absolute denies that must hold *even if a workload team edits its own NSGs* (e.g., deny inbound from Internet on Corp spokes): security admin rules evaluate **before** NSGs and cannot be overridden downstream.

---

## 13. Traffic Flow Diagrams

### 13.1 Spoke-to-Internet (Outbound)

```mermaid
flowchart LR
    VM["Spoke VM<br/>10.4.x.x"] -->|"UDR: 0.0.0.0/0<br/>→ 10.0.3.100"| ILB["ILB-NS-Outbound<br/>10.0.3.100"]
    ILB --> NVA["NS NVA<br/>NAT + Inspect"]
    NVA --> NET["Internet"]
```

### 13.2 Spoke-to-Spoke (East-West)

```mermaid
flowchart LR
    A["Spoke A VM<br/>10.4.0.x"] -->|"UDR: 10.4.0.0/14<br/>→ 10.0.5.100"| ILB["ILB-EW-Inspection<br/>10.0.5.100"]
    ILB --> NVA["EW NVA<br/>SNAT to 10.0.5.x"]
    NVA -->|"VNet peering<br/>(system routes)"| B["Spoke B VM<br/>10.4.4.x"]
    B -.->|"Return path: replies to 10.0.5.x<br/>peering system route<br/>(no spoke route covers the hub)"| NVA
```

> **Key**: the spoke's reply is addressed to the NVA instance that SNAT'd the flow. No spoke route covers the hub, so it follows the peering system route straight to that instance, preserving session state in Active-Active scenarios.

### 13.3 On-Premises to Spoke

```mermaid
flowchart LR
    OP["On-Premises<br/>192.168.x.x"] -->|"ExpressRoute / VPN"| GW["VPN/ER GW<br/>GatewaySubnet"]
    GW -->|"RT-GatewaySubnet<br/>exact spoke prefix, e.g. 10.4.0.0/22<br/>→ 10.0.5.100"| ILB["ILB-EW-Inspection<br/>10.0.5.100"]
    ILB -->|"HA Ports"| NVA["EW NVA<br/>Inspect + SNAT"]
    NVA -->|"VNet peering<br/>(system routes)"| VM["Spoke VM<br/>10.4.x.x"]
```

> **Critical**: `RT-GatewaySubnet` (Section 7.0) must be associated with GatewaySubnet for this flow to work. Without it, on-premises traffic reaches spokes directly, bypassing NVA inspection, violating Zero Trust.

### 13.4 Platform-to-Spoke

```mermaid
flowchart LR
    DC["Domain controller<br/>10.1.0.x (vnet-identity)"] -->|"UDR: To-Spokes<br/>10.4.0.0/14 → 10.0.5.100"| RT["RT-Platform-Identity"]
    RT --> ILB["ILB-EW-Inspection<br/>10.0.5.100"]
    ILB -->|"EW NVA inspection"| VM["Spoke VM<br/>10.4.x.x"]
```

### 13.5 DNS Resolution Flow

```mermaid
flowchart LR
    VM["Spoke VM<br/>10.4.x.x"] -->|"DNS query"| IN["DNS Inbound<br/>10.0.1.68"]
    IN --> AZ["Azure DNS"]
    AZ --> PZ["Private DNS Zones"]
    AZ -->|"If not Azure DNS"| OUT["DNS Outbound<br/>10.0.1.84"]
    OUT --> EXT["On-Prem DNS<br/>or External"]
```
