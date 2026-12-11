# Azure Landing Zone – IP Addressing Scheme & Network Security Design

## Document Control
- **Version:** 6.5
- **Created:** 2025-07-04
- **Last updated:** 2026-12-10

## Document set

The IP Plan is **one specification published as three files**. Section numbers are global: "Section 12.7" means the same section wherever it is cited, in these files, in the [Network Design Guide](azure-landing-zone-network-design-guide.md) and in AzIP-Ranger's notes.

| File | Sections | Read it when |
|---|---|---|
| **IP Plan: reference** (this file) | 1, 1.1, 2–11, 14–16, 19–25 | You need an address, a subnet, a route, an NSG rule or a limit |
| [IP Plan: rationale & governance](azure-landing-zone-ip-plan-rationale.md) | 1.2, 12, 13 | You need to know why: CAF/ALZ alignment, deviation register, platform constraints, policy guardrails, traffic flows |
| [IP Plan: runbook](azure-landing-zone-ip-plan-runbook.md) | 17, 18 | You are deploying or troubleshooting |

---

## 1. Design Principles

| Principle | Implementation |
|-----------|----------------|
| Segmentation | Separate subnets per function; NSGs enforce micro-segmentation |
| Zero Trust | All inter-zone traffic inspected by NVAs; no direct spoke-to-spoke or spoke-to-internet. One documented, deliberate exception: DNS queries to the resolver endpoints in the hub are not inspected (Section 3.2.2). Traffic inside a single VNet also stays on the VNet system route. |
| Scalability | /12 master block supports 1M+ addresses |
| Symmetry | ILB + UDR + SNAT ensure same NVA handles request and response |
| High Availability | NVAs behind Standard ILBs with HA ports |
| Defence in Depth | NSG + NVA + Azure Firewall (optional) layered controls |

### 1.1 SKU Assumptions

Behaviour, sizing constraints, and supported features vary significantly by SKU. This design assumes the following SKUs. **Adjust to your environment and re-verify constraints before deployment.**

| Service | Assumed SKU | Rationale / SKU-specific behaviour referenced in this document |
|---|---|---|
| Internal Load Balancer | **Standard** | HA ports and availability-zone support, both required by this design (Sections 5, 6.3). Floating IP is not needed by the plan (Section 6.4). Basic is retired. |
| Azure Bastion | **Standard** | The port-80 outbound NSG rule (`AllowHttpOutbound`, Section 9.1) is a base requirement on the MS NSG page for **all** SKUs, it is used for session/certificate validation and is not SKU-gated. Standard is assumed here because custom RDP/SSH ports, native client, and shareable links require it; Basic does not support them. |
| VPN Gateway | **VpnGw2AZ** or higher | Zone-redundant, active-active, BGP capable. Required if VPN is the primary hybrid path. |
| ExpressRoute Gateway | **ErGw2AZ** or higher | Zone-redundant, higher throughput. Note **ErGw2AZ does not support FastPath at all**: FastPath requires ErGw3AZ, Ultra Performance, or ErGwScale (≥10 scale units). This is convenient here: **FastPath MUST NOT be enabled anyway** while DNS Private Resolver handles on-prem → PE resolution (Section 3.2.1, FastPath is incompatible with Private Resolver). If you later upgrade to ErGw3AZ for bandwidth, keep FastPath off or move resolution to VM-based forwarders first. |
| Azure Firewall | **Premium** (if deployed) | This design treats Azure Firewall as optional (subnets reserved in Section 3.1). If deployed, Premium is assumed for TLS inspection and IDPS. SNAT behaviour (Section 6.5) is SKU-agnostic per MS docs. |
| Azure Route Server | **Single SKU** | Subnet is reserved in Section 3.1. Deployment is optional, only required when dynamic route exchange with NVAs is needed. Route Server FAQ constraints apply (Section 12.2). |
| DNS Private Resolver | **Single PaaS tier** | No SKU variants. Zone-redundant by default. |
| Third-party NVAs (NS + EW) | **Vendor-specific** | Each NVA has **2 data-plane NICs (External + Internal) plus an out-of-band management NIC** (Section 6.1). Vendor must support HA-port aware back-end pool membership and SNAT via its internal NIC IP (Section 6.5). |
| Azure DDoS Protection | **Network Protection** (single plan) | **CAF**: one plan deployed in the **Connectivity subscription**, associated to the Hub VNet and every spoke VNet, protects all public-IP resources (NS NVA PIPs, Bastion, Route Server) and includes 100 public IPs in the base price. Per [traditional Azure networking topology](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology): deploy a single plan in the connectivity subscription and use it for all landing-zone and platform VNets. Also satisfies the Section 12.2 Route Server DDoS guardrail. |

> **Upgrade path note**: if any SKU above is downgraded (e.g., Bastion Basic), re-review Sections 9.1 and 6.4, specific rules and features may no longer apply.

### 1.2 CAF / Azure Landing Zone Alignment

Kept in the companion file **[IP Plan: rationale & governance](azure-landing-zone-ip-plan-rationale.md)**: topology decision record (1.2.1), subscription and management-group mapping (1.2.2), design-principles alignment (1.2.3) and the deviation register (1.2.4).

---

## 2. Master IP Allocation

> **CAF**: per [Plan for IP addressing](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing), IP space must be planned **in advance, per region, non-overlapping with every other Azure region and every on-premises location**. The master `/12` is therefore expressed as a **regional /13 template**: each region receives one `/13` with an identical internal layout. The allocations below *are* Region 1.

| Block | CIDR | Purpose |
|-------|------|---------|
| Master | `10.0.0.0/12` | All Azure Landing Zone networks, capacity for **exactly two regional /13s** |
| **Region 1** | `10.0.0.0/13` | Primary region (this document) |
| ├─ Platform Landing Zone, hub | `10.0.0.0/16` | Hub VNet: connectivity only, one `/19` declared, remainder plan-reserved (Section 3.0) |
| ├─ Platform VNets | `10.1.0.0/16` | Identity `10.1.0.0/24`, Management `10.1.2.0/23`, Security `10.1.4.0/24`: each optional, each peered to the hub (Section 3.3) |
| ├─ Reserved, Platform growth | `10.2.0.0/15` | Held contiguous with the platform blocks so expansion (second hub VNet, further platform VNets) summarises as `10.0.0.0/14` without renumbering. Do not assign to spokes. |
| └─ Application Landing Zones | `10.4.0.0/14` | Spoke pools by size, Medium/Large and Small (Section 4) |
| **Region 2 (reserved)** | `10.8.0.0/13` | Secondary region, deploy with the **identical internal template** (hub `10.8.0.0/16`, platform VNets `10.9.0.0/16`, growth `10.10.0.0/15`, spokes `10.12.0.0/14`). |
| Region 3+ | *(new block required)* | The /12 is fully consumed by two regions. Allocate the next region from a **new, non-overlapping** RFC 1918 block (e.g., `10.16.0.0/12`) reserved in IPAM (Section 4.4) before any Region-3 work begins. |

### 2.1 Multi-region growth rules (CAF traditional-topology guidance)

1. **Two regions**: connect Region 1 ↔ Region 2 with **global VNet peering between the hub VNets**. Hub-to-hub traffic bypasses neither region's EW NVAs unless routed to them, add hub UDRs for the remote region's spoke `/14` pointing at the **local** EW ILB if cross-region inspection is required.
2. **Spoke route tables already comply** with the CAF cross-region inspection mitigation: `RT-Spoke-Workloads` has **BGP propagation disabled** (Section 8), so remote-region spoke prefixes never silently appear in spoke effective routes via ExpressRoute, cross-region reachability is granted only by explicit UDR (`10.12.0.0/14 → 10.0.5.100` in Region-1 spokes), keeping the firewall in path.
3. **More than two regions**: per CAF, prefer connecting every regional hub to the **same ExpressRoute circuits**, or re-evaluate **Virtual WAN** (Section 1.2.1 triggers), global peering at >2 regions multiplies peering relationships and UDR complexity.
4. Place each region's hub resources in **region-scoped resource groups**, and manage cross-region connectivity/security configuration with **Azure Virtual Network Manager** rather than hand-built peering meshes.

### 2.2 Address-space hygiene (CAF hard rules)

- **RFC 1918 first.** Azure also treats the RFC 6598 shared space `100.64.0.0/10` as private ([Virtual Network FAQ](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-faq#what-address-ranges-can-i-use-in-my-virtual-networks)); use it only when RFC 1918 space is exhausted or already in use on-premises (AzIP-Ranger accepts it with an informational finding, and warns on other IETF-reserved ranges such as `0.0.0.0/8` and `240.0.0.0/4`, which Azure does not prohibit but which "might work but have undesirable side effects"). Never assign, route, or NAT-translate into: `224.0.0.0/4` (multicast), `255.255.255.255/32` (broadcast), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local), `168.63.129.16/32` (Azure internal DNS / WireServer). Never use public IP ranges your organization does not own.
- **On-prem overlap gate (pre-deployment)**: validate that `<on-prem-supernet>` (and every individually advertised on-prem prefix) does **not** intersect `10.0.0.0/12`. If a legacy/acquired site overlaps unavoidably, the sanctioned escape hatch is **NAT on the VPN gateway** (GA on standalone VPN Gateway and Virtual WAN) for that site only, do not renumber the Azure side around one site.
- **Address-space changes are online operations**: a VNet's address space can be extended after creation without outage; each existing peering then requires a **resync** ([update peering address space](https://learn.microsoft.com/en-us/azure/virtual-network/update-virtual-network-peering-address-space)). This is the designed growth mechanism for the Hub VNet (Section 3.0), budget the resync into the change window for environments with hundreds of spoke peerings.
- **IPv4 exhaustion levers** (only if the /12 ever runs short): CAF's [nonroutable landing-zone spoke pattern + Private Link service](https://learn.microsoft.com/en-us/azure/architecture/networking/guide/internet-protocol-version-4-exhaustion) lets new spokes reuse overlapping space and expose services via Private Link, adopt per-workload, never retrofit onto routed spokes.

### 2.3 IPv6 stance

This design is **IPv4-only by decision**, re-evaluated per workload: the platform itself constrains dual-stack adoption (DNS Private Resolver does not support IPv6-enabled subnets Section 3.2.1; Route Server has IPv6 caveats Section 12.2; IPv6 subnets must be exactly `/64`). When IPv6-only **clients** must be served before the platform goes dual-stack, use the CAF-documented edge patterns, **Azure Front Door** (L7, proxies IPv6 clients to IPv4 backends) or a **dual-stack NVA gateway in VMSS Flex behind a public Standard LB** (L4), keeping the backend IPv4-only. If/when dual-stack is adopted: VNets gain a single IPv6 CIDR alongside IPv4 (IPv4 can never be disabled), route tables gain IPv6 routes toward the gateways, and every NSG in Section 9 gains mirrored IPv6 rules.

---

## 3. Platform Landing Zone (`10.0.0.0/15` allocation)

The CAF platform landing zone is four subscriptions: **Connectivity, Identity, Management and Security** ([What is an Azure landing zone?](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/)). A VNet cannot span subscriptions, so each platform function that needs addresses gets its own VNet. **Hub** always means the Connectivity VNet, `vnet-hub-<region>`, and nothing else: the platform landing zone is the hub **plus** the Identity, Management and Security VNets. The hub is always planned. The other three are **optional**: each has a predefined range and layout and is planned when it is selected.

| CAF platform subscription | VNet | Reference range | Planned | Holds |
|---|---|---|---|---|
| Connectivity | `vnet-hub-<region>` | `10.0.0.0/19` | Always | Gateways, firewall or NVA tiers, Bastion, DNS resolver, Route Server |
| Identity | `vnet-identity-<region>` | `10.1.0.0/24` | Optional, on by default | Domain controllers |
| Management | `vnet-management-<region>` | `10.1.2.0/23` | Optional, on by default | Platform private endpoints (Key Vault, Azure Monitor private link, Automation), monitoring collectors, jump servers, automation workers; backup servers on request |
| Security | `vnet-security-<region>` | `10.1.4.0/24` | Optional, off by default | Security tooling (log collectors, scanners, SOAR workers) and its private endpoints |

> **What CAF draws, and what it leaves open**: the reference architecture shows virtual networks in the Connectivity and Identity subscriptions. Management and Security hold Log Analytics workspaces, Microsoft Sentinel and dashboards, which need no address space. A Management or Security VNet is needed only when that team runs VM-based tooling or private endpoints of its own, which is why both are choices and Security starts off. Services shared between applications, rather than run by the platform team, belong in a Corp spoke (Section 22.1.2).

Platform VNets peer to the hub with the same flags as a spoke (Section 4.3) and **never** to spokes or to each other. `10.0.0.0/16` is the hub's plan block and `10.1.0.0/16` the platform VNets' block; `10.2.0.0/15` stays reserved (Section 2). AzIP-Ranger lists every part and its VNet under **IP Plan → Landing zone VNets**.

### 3.0 Hub VNet address space

> **CAF, Hub VNet address space**: the Hub VNet address space is **not** the full `/16`. [Plan for IP addressing](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing) is explicit: *"Don't create large virtual networks like `/16`. It ensures that IP address space isn't wasted."* The `10.0.0.0/16` block is the Platform Landing Zone **plan-level allocation**, but the **Hub VNet is declared with exactly three address prefixes**: the three sections actually in use:
>
> | Hub VNet `addressSpace.addressPrefixes` | Holds |
> |---|---|
> | `10.0.0.0/19` | Connectivity (Section 3.1) |
>
> **8,192 addresses declared**: every hub subnet of Section 3.1, chain-segment subnets included, falls inside this prefix. The rest of `10.0.0.0/16` stays **plan-reserved, unassigned**: a further prefix is *added to the Hub VNet online* when needed (address-space extension is a no-outage operation; each peering then needs a resync, Section 2.2), or it seeds a second hub.
>
> **Side-effects**: (a) the ER/VPN gateway advertises **one hub prefix** to on-premises, plus one per platform VNet and one per spoke (Section 15.4); (b) no spoke or platform route table needs a route for the hub (Section 3.4.1).
>
> **Tight declaration (option)**: the hub can declare only the space its active subnets need instead of the full `/19`. Every subnet keeps the address below; only `addressSpace.addressPrefixes` shrinks, for example `10.0.0.0/21` for a dual-NVA hub or `10.0.0.0/23` for an Azure Firewall hub. The rest of the `/19` stays plan-reserved. A subnet beyond the declared space, such as a new chain segment, is added by extending the VNet online and resyncing each peering (Section 2.2). This closes deviation D-3 where it is used.

### 3.1 Connectivity Hub (`10.0.0.0/19`)

| Subnet | CIDR | Usable IPs | Purpose | Route Table | NSG |
|--------|------|------------|---------|-------------|-----|
| GatewaySubnet | `10.0.0.0/26` | 59 | VPN/ExpressRoute Gateways | RT-GatewaySubnet | None (not supported) |
| RouteServerSubnet | `10.0.0.64/26` | 59 | Azure Route Server | None (not supported) | None (not supported) |
| AzureFirewallSubnet | `10.0.0.128/26` | 59 | Azure Firewall | None | None (not supported) |
| AzureFirewallManagementSubnet | `10.0.0.192/26` | 59 | Azure Firewall Mgmt (forced tunneling) | None (Azure-managed) | None (not supported) |
| AzureBastionSubnet | `10.0.1.0/26` | 59 | Azure Bastion | None (not supported) | NSG-Bastion (required) |
| Subnet-DNS-Inbound | `10.0.1.64/28` | 11 | DNS Resolver inbound endpoint | None (system routes) | None (delegated) |
| Subnet-DNS-Outbound | `10.0.1.80/28` | 11 | DNS Resolver outbound endpoint | None (system routes) | None (delegated) |
| Subnet-NS-External | `10.0.2.0/24` | 251 | North-South NVA external NICs | RT-NS-External | NSG-NS-External |
| Subnet-NS-Internal | `10.0.3.0/24` | 251 | North-South NVA internal NICs | RT-NS-Internal | NSG-NS-Internal |
| Subnet-EW-External | `10.0.4.0/24` | 251 | East-West NVA external NICs | RT-EW-External | NSG-EW-External |
| Subnet-EW-Internal | `10.0.5.0/24` | 251 | East-West NVA internal NICs (+ Transit ILB VIP) | RT-EW-Internal | NSG-EW-Internal |
| Subnet-Reserved-Hub, or Subnet-NVA-Management-EW | `10.0.6.0/24` | 251 | Reserved. With **management subnet per tier**: East-West NVA management interfaces | - or RT-NVA-Mgmt | - or NSG-NVA-Mgmt |
| Subnet-NVA-Management | `10.0.7.0/24` | 251 | NVA management interfaces (North-South only, with a subnet per tier) | RT-NVA-Mgmt | NSG-NVA-Mgmt |

> **Nothing but connectivity**: the hub holds no workload and no private endpoint. Every anchor above is fixed whether or not the component is deployed; a subnet whose component is off is shown as reserved. The NVA subnets exist only with an NVA architecture; an Azure Firewall hub uses `AzureFirewallSubnet` instead.

> **Architecture Note**: `Subnet-Reserved-Hub` (`10.0.6.0/24`) is reserved for future use. The Transit ILB VIP is consolidated into `Subnet-EW-Internal` to simplify the architecture and avoid the need for a 3rd NIC on each NVA. See Section 5 for ILB details.

> **Chain-segment subnets**: when an inspection tier runs **≥ 2 chained NVA groups** (Section 19), each chained group i ≥ 2 receives a dedicated `/24` internal subnet (`Subnet-NS-Internal-i` / `Subnet-EW-Internal-i`), and a chained East-West/single tier adds one `Subnet-EW-Forward` (`Subnet-FW-Forward`) for group 1's forward NICs, also when a single group is followed by a chained Azure Firewall (Section 20). They are allocated **after** `Subnet-NVA-Management` (from `10.0.8.0/24` upward) so every anchor above is unchanged. Single-group tiers (the default) create none of them.

> **Bastion is a hub service**: one Bastion host reaches the VMs of its own VNet and of every VNet peered **directly** to it, and `AzureBastionSubnet` takes no route table ([Bastion and peering](https://learn.microsoft.com/azure/bastion/vnet-peering), [Bastion FAQ](https://learn.microsoft.com/azure/bastion/bastion-faq)). In the hub it reaches every platform VNet and every spoke. In the Management VNet, which peers with the hub only, it would reach that VNet and the hub and nothing else. Bastion is a management *function* that lives in the Connectivity subscription.

### 3.2 DNS Private Resolver (in the hub)

> **Important**: This design supports **Azure Private DNS Resolver (PaaS)**, which requires two dedicated delegated subnets. The subnets must be delegated to `Microsoft.Network/dnsResolvers` and cannot host any other resources. NSGs are **omitted** on the DNS Resolver delegated subnets by conservative design choice, current Microsoft docs do not explicitly prohibit them (see Section 3.2.1 and Section 12.5), but the resolver subnets carry only managed-service traffic and an NSG adds risk without benefit here.

| Subnet | CIDR | Usable IPs | Purpose | Route Table | NSG | Delegation |
|--------|------|------------|---------|-------------|-----|------------|
| Subnet-DNS-Inbound | `10.0.1.64/28` | 11 | DNS Resolver Inbound Endpoint | None (system routes) | None (not supported) | Microsoft.Network/dnsResolvers |
| Subnet-DNS-Outbound | `10.0.1.80/28` | 11 | DNS Resolver Outbound Endpoint | None (system routes) | None (not supported) | Microsoft.Network/dnsResolvers |

The two subnets take the gap after Bastion, so the endpoint address never depends on how many chain-segment subnets exist.

#### 3.2.1 Azure Private DNS Resolver Configuration

**Subnet Requirements (per Microsoft Documentation):**
- Minimum subnet size: `/28` (16 IPs)
- Maximum subnet size: `/24` (256 IPs)
- Each endpoint requires its own dedicated subnet
- Subnets must be delegated to `Microsoft.Network/dnsResolvers`
- No other resources can be deployed in delegated subnets
- NSG support on delegated subnets is **not required**; current MS documentation does not explicitly prohibit it, but the conservative practice in this design is to omit NSGs. Validate against [current docs](https://learn.microsoft.com/en-us/azure/dns/dns-private-resolver-overview) at deployment time.
- IPv6-enabled subnets are not supported
- **Incompatible with ExpressRoute FastPath**: if the ExpressRoute Gateway deployed in `GatewaySubnet` has FastPath enabled, on-premises resolution of Azure private DNS zones through the inbound endpoint will not function. Either disable FastPath on the gateway, or use an alternative resolution path (VM-based DNS forwarders or NVA DNS).
- Not compatible with Azure Lighthouse.
- VNet encryption must be disabled on the hosting VNet.
- **Wildcard-rule caveat**: per the [ExpressRoute virtual network gateway documentation](https://learn.microsoft.com/en-us/azure/expressroute/expressroute-about-virtual-network-gateways), a DNS Private Resolver must **not** be deployed in the same VNet as an ExpressRoute gateway when the forwarding ruleset contains a **wildcard (`.`) rule**: gateway management-plane resolution can be disrupted. This design co-locates both in the Hub VNet, so the ruleset must contain **only explicit on-prem domain rules** (e.g., `corp.contoso.com.`), never a catch-all `.` rule. Enforce via policy/review on ruleset changes.

**Endpoint IP Allocation:**
| Endpoint | Subnet | Static IP (Recommended) |
|----------|--------|------------------------|
| Inbound Endpoint | Subnet-DNS-Inbound | `10.0.1.68` |
| Outbound Endpoint | Subnet-DNS-Outbound | `10.0.1.84` |

#### 3.2.2 DNS traffic path

The resolver subnets carry **no route table**. Every client reaches the inbound endpoint `10.0.1.68` over system routes, and the answer returns the same way:

| Client | Path to the endpoint | Return |
|---|---|---|
| Spoke or platform VNet | Peering system route: no spoke or platform route table covers the hub | Peering system route |
| On-premises | Gateway, then the hub's own system route (`RT-GatewaySubnet` has no route for the DNS subnets) | Gateway, BGP-learned prefix |
| Outbound endpoint → on-premises DNS servers | Gateway, BGP-learned prefix | Gateway |

> **DNS queries are not inspected.** The endpoints accept DNS only, and steering that traffic through the inspector would need a hub route in every spoke and platform route table, which is exactly what this design avoids (Section 3.4.1). No firewall rule is needed for name resolution. ExpressRoute FastPath must still stay off (Section 3.2.1).

> **Reference**: [Azure DNS Private Resolver Overview](https://learn.microsoft.com/en-us/azure/dns/dns-private-resolver-overview)

### 3.3 Platform VNets (`10.1.0.0/16`)

Each platform VNet is optional. Its range and subnets are fixed in the reference layout, so selecting or clearing one never moves another, and a subnet keeps its address whether or not its service is enabled. Auto mode packs the selected VNets directly after the hub and sizes each to its active subnets.

**`vnet-identity-<region>` (`10.1.0.0/24`), Identity subscription**

| Subnet | CIDR | Usable IPs | Purpose | Route Table | NSG |
|--------|------|------------|---------|-------------|-----|
| Subnet-DomainControllers | `10.1.0.0/26` | 59 | AD Domain Controllers | RT-Platform-Identity | NSG-DomainControllers |
| *(free)* | `10.1.0.64/26` to `10.1.0.192/26` | - | Identity growth | - | - |

`10.1.1.0/24` is left free so this VNet can grow to a `/23`.

**`vnet-management-<region>` (`10.1.2.0/23`), Management subscription**

| Subnet | CIDR | Usable IPs | Purpose | Route Table | NSG |
|--------|------|------------|---------|-------------|-----|
| Subnet-PrivateEndpoints-Platform | `10.1.2.0/25` | 123 | Private endpoints of platform services: Key Vault, Azure Monitor private link, Automation, Storage | None (PE return traffic bypasses UDRs) | NSG-PrivateEndpoints-Platform |
| Subnet-Monitoring | `10.1.2.128/26` | 59 | Monitoring collectors: log forwarders and agent gateways | RT-Platform-Management | NSG-Monitoring |
| Subnet-Reserved-Management | `10.1.2.192/26` | - | Reserved (future platform service) | - | - |
| Subnet-JumpServers | `10.1.3.0/26` | 59 | Jump / admin servers | RT-Platform-Management | NSG-JumpServers |
| Subnet-AutomationWorkers | `10.1.3.64/27` | 27 | Automation hybrid runbook workers | RT-Platform-Management | NSG-Management |
| Subnet-BackupServers | `10.1.3.96/27` | 27 | Backup servers (MABS / DPM). Optional, **off by default** | RT-Platform-Management | NSG-Management |
| *(free)* | `10.1.3.128` to `10.1.3.255` | - | Growth | - | - |

> **A subnet only for what has a network interface**: the Log Analytics workspace, the Automation account, Recovery Services vaults and Azure Update Manager are platform services with no address in a VNet. They are reached through the platform private-endpoint subnet or not over the VNet at all, so none has a subnet of its own. Azure Automation Update Management was retired on 31 August 2024 and [Azure Update Manager](https://learn.microsoft.com/azure/update-manager/overview) needs no infrastructure; Recovery Services vaults live in the subscription and region of what they protect ([backup guidance](https://learn.microsoft.com/azure/backup/guidance-best-practices)). `Subnet-BackupServers` exists only for agent-based backup with MABS or DPM. `10.1.2.192/26` held Key Vault endpoints up to revision 6.1 and stays reserved, so no other subnet moved.

**`vnet-security-<region>` (`10.1.4.0/24`), Security subscription**

| Subnet | CIDR | Usable IPs | Purpose | Route Table | NSG |
|--------|------|------------|---------|-------------|-----|
| Subnet-SecurityTools | `10.1.4.0/26` | 59 | Security tooling: log collectors, scanners, SOAR workers | RT-Platform-Security | NSG-Security |
| Subnet-PrivateEndpoints-Security | `10.1.4.64/26` | 59 | Private endpoints of the security workspace and tools | None (PE return traffic bypasses UDRs) | NSG-PrivateEndpoints-Security |
| *(free)* | `10.1.4.128/25` | - | Growth | - | - |

> **Right-sized on purpose** (CAF: do not create large VNets): `/26` and `/27` subnets, placed largest first so there is no padding. A platform VNet that is not selected is not created; its block stays reserved.

> **Security VNet contents are a starting point.** Microsoft Sentinel and Defender for Cloud need no subnet. The tooling subnet is for what the security team runs itself, for example syslog and CEF collectors that forward to Sentinel; `NSG-Security` admits 514 and 6514 from the estate and 443 from the hub and platform VNets.

### 3.4 Routing, security rules and limits of the platform VNets

#### 3.4.1 Routing

| Route table | Applies to | Routes |
|---|---|---|
| `RT-Spoke-Workloads` | Every spoke subnet | Internet, **one route per platform VNet (exact prefix)**, other spokes, on-premises |
| `RT-GatewaySubnet` and the other hub-side tables (Sections 7.0, 7.2 to 7.7, 19, 20) | Hub subnets | One exact route per spoke **and per platform VNet** |
| `RT-Platform-Identity`, `RT-Platform-Management`, `RT-Platform-Security` | Every subnet of that platform VNet | Internet, each other platform VNet (exact prefix), the spoke pools as summaries, on-premises, plus `To-NVA-Mgmt` where the jump servers live |
| *(none)* | DNS resolver subnets | System routes only (Section 3.2.2) |

**No route points at the hub.** Nothing in the hub is a workload. Spokes reach the DNS endpoints, Bastion reaches VMs, and inspector instances exchange SNAT and DNAT returns with spokes over the peering system route in both directions, so those flows are symmetric without any exemption route.

**Platform VNets use summaries, hub-side tables use exact prefixes.** A platform VNet has no peering with the spokes, so no system route competes with `10.4.0.0/14`. The hub is peered with every spoke and every platform VNet, so there the UDR must carry the exact prefix to override the peering route (Section 7.0).

**Symmetry (the Section 6.7 invariant)**:

| Flow | Forward leg | Return leg |
|---|---|---|
| Spoke ↔ platform VNet | Spoke table → East-West hop | Platform table `To-Spokes` → same hop |
| On-premises ↔ platform VNet | `RT-GatewaySubnet`, exact VNet route → East-West hop | Platform table `To-OnPremises` → same hop |
| Platform VNet ↔ platform VNet | Platform table → East-West hop | Platform table → same hop |
| Jump servers ↔ NVA management | `RT-Platform-Management` `To-NVA-Mgmt` → East-West hop | `RT-NVA-Mgmt`, exact VNet route → same hop |
| Any client ↔ DNS endpoint | Peering or gateway system route | System route |

> **No central inspection**: without a firewall or NVA nothing forwards between VNets, and peering is not transitive, so spokes cannot reach the platform VNets through the hub. Peer each spoke with the platform VNets it uses, or add an inspection tier. AzIP-Ranger raises a warning.

#### 3.4.2 Security rules

| NSG | Applies to | Notes |
|---|---|---|
| NSG-DomainControllers, NSG-Monitoring | Domain controllers (Identity VNet); monitoring collectors (Management VNet) | One NSG per VNet: an NSG belongs to one subscription (Section 9.6) |
| NSG-JumpServers, NSG-Management | Jump servers; automation workers and backup servers | NSG-Management sources are the declared prefixes of the hub and the platform VNets |
| NSG-Security | Subnet-SecurityTools | Log collection on 514 and 6514 from the estate, 443 from the hub and platform VNets |
| NSG-PrivateEndpoints-Platform, NSG-PrivateEndpoints-Security, NSG-Spoke-PE | The private-endpoint subnet of the Management VNet, of the Security VNet and of each spoke | No on-premises rule: on-premises arrives post-SNAT through rule 100 like every other remote client (Section 11.3). The rule exists only when there is no inspector |
| Inspector NSGs (Sections 9.2 to 9.5) | NVA subnets | `AllowFromSharedServices` names the platform VNets. Transit rules scope the source and leave the destination open; the lateral inspector admits on-premises |

The East-West inspector must SNAT toward the private-endpoint subnets, `10.1.2.0/25` and `10.1.4.64/26` (Section 6.5).

#### 3.4.3 Limits

- **Hub peerings**: one per selected platform VNet, in addition to one per spoke (Section 15.4).
- **ExpressRoute prefixes**: one for the hub, one per platform VNet, one per spoke.

#### 3.4.4 Designs saved with hub-hosted services

A design that was saved while domain controllers, shared services and management subnets were still subnets of the hub is re-planned with platform VNets when it is opened, and AzIP-Ranger says so. Those subnets, the DNS endpoints and the former hub private-endpoint subnet get the addresses of this section. If the earlier plan is deployed, moving to this layout is a **migration, not an edit**: plan it per service, and update every VNet's DNS setting and every on-premises conditional forwarder to `10.0.1.68`.

---

#### 3.4.5 Revision 6.2 against 6.1

No planned subnet moved. What changed:

| Area | 6.1 | 6.2 |
|---|---|---|
| East-West load balancer | `ILB-EW-Outbound` | `ILB-EW-Inspection` (single tier: `ILB-FW-Inspection`). East-West is not outbound |
| Load balancer of a further hop | `lbi-ns-ns2`, no region | `ILB-NS-Hop2`, with CAF names `lbi-ns-hop2-<region>` |
| Unnamed further groups | `ns2`, `ns3` | `ns-hop2`, `ns-hop3` (scale set `vmss-ns-hop2`) |
| External NICs in a North-South or single-tier chain | Every group | The last hop only, plus inbound and proxy groups. Their addresses are renumbered from `.4` |
| Internet inbound through the NVAs | Described, not planned; `NSG-NS-External` open on 443 and 80 | Planned on request with `ELB-NS-Inbound`; the NSG is closed otherwise (Sections 5, 9.2) |
| Group outside the chain | "standalone" | Role **proxy**; new role **inbound** (Section 19.4) |
| `Subnet-KeyVault` | `10.1.2.192/26` | Reserved; Key Vault endpoints use `Subnet-PrivateEndpoints-Platform` |
| `Subnet-AzureAutomation` | Automation accounts | `Subnet-AutomationWorkers`, same address |
| `Subnet-BackupVault` | Planned | `Subnet-BackupServers`, same address, off by default |
| `Subnet-UpdateManagement` | `10.1.3.128/27` | Removed |

A design saved with 6.1 opens in 6.2 and is re-planned by these rules; AzIP-Ranger says so once.

#### 3.4.6 Revision 6.3 against 6.2

No planned subnet moved. What changed:

| Area | 6.2 | 6.3 |
|---|---|---|
| Inbound through the NVAs | One hop: the Internet-side hop, or one dedicated group | A **path of its own**, any number of hops, sharing groups with the outbound chain or not (Section 19.6) |
| Direction of a North-South group | Chain, inbound, proxy; inbound by a tier option | **Both**, outbound only, inbound only, proxy; the tier option is gone |
| A new NVA design | Outbound only, Internet-facing NSG closed | **Both directions** on the one group: the load-balancer sandwich, with `ELB-NS-Inbound` |
| Azure Firewall architecture | No inbound shown | Inbound is the firewall's own DNAT |
| Inbound-only groups | In hop 1's subnet | Own `/24` each, `Subnet-NS-Inbound-<n>`, once the inbound path has two hops or more |
| NVA management | One subnet | One subnet, or **one per tier**: `Subnet-NVA-Management-EW` on `10.0.6.0/24` |

A 6.2 design keeps what it planned: a group in the chain stays outbound only, and a design that had ticked *publish inbound* gives both directions to its Internet-side hop.

#### 3.4.7 Revision 6.4 against 6.3

No address, route or rule of a 6.3 design changes. What changed:

| Area | 6.3 | 6.4 |
|---|---|---|
| Order of the inbound path | The outbound list read backwards: the last inbound group in the list was inbound hop 1 | **Its own order.** Each group carries its position on the inbound path, counted from the Internet |
| A group on both paths | Had to be crossed in opposite order by the two paths | Stands anywhere on each: opposite order (two layers), the same order, or any mix |
| How groups are listed | In the order they were entered | Outbound hops in order, then inbound-only groups along the inbound path, then proxies |
| Unnamed inbound-only groups | Numbered in list order | Numbered along the inbound path |

A 6.3 design carries no inbound positions. It is read as before, so its two paths, its subnets and its route tables stay as they were.

#### 3.4.8 Revision 6.5 against 6.4

No address of a 6.4 design changes, with one exception: a firewall chained after a single East-West or single-tier group gains a forward subnet. NSGs and the route tables named below are different and must be redeployed.

| Area | 6.4 | 6.5 |
|---|---|---|
| Rules on the inspector subnets | Destination = the inspector's own subnet | Destination `Any`. A routed packet keeps its real destination, so the old rules matched nothing in transit (Sections 6.4, 9.3, 9.5) |
| On-premises at the lateral inspector | No rule | `AllowFromOnPrem` on `NSG-EW-Internal` and `NSG-FW-Internal` |
| NVA management egress at the North-South tier | No rule | `AllowFromNvaMgmt` on `NSG-NS-Internal`, unless management egress is out-of-band |
| NSGs of the platform VNets | `NSG-SharedServices` and `NSG-PrivateEndpoints`, each used in several VNets | One per VNet: `NSG-DomainControllers`, `NSG-Monitoring`, `NSG-PrivateEndpoints-Platform`, `NSG-PrivateEndpoints-Security`; `NSG-Spoke-PE` is the spoke template |
| Deliveries from the East-West and single tiers | `To-Spokes` and `To-Hub` with next hop *Virtual Network* | No route. The tables stay, with BGP propagation on. `RT-EW-External` keeps only `To-Internet` (Sections 7.4, 7.5) |
| Floating IP and loopback VIP | Required on every internal load balancer | Not needed by the plan; the vendor's template decides (Sections 6.4, 6.8) |
| Firewall chained toward the Internet | Management subnet by tick box | Always planned while the firewall's subnet carries `0.0.0.0/0` (Section 20) |
| Firewall after a single group, East-West or single tier | No route reached the firewall | `Subnet-EW-Forward` / `Subnet-FW-Forward` is planned and steers to it (Section 20) |
| Admin access through a chained lateral tier | Rules named on-premises and the jump subnet | Rules name the last hop's range, the post-SNAT source (Section 19.1) |
| Private endpoints behind Azure Firewall | An informational note on SNAT | A warning: application rules or forced SNAT are required (Sections 6.5, 11.3) |
| Azure Firewall in a chain that carries lateral traffic (East-West tier, single tier) | Any slot, default no-SNAT: replies went around the firewall | Slot 2 or later, and always-SNAT on the Firewall Policy. Azure Firewall drops a flow whose reply does not pass through it (Section 20) |
| Single tier closed by the firewall | A group on both paths kept a public load balancer in front of its forward NIC | The group serves outbound only; inbound lands on the firewall (Section 20) |
| Published ports on `NSG-NS-External` | Destination = the subnet | Destination `Any`, so a rule with Floating IP on is admitted as well (Sections 6.4, 9.2) |
| Own-spoke rule of `NSG-Spoke-PE` | Priority 90, which Azure rejects (100 to 4096) | Priority 105 (Section 11.3) |
| Design without routed spokes, Auto layout | `AllowFromSpokes` with an empty source | The rule is left out until a spoke exists |
| Design without central inspection | Subnets named route tables that were not planned | Subnets show `None (system routes)` |

A design saved with 6.4 opens in 6.5 and is re-planned by these rules; AzIP-Ranger says so once.

## 4. Application Landing Zones (Spokes) (`10.4.0.0/14`)

### 4.1 Spoke Allocation

| Pool | CIDR | Spoke size | Max spokes |
|-------------|------|------------|------------|
| Medium / Large | `10.4.0.0/15` | Medium `/22` (1,024 IPs) bottom-up, Large `/20` (4,096 IPs) top-down | 128 Medium or 32 Large |
| Small | `10.6.0.0/16` | Small `/24` (256 IPs) | 256 |
| Small (overflow) | `10.7.0.0/16` | Small `/24`, used when the first Small pool is full | 256 |

> **Pools are by size, not by environment.** Production, development, test and every other environment are labels carried in the VNet name and tags (Section 22.1): a production Small spoke and a development Small spoke sit side by side in the Small pool. Environment isolation comes from subscriptions, NSGs and the inspection tier, not from the address block. Revisions up to 5.2 labelled these pools Production / Development / Test; the allocation rule itself is unchanged.

#### 4.1.1 T-shirt sizing catalog (CAF subscription-vending pattern)

[Plan for IP addressing](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing) recommends T-shirt-sized address requests so application teams can self-describe their needs through subscription vending. The catalog maps directly onto the pools above:

| Size | Prefix | Addresses | Pool | Template | Allocation rule |
|------|--------|-----------|------|----------|-----------------|
| **Small** | `/24` | 256 | Small `10.6.0.0/16`, then overflow `10.7.0.0/16` | Section 4.2.1 | Sequential from the bottom of the Small pool |
| **Medium** (default for Production) | `/22` | 1,024 | Medium/Large `10.4.0.0/15` | Section 4.2 | Sequential **bottom-up** from `10.4.0.0/22` |
| **Large** | `/20` | 4,096 | Medium/Large `10.4.0.0/15` (same pool) | Section 4.2 applied per-/22 quarter, or workload-defined (AKS CNI, AVS, big data) | **Top-down** from `10.5.240.0/20`, descending, each Large consumes a **/20-aligned run of four contiguous /22 slots** |

> **Why two-pointer allocation works**: every /20 boundary inside `10.4.0.0/15` coincides with a multiple of four /22 slots (4 × 1,024 = 4,096), so Medium spokes growing bottom-up and Large spokes growing top-down never fragment each other; the pools meet in the middle. Capacity trade-off is linear: each Large displaces exactly 4 Mediums (pure-Medium max = 128; pure-Large max = 32). First Large = `10.5.240.0/20`, second = `10.5.224.0/20`, and so on, alignment verified computationally.

> **Reserved-IP services**: when a workload declares AKS with Azure CNI (or anything else with per-node/per-pod IP reservation), size the request against the service's documented consumption *before* choosing the T-shirt, an AKS production cluster is a **Large** by default, never a Medium "to be enlarged later".

### 4.2 Standard Spoke Template (`/22`)

| Subnet | CIDR Offset | Size | Purpose | Route Table | NSG |
|--------|-------------|------|---------|-------------|-----|
| Subnet-Web | +0 | /25 | Web tier | RT-Spoke-Workloads | NSG-Spoke-Web |
| Subnet-App | +128 | /25 | Application tier | RT-Spoke-Workloads | NSG-Spoke-App |
| Subnet-Data | +256 | /25 | Database tier | RT-Spoke-Workloads | NSG-Spoke-Data |
| Subnet-PrivateEndpoints | +384 | /26 | Private Endpoints | RT-Spoke-Workloads | NSG-Spoke-PE |
| Subnet-Reserved | +448 | /26 | Future use | RT-Spoke-Workloads | NSG-Spoke-Reserved |

> **Spoke /22 utilisation**: The five subnets above consume 512 of the 1,024 addresses in the /22. The upper /23 (offsets +512 through +1023) is **reserved for future expansion** (e.g., additional tiers, dedicated AKS node pools, Private Endpoint growth). Effective usable host count across the five subnets is **487** (512 − 5 subnets × 5 Azure-reserved addresses), not the 1,019 a single flat /22 subnet would give, see Section 16.

> **Online variant**: an Online spoke (Section 22.1.2) uses the same five subnets and adds `snet-appgw` at offset **+512 as a `/24`**, the size Microsoft recommends for Application Gateway v2, leaving the last `/24` (+768) reserved. The gateway subnet takes its own route table and NSG (Sections 7.9 and 9.10), never `RT-Spoke-Workloads`. A Large (`/20`) Online spoke stays workload-defined: carve a dedicated `/24` for the gateway and give it the same two objects.

### 4.2.1 Small Spoke Template (`/24`)

The /22 template **cannot** be applied to Small spokes: its five subnets alone span 512 addresses, double a /24. The standard /24 carve is:

| Subnet | CIDR Offset | Size | Purpose | Route Table | NSG |
|--------|-------------|------|---------|-------------|-----|
| Subnet-Workload | +0 | /26 | Combined web/app tier | RT-Spoke-Workloads | NSG-Spoke-App |
| Subnet-Data | +64 | /26 | Database tier | RT-Spoke-Workloads | NSG-Spoke-Data |
| Subnet-PrivateEndpoints | +128 | /27 | Private Endpoints | RT-Spoke-Workloads | NSG-Spoke-PE |
| Subnet-Reserved | +160 | /27 + /26 (`+192`) | Future use | - | - |

> Small spokes collapse web+app into one tier (the usual shape of dev/test and small production workloads) while keeping the **same NSG and route-table objects** as Medium spokes, so promotion testing exercises identical security semantics. A workload that needs the full 3-tier layout requests a Medium (`/22`) instead of overstuffing a /24.

> **Online variant**: a Small Online spoke turns the last `/26` (+192) into `snet-appgw`. A `/26` is below the `/24` Microsoft recommends for Application Gateway v2 (about 58 instances at most, less room for autoscale and upgrades): acceptable for small or non-production workloads, otherwise request a Medium. The combined workload subnet then takes `NSG-Spoke-Web-Online` (Section 9.7), because the gateway is what reaches it.

### 4.3 Hub-Spoke VNet Peering Configuration

Every spoke must peer with the Hub using the exact flag combinations below. **Missing or mismatched flags are silent failures**: the peering object exists but traffic will not transit correctly. This is the single most common source of "deployment succeeded but nothing works" incidents.

#### 4.3.1 Hub → Spoke Peering (configured on the Hub VNet)

| Flag | Value | Reason |
|------|-------|--------|
| `AllowVirtualNetworkAccess` | `true` | Default. Permits VM-to-VM connectivity between hub and spoke. |
| `AllowForwardedTraffic` | `true` | Permits the **Hub** to accept traffic arriving from the spoke whose source IP is outside the spoke's address space (e.g., a future spoke-hosted NVA forwarding on behalf of others). Rarely exercised today, but kept `true` for symmetry and future-proofing. |
| `AllowGatewayTransit` | `true` | **Required**. Allows the Hub's VPN/ExpressRoute gateway to serve the spoke. |
| `UseRemoteGateways` | `false` | The Hub owns the gateway; must not point to any remote one. |

#### 4.3.2 Spoke → Hub Peering (configured on each spoke VNet)

| Flag | Value | Reason |
|------|-------|--------|
| `AllowVirtualNetworkAccess` | `true` | Default. Permits VM-to-VM connectivity between spoke and hub. |
| `AllowForwardedTraffic` | `true` | **Required**. Permits the **spoke** to accept packets forwarded by the Hub's NVAs whose source IP is outside the Hub's address space, i.e., the un-SNAT'd return/forward legs from on-prem and platform sources transiting the EW NVA. Without it, Azure silently drops these at the peering boundary. |
| `AllowGatewayTransit` | `false` | The spoke does not host a gateway. |
| `UseRemoteGateways` | `true` | **Required**. Spoke uses the Hub's gateway for on-prem connectivity via gateway transit. |

> **`AllowForwardedTraffic` semantics**: each peering side's flag controls whether **that** VNet accepts forwarded (non-remote-sourced) traffic **from** the remote VNet. The spoke-side flag is therefore the operationally critical one in a hub-NVA design, it is what legalises un-SNAT'd NVA-forwarded traffic entering the spoke.

#### 4.3.3 Spoke → Spoke Peering

Direct spoke-to-spoke peering is **not permitted** in this design. All East-West traffic must transit the EW NVA via the Hub. Spokes reach each other through the Hub's `ILB-EW-Inspection` per `RT-Spoke-Workloads` (Section 7.1).

> **Validation**: the `AllowForwardedTraffic = true` flag on both sides of every peering is what makes NVA traversal legal between spokes. Without it, Azure silently drops the packets at the peering boundary.

> **Gateway-transit anti-pattern**: a spoke with its own local VPN/ER gateway **must not** set `UseRemoteGateways = true`. Configuring both is invalid, Azure rejects the peering.

> **CAF, peering operations at scale**: (a) whenever the **Hub VNet address space changes** (a fourth /19 prefix is added per Section 3.0), every existing spoke peering requires a **resync** before the new prefix is reachable, schedule it as part of the change, it is online but per-peering; (b) at hundreds of spokes, manage peering creation and the Section 4.3 flag set through **Azure Virtual Network Manager** connectivity configurations (hub-and-spoke topology type) instead of per-spoke IaC peering resources, AVNM enforces the flag combinations centrally and remediates drift.

### 4.4 IPAM & Subscription Vending Integration (CAF)

Address allocation is an **API-driven step inside subscription vending**, not a spreadsheet ritual. Per CAF's IPAM guidance:

| Requirement | Implementation in this design |
|---|---|
| Centralized inventory & overlap prevention | Run one IPAM with an API as the source of truth. Two CAF-aligned options: **[Azure Virtual Network Manager IPAM](https://learn.microsoft.com/en-us/azure/virtual-network-manager/concept-ip-address-management)** (native and generally available: address pools, automatic non-overlapping allocation to VNets, static CIDR reservations for on-prem and other non-Azure ranges, usage monitoring) or the open-source **[Azure IPAM](https://azure.github.io/ipam)** (Entra ID auth, REST API, tenant-wide discovery). Seed either with the Section 2 regional /13 template: one root pool per region, child pools for the Section 4.1 spoke pools, static reservations for the platform blocks, platform growth and every on-prem prefix. |
| Request sizing | Application teams request by **T-shirt size** (Section 4.1.1) through the vending pipeline; the pipeline maps S/M/L → pool → next slot per the Section 4.1.1 allocation rules. |
| IaC integration | The vending pipeline calls the IPAM **reservation API** before `terraform plan` (Terraform external/HTTP data source or Bicep deployment script) and injects the reserved CIDR into the spoke module, no human picks an address. With AVNM IPAM the VNet simply allocates from its pool at creation. Plan-time checks in the pipeline (overlap, pool membership, single prefix) then validate the result. |
| Structure | Organize IPAM blocks by **region → environment → workload archetype** mirroring Section 2/Section 4 exactly, so the inventory *is* this document's tables, live. |
| Decommissioning | Workload offboarding **releases the reservation** in the same pipeline run that destroys the spoke; freed /22 and /24 slots return to their pool's free list (the two-pointer Large/Medium scheme in Section 4.1.1 stays fragmentation-free because releases re-enter the correct end). In AzIP-Ranger, lock every deployed spoke (Section 22.1.1): the freed slot is then reused by the next spoke of that size and no deployed range moves. |

---

## 5. Load Balancers: internal VIPs and the public inbound frontend

| ILB Name | VIP Address | Subnet | Backend Pool | Purpose |
|----------|-------------|--------|--------------|---------|
| ILB-NS-Outbound | `10.0.3.100` | Subnet-NS-Internal | NS NVA internal NICs | Outbound to Internet |
| ILB-EW-Inspection | `10.0.5.100` | Subnet-EW-Internal | EW NVA internal NICs | Traffic entering and exiting EW NVA |
| ELB-NS-Inbound *(only when inbound is published through the NVAs)* | Public IP | Subnet-NS-External | External NICs of the group that receives inbound | Internet inbound, one rule per published port |

> **Critical**: All ILBs must use **Standard SKU** with **HA Ports** enabled for symmetric flow handling.

> **Internet inbound**: an **internal** load balancer cannot terminate Internet-initiated traffic, so inbound never enters through the VIPs above. It enters in one of three ways. **(a) Online spokes**: an **Application Gateway (WAF)** inside the owning spoke, with **Azure Front Door** in front for global entry. This is the CAF path for HTTP(S), **never a shared gateway in the hub**, per the CAF [traditional-topology](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology) rule (the Online-spoke pattern, Section 1.2.2). **(b) Through the North-South NVAs**: a **public Standard Load Balancer**, `ELB-NS-Inbound` (`lbe-ns-inbound-<region>`), in front of the external NICs of **inbound hop 1**, with one rule per published port (HA ports exist only on internal load balancers). From there inbound follows its own path, one hop or several, through the same groups as outbound or through others (Section 19.6). A new NVA design gives both directions to its one group, Microsoft's load-balancer pattern ([HA NVA guide](https://learn.microsoft.com/azure/architecture/networking/guide/network-virtual-appliance-high-availability)). **(c) Azure Firewall**: DNAT rules on its public IP, in the Azure Firewall architecture and wherever a chained firewall is the Internet-side element. `NSG-NS-External` lets nothing in while no group takes inbound (Section 9.2). `10.0.2.100` stays unassigned.

> **Single East-West entry point**: `ILB-EW-Inspection` (`10.0.5.100`) is the **single entry point** for all East-West inspection. All spoke, platform, and NS-internal traffic routes to this ILB. EW NVA external NICs (Subnet-EW-External) are retained for management plane and future expansion but carry no data plane traffic in this design.

---

## 6. NVA & Load Balancer Configuration

### 6.1 NVA Interface Design

Each NVA has **two data-plane NICs** (External + Internal) **plus a separate out-of-band Management NIC**: three arms in total.

| NVA Role | NIC 1, **External** (data) | NIC 2, **Internal** (data) | NIC 3, **Management** (out-of-band) |
|----------|------------------|------------------|------------------|
| North-South NVA | `Subnet-NS-External` (`10.0.2.x`) | `Subnet-NS-Internal` (`10.0.3.x`) | `Subnet-NVA-Management` (`10.0.7.x`) |
| East-West NVA | `Subnet-EW-External` (`10.0.4.x`) | `Subnet-EW-Internal` (`10.0.5.x`) | `Subnet-NVA-Management` (`10.0.7.x`) |

#### 6.1.1 Why three NVA arms: the design concept (External · Internal · Management)

A North-South NVA is inserted as a **"sandwich"**: Internet-facing traffic arrives on an untrusted **External** arm (public IPs or a public load balancer) and leaves on a trusted **Internal** arm, so the dirty side and the inspected side never share a subnet. An East-West NVA does not strictly need two arms: Microsoft's load-balancer pattern works with a single data NIC behind an internal load balancer with HA ports, and in this design East-West traffic does in fact **enter and leave through the Internal arm** (the ILB VIP receives it, `RT-EW-Internal` delivers it, Section 7.5). The East-West External arm is kept for vendor two-arm templates and future use only (deviation D-5, Section 1.2.4). What Azure does **not** allow is chaining appliances inside one subnet: it routes by destination against the subnet's effective routes and ignores a guest-OS next hop pointing at another address in the *same* subnet (the rule behind the Section 19 chain design). A third, isolated arm keeps the appliance manageable no matter what the data plane is doing.

| Arm | Subnet (NS / EW) | Trust side it faces | What it carries | Route table | NSG posture | Why it is its own arm |
|---|---|---|---|---|---|---|
| **External** | `Subnet-NS-External` / `Subnet-EW-External` | **Untrusted / edge**: Internet (NS) or reserved for management-plane & future use (EW; no data plane today, Section 5) | NS: Internet **ingress** (published via NVA public IPs or a public Standard LB) and **egress NAT**. EW: none in this design. | `RT-NS-External` / `RT-EW-External` | Permissive only *toward the edge it faces* (e.g. Internet 80/443 inbound on NS, Section 9.2) but still ends in `DenyAllInbound`. | Keeps the dirty, Internet-facing leg physically separate from the inspected leg, so you can front it with public IPs / a public LB without ever exposing the internal side. |
| **Internal** | `Subnet-NS-Internal` / `Subnet-EW-Internal` | **Trusted / VNet**: the hub-and-spoke side | Hosts the **ILB VIP `.100`** that every spoke/platform/gateway UDR targets; is the **SNAT source IP** that pins return traffic to the same instance (Section 6.5); on the EW side carries the **BGP on-prem return path** (Section 7.5). | `RT-NS-Internal` / `RT-EW-Internal` | Allows exactly the hub/spoke/platform sources that legitimately enter the inspector (Section 9.3/Section 9.5). | This is the interface the **entire landing zone routes *to***. Separating it from External prevents hairpin loops and gives the SNAT / return-path anchor a single stable home (`.100`). |
| **Management** | `Subnet-NVA-Management` (`10.0.7.0/24`) | **Admin / out-of-band**: never the data path | **No inspected data.** Admin SSH/HTTPS consoles, vendor licensing & update calls, config sync and HA heartbeat. | `RT-NVA-Mgmt` (Section 7.7) | `NSG-NVA-Mgmt`, inbound 22/443 **only** from jump servers + on-prem admin ranges; nothing from spokes. | (a) You can still reach the appliance to **fix it when data-plane routing is broken**; (b) least privilege, admin access is scoped to known sources, not the workload fabric; (c) a data-plane NSG/RT change can't accidentally **lock you out**; (d) clean audit separation of control traffic from inspected traffic. |

> **One-line mental model**: **External = the dirty/edge side · Internal = the clean/VNet side the landing zone routes *to* · Management = the out-of-band door you keep your own key to.** The same three-arm split repeats for every chained group (Section 19): each group's own Internal subnet hosts its VIP, while all groups share the one Management subnet (a static-NIC budget check keeps it inside the /24, Section 19.2/Section 24).

> **One management subnet or one per tier**: by default every NVA is managed from `Subnet-NVA-Management`. With **management subnet per tier**, North-South appliances keep it and East-West appliances move to `Subnet-NVA-Management-EW` (`10.0.6.0/24`, the reserved hub subnet). Both use `RT-NVA-Mgmt` and the rules of `NSG-NVA-Mgmt`, and neither subnet is admitted to the other, so the management plane of one tier cannot reach the other's. `RT-GatewaySubnet` and the platform route tables then carry `To-NVA-Mgmt-EW` beside `To-NVA-Mgmt`. The single tier has one tier and therefore one management subnet.

> **Single-arm East-West (option)**: East-West traffic never uses the external arm in this design: it enters and leaves through the internal NIC behind `ILB-EW-Inspection` (HA ports), which is the Microsoft HA-NVA pattern for lateral inspection. The option drops the external NIC, `Subnet-EW-External`, `RT-EW-External` and `NSG-EW-External`. In the reference layout `10.0.4.0/24` stays reserved, so `Subnet-EW-Internal` and its VIP `10.0.5.100` do not move; Auto mode does not allocate the `/24` at all. Routing on the data path is identical with and without the arm. A chained East-West tier keeps `Subnet-EW-Forward` for group 1. Use it only when the appliance image and licence support a single data interface; North-South always keeps both arms. This closes deviation D-5 where it is used.

### 6.2 Health Probe Configuration

| Setting | Recommended Value |
|---------|-------------------|
| Protocol | TCP |
| Port | 443 or custom health port (e.g., 65500) |
| Interval | 5 seconds |
| Unhealthy threshold | 2 consecutive failures |

### 6.3 Symmetric Routing Requirements

- **HA Ports**: Enable on all ILB rules to ensure all protocols/ports use same NVA instance
- **Floating IP**: the plan does not need it. Route tables send traffic *through* the load balancer; no packet is addressed to the VIP. Set it as the vendor's template does (Section 6.4)
- **Session Persistence**: Use 5-tuple hash (default) for stateful inspection

### 6.4 Floating IP is not needed

Route tables name the load balancer's VIP as the **next hop**. That steers a packet to an NVA instance; it does not readdress it. A packet from a spoke to the Internet reaches the NVA with the Internet address as its destination, and a packet from one spoke to another with the other spoke's address. Nothing arrives addressed to the VIP, so the appliances need **no loopback interface**, and the load-balancing rules keep Floating IP **disabled**, the Azure default ([HA ports rule](https://learn.microsoft.com/en-us/azure/load-balancer/manage-rules-how-to#high-availability-ports), [Floating IP](https://learn.microsoft.com/en-us/azure/load-balancer/load-balancer-floating-ip)).

Two rules of this document follow from it:

| Where | Consequence |
|---|---|
| NSGs of the NVA subnets (Sections 9.3, 9.5) | Rules scope the **source** and leave the **destination** open. A rule whose destination is the NVA subnet matches only traffic addressed to the appliance itself, and `DenyAllInbound` would drop everything in transit |
| NVA policy | The appliance filters on the real source and destination. The VIP never appears in a rule |

**The vendor's template decides the setting.** For transit through an internal load balancer it changes nothing, because no routed packet is addressed to the VIP. Vendor templates still differ (Section 6.8): some turn Floating IP on for every rule, and Microsoft requires it for several HA-ports frontends on one load balancer. On a **public** load balancer it does change what the appliance and the NSG see: without it a packet arrives addressed to the NIC, with it to the public frontend address, which the appliance must then own ([multiple frontends](https://learn.microsoft.com/en-us/azure/load-balancer/load-balancer-multivip-overview)). The NSGs of this plan work either way: published ports on `NSG-NS-External` leave the destination open (Section 9.2). Revisions up to 6.4 required Floating IP and a loopback address on every internal load balancer.

### 6.5 East-West NVA SNAT Configuration

> **Critical**: Configure the East-West NVA to **SNAT (Source NAT)** all spoke-to-spoke traffic.

**Why SNAT is Required:**
- Ensures symmetric routing without requiring return routes on destination spokes
- Return traffic automatically routes back to the NVA (source IP is NVA's interface IP)
- Simplifies spoke routing tables and prevents asymmetric flow issues

**SNAT Configuration:**
- SNAT source IP: Use the NVA's internal interface IP (`10.0.5.x`)
- Apply SNAT to traffic leaving the NVA towards spoke destinations (`10.4.0.0/14`) **and towards PE-hosting subnets** (`10.1.2.0/25` platform PE, `10.1.4.64/26` security PE, spoke PE subnets): Private Endpoint *return* traffic bypasses UDRs, so an un-SNAT'd NVA→PE leg would be asymmetric and break; SNAT pins the return to the NVA.
- Preserve original source IP in NVA logs for audit purposes
- Microsoft offers an opt-out: with the `disableSnatOnPL` tag on the NVA NICs, private-endpoint traffic stays symmetric without SNAT ([disable SNAT for private endpoint traffic through an NVA](https://learn.microsoft.com/en-us/azure/private-link/private-link-disable-snat)). This plan keeps SNAT. If you opt out, the private-endpoint NSGs must admit the clients' own ranges, because rule 100 of Section 11.3 no longer matches

**Azure Firewall SNAT Behavior (if used instead of third-party NVA):**
- By default, Azure Firewall does **NOT** SNAT traffic to RFC 1918 private ranges **or RFC 6598 (`100.64.0.0/10`)**: the default no-SNAT set covers both (keyword `IANAPrivateRanges`)
- To force SNAT for inter-spoke traffic, configure Private IP ranges to `255.255.255.255/32` (always SNAT)
- Application rules **always** SNAT regardless of configuration
- Network rules respect the SNAT private ranges setting
- **Policy-managed firewalls ignore the classic `PrivateRange` property**: configure SNAT ranges on the Firewall Policy, not the firewall resource
- **Chained into the East-West or the single tier, always SNAT**: every other hop of such a chain translates, so a firewall that kept private sources would see the request and never the reply. Azure Firewall drops a flow whose reply does not pass through it ([troubleshooting: asymmetric routing](https://learn.microsoft.com/en-us/troubleshoot/azure/firewall/troubleshoot-common-issues#traffic-bypasses-the-firewall-or-routing-is-asymmetric)). Set Private IP ranges to `255.255.255.255/32`; AzIP-Ranger raises a warning for these designs (Section 20)
- **Private endpoints need SNAT**: reach them through application rules, or force SNAT toward the private-endpoint subnets. A private endpoint answers the client directly, past every route table, so a request that crossed the firewall un-SNAT'd gets a reply the firewall never sees ([inspect traffic destined to a private endpoint](https://learn.microsoft.com/en-us/azure/private-link/inspect-traffic-with-azure-firewall)). AzIP-Ranger raises a warning for an Azure Firewall design with private-endpoint subnets (Section 11.3)

> **Reference**: [Azure Firewall SNAT private IP address ranges](https://learn.microsoft.com/en-us/azure/firewall/snat-private-range)

### 6.6 NVA Sizing

| Tier | VM Size | Typical Inspected Throughput | Use Case |
|------|---------|------------------------------|----------|
| Small | Standard_D4s_v5 | ~2 Gbps | Dev/Test |
| Medium | Standard_D8s_v5 | ~5 Gbps | Production (small) |
| Large | Standard_D16s_v5 | ~10 Gbps | Production (large) |

> **Throughput note**: the throughput column reflects **vendor-published inspection throughput** (firewalling + logging enabled), not Azure NIC bandwidth. The Azure platform limits differ, e.g., `Standard_D4s_v5` provides up to **12.5 Gbps** network bandwidth per the [Dsv5 series documentation](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dsv5-series). Deep-packet inspection, TLS interception, and IPS features reduce effective throughput far below the NIC ceiling; always size from the **vendor's** datasheet for the feature set in use, and validate with a load test before production cutover.

### 6.7 Flow Symmetry: Why the Un-SNAT'd Paths Work

The EW NVA SNATs **only** traffic toward spokes (`10.4.0.0/14`, Section 6.5). Two path families deliberately remain **un-SNAT'd**:

1. **Spoke → platform VNet** (e.g., spoke VM → domain controller at `10.1.0.x`): forward leg enters via `ILB-EW-Inspection`; the return leg is routed by the platform VNet's route table (`To-Spokes → 10.0.5.100`) back to the **same ILB**.
2. **On-prem ↔ platform VNet**: forward leg arrives via GatewaySubnet and `RT-GatewaySubnet` (the VNet's exact prefix `→ 10.0.5.100`); the return leg is steered by the platform route table (`To-OnPremises → 10.0.5.100`) to the **same ILB**.

These work without SNAT because of a documented Standard Load Balancer property: per the [Azure Architecture Center HA-NVA guide](https://learn.microsoft.com/en-us/azure/architecture/networking/guide/network-virtual-appliance-high-availability), **when both directions of a flow traverse the same load balancer, the load balancer selects the same NVA instance for both directions**. Both legs hitting `ILB-EW-Inspection` (HA Ports) therefore land on the same NVA, and the stateful firewall sees a complete session.

> **Design invariant**: any new flow added to this architecture must either (a) be SNAT'd by the NVA, or (b) have **both** directions routed through `ILB-EW-Inspection`. A flow whose return leg bypasses the ILB (system route, different ILB, or direct peering) will be dropped by the NVA's state table. Validate with the Section 17 Phase 7 tests after any routing change.

> **Single vs chained groups**: Section 6 above describes a **single NVA group per tier**, the default. For ordered **multi-group chains** see Section 19, **chained Azure Firewall** on the same tiers see Section 20, and **VMSS-based appliance groups** see Section 21. Each chain segment must independently satisfy the invariant above, both directions through the same group ILB, or SNAT at the group.

---

### 6.8 Vendor reference designs: what the plan leaves to the vendor

CAF asks you to follow the partner vendor's guidance when you deploy NVAs, so that the vendor supports the deployment and nothing conflicts with Azure networking ([traditional Azure networking topology](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology)). This plan is vendor-neutral: it fixes subnets, addresses, routes and NSGs, and the points below come from the vendor's own template. Check each one before deployment.

| Point | Why it matters | What this plan already does |
|---|---|---|
| **Floating IP on the load-balancer rules** | Vendor templates differ, and on a public load balancer the setting changes the destination address the appliance receives | Works either way: transit rules and published ports leave the destination open (Sections 6.4, 9.2) |
| **Health probe port and reply path** | Each vendor answers on its own port, and the probe from `168.63.129.16` arrives on every load-balanced NIC. A multi-NIC appliance must answer through the NIC the probe came in on | Every NSG of a load-balanced subnet admits `AzureLoadBalancer` (rule 150). The port and the appliance's own route to `168.63.129.16` per interface are vendor settings (Section 6.2) |
| **Interface count and order** | Images expect a fixed order, usually management first, and some need more interfaces than three | External, internal and management subnets are planned (Section 6.1). Map the NICs as the image expects |
| **State synchronisation between appliances** | An active-passive cluster, or active-active with session sync, needs a link of its own in some products | This plan uses active-active behind load balancers with SNAT, which needs none. For a cluster, carve the sync subnet from `Subnet-Reserved-Hub` and record it as a deviation (Section 1.2.4) |
| **IP forwarding and accelerated networking** | Azure drops forwarded packets unless IP forwarding is on at the NIC; accelerated networking is supported per image and size | IP forwarding is required on every data NIC ([Azure routing](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview#custom-routes)); accelerated networking follows the vendor |
| **Outbound SNAT capacity** | An NVA that translates many flows to one public address runs out of ports | Microsoft recommends a NAT gateway on the external subnet for egress at scale ([HA NVA guide](https://learn.microsoft.com/en-us/azure/architecture/networking/guide/network-virtual-appliance-high-availability)); the external subnet has room for it |
| **Availability zones** | A zone failure must not take every instance | Standard load balancers are zone-redundant; spread the instances of each group across zones |

What four common vendors publish, as read in December 2026. Verify against the current vendor page: templates change.

| Vendor | Published guidance |
|---|---|
| Fortinet FortiGate | The Azure template for an active-passive pair behind an external and an internal load balancer enables Floating IP for services behind the FortiGate and disables it for services that end on the FortiGate itself, such as IPsec. Probe on TCP 8008. Four NICs by default: external, internal, HA sync, HA management ([template](https://github.com/fortinet/azure-templates/tree/main/FortiGate/Active-Passive-ELB-ILB)) |
| Palo Alto Networks VM-Series | The reference Terraform module for the Azure load balancer enables Floating IP on inbound rules by default ([module](https://pan.dev/terraform/docs/swfw/azure/vmseries/modules/loadbalancer/)) |
| Check Point CloudGuard | Health probe on TCP 8117 by default, from `168.63.129.16` ([High Availability for Azure](https://sc1.checkpoint.com/documents/IaaS/WebAdminGuides/EN/CP_CloudGuard_Network_for_Azure_HA_Cluster/Content/Topics-Azure-HA/Introduction.htm)) |
| Cisco Secure Firewall Threat Defense Virtual | One management and three data interfaces from release 7.4.1; the diagnostic interface is optional on new deployments. Accelerated networking is off by default ([getting started on Azure](https://www.cisco.com/c/en/us/td/docs/security/firepower/quick_start/consolidated_ftdv_gsg/threat-defense-virtual-77-gsg/m-ftdv-azure-gsg.html)) |

---

## 7. Route Tables (UDRs)

### 7.0 RT-GatewaySubnet (Applied to GatewaySubnet)

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| To-`<spoke-name>`, **one route per spoke, exact prefix** | `10.4.0.0/22`, `10.4.4.0/22`, `10.5.240.0/20`, `10.6.0.0/24`, … | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-identity-`<region>`, To-management-`<region>`, To-security-`<region>`, **one route per selected platform VNet, exact prefix** | `10.1.0.0/24`, `10.1.2.0/23`, `10.1.4.0/24` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-NVA-Mgmt | `10.0.7.0/24` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |

**BGP Propagation**: Enabled (Required, disabling breaks the gateway)

> **Exact spoke prefixes are mandatory**: gateway transit gives the GatewaySubnet a peering system route for **each spoke VNet's address space** (/22, /20, /24 …). Azure picks routes by longest-prefix-match across all sources, so a `To-Spokes 10.4.0.0/14` summary would **never fire**: on-prem→spoke traffic would go direct (uninspected), while the spoke's return UDR steers through the EW NVA, which drops the one-sided flow. An equal-prefix UDR ties with the peering route and wins (User > BGP > System), preserving inspection and symmetry. The AzIP-Ranger vending flow appends/removes the route as spokes are allocated/decommissioned; budget UDRs (400/table default, 1,000 with AVNM, Section 15.4).

> **`To-NVA-Mgmt` keeps admin sessions symmetric**: `RT-NVA-Mgmt` (Section 7.7) returns on-prem-bound traffic through the EW NVA. Without a matching forward route here, an on-prem admin session to `10.0.7.x` arrives over the intra-VNet system route while its replies are steered into the EW NVA, a one-sided flow a stateful inspector drops. With the route, both legs cross `ILB-EW-Inspection` (the Section 6.7 invariant).

> **Never route the hub from the GatewaySubnet**: no route here may cover the whole hub VNet prefix or the GatewaySubnet's own range; Microsoft documents that a hub-wide route sends the gateways' own control traffic to the firewall ([hub virtual network workloads](https://learn.microsoft.com/en-us/azure/firewall/firewall-multi-hub-spoke)). Platform services live in peered VNets, so they are steered by their VNet prefix, and `To-NVA-Mgmt` is the only route that names a hub subnet. The DNS resolver subnets are deliberately not steered (Section 3.2.2).

> **Critical**: This route table ensures on-premises traffic arriving via VPN/ExpressRoute is routed through the EW NVA for inspection before reaching spokes or platform services. A `0.0.0.0/0` route is **NOT permitted** on GatewaySubnet, only specific destination prefixes are allowed. BGP propagation **must** remain enabled.

### 7.1 RT-Spoke-Workloads (Applied to all spoke subnets)

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| To-Internet | `0.0.0.0/0` | Virtual Appliance | `10.0.3.100` (ILB-NS-Outbound) |
| To-identity-`<region>`, To-management-`<region>`, To-security-`<region>`, **one route per selected platform VNet, exact prefix** | `10.1.0.0/24`, `10.1.2.0/23`, `10.1.4.0/24` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-OtherSpokes | `10.4.0.0/14` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-OnPremises | `<on-prem-supernet>` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |

**BGP Propagation**: Disabled

> **No route for the hub**: the hub holds connectivity only, so a spoke never needs to steer hub-bound traffic. The DNS endpoints, Bastion and the inspectors' own addresses are reached over the peering system route, and their replies return the same way. Because no route covers a hub prefix, replies to an inspector instance or to an Azure Firewall instance can never be captured and sent to the load balancer or firewall VIP: no direct-return exemption exists in this design.

> **Platform VNets by exact prefix**: a spoke is not peered with a platform VNet, so any route would work, but the exact prefix keeps unassigned platform space out of the inspector. One route is added per selected platform VNet.

> **On-premises parameterisation**: Replace `<on-prem-supernet>` with your actual on-premises address space. The example value `192.168.0.0/16` is illustrative only. If on-prem spans multiple non-contiguous ranges (e.g., `10.100.0.0/16` + `172.16.0.0/12`), add **one UDR per prefix**, or advertise a supernet from on-prem that covers all of them. Hard-coding a placeholder risks missed destinations because BGP propagation is disabled on this route table.

### 7.2 RT-NS-External

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| To-`<spoke-name>`, one route per spoke, exact prefix | `10.4.0.0/22`, `10.4.4.0/22`, … | Virtual Appliance | `10.0.3.100` (ILB-NS-Outbound) |
| To-identity-`<region>`, To-management-`<region>`, To-security-`<region>`, **one route per selected platform VNet, exact prefix** | `10.1.0.0/24`, `10.1.2.0/23`, `10.1.4.0/24` | Virtual Appliance | `10.0.3.100` (ILB-NS-Outbound) |

**BGP Propagation**: Disabled

> **BGP propagation disabled**: the NS NVA external NIC faces Internet (via Public IPs) and does not originate or terminate on-premises traffic. Learning on-prem prefixes here has no functional benefit and risks undesired routing. On-prem traffic reaches spokes via the EW NVA per RT-GatewaySubnet (Section 7.0), never via NS.

> **These routes are defensive, not a sandwich loop**: The per-spoke and per-platform-VNet routes on RT-NS-External are intentional **defense-in-depth** for the case where the NS NVA OS routing table incorrectly egresses an internal-destined packet out the external NIC. In that (misconfiguration) scenario, the UDR intercepts the stray packet at the Azure fabric layer and cascades it through `ILB-NS-Outbound → NS NVA internal NIC`, where `RT-NS-Internal`'s `To-Spokes → ILB-EW-Inspection` then forwards it to the EW NVA for inspection. This is a **cascade** (external → internal → EW), not a loop, the packet monotonically moves across tiers and never returns to its origin. **Do not remove these routes** without first confirming the NVA OS can never hairpin internal-destined traffic out the external NIC.

### 7.3 RT-NS-Internal

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| *(no routes, single-group tier)* | - | - | - |

**BGP Propagation**: Disabled (the empty route table is kept precisely to pin this flag)

> **No `To-Spokes` route**: the NS NVA's emissions toward spokes are *deliveries and un-NAT'd returns* (DNAT'd inbound publishing, internet-egress replies). Steering them into the EW ILB would create **one-sided flows at the EW NVA**: the matching forward legs never cross it, so a stateful inspector drops them. NS→spoke legs ride the peering system routes; symmetry comes from the spoke replying straight to the NS NVA's SNAT NIC over the peering system route (no spoke route covers the hub).
>
> **When the tier is chained (Section 19)**: this table instead carries exactly one route, `To-NextChainHop 0.0.0.0/0 → <next segment hop>`, and each later segment's own subnet RT continues the cascade (`RT-NS-Internal-i`); the **last** segment returns to the empty table above (egress via the external NICs).

> **Internal NIC needs no UDR**: the NVA OS routes Internet-bound replies out its external NIC, which uses system default routing; no UDR is needed on the internal side. If a future scenario requires the internal NIC to originate Internet traffic, add the route with a clear rationale.

### 7.4 RT-EW-External

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| To-Internet | `0.0.0.0/0` | Virtual Appliance | `10.0.3.100` (ILB-NS-Outbound) |

**BGP Propagation**: Disabled

> **One route only**: this NIC carries no data-plane traffic (Section 5). The table gives it an explicit, inspected default route, because default outbound access is retired, and nothing else. Up to revision 6.4 it also listed every spoke and platform VNet with next hop *Virtual Network*. Those routes are gone: a peering cannot be the next hop of a user-defined route, and the peering system routes already deliver there.

### 7.5 RT-EW-Internal

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| *(no routes)* | - | - | - |

**BGP Propagation**: Enabled

> **BGP propagation enabled**: the EW NVA's internal NIC legitimately participates in bidirectional on-premises ↔ Azure flows (e.g., un-SNAT'd return packets going back to on-prem after an on-prem-initiated session to a spoke, Flow 13.3). Without BGP propagation, on-prem prefixes learned from the Gateway are absent from this subnet's effective routes, and the NVA has no route back to on-premises.

> **No route**: the NVA delivers to spokes and platform VNets over the peering system routes, never back through its own load balancer. A peering cannot be named as the next hop of a user-defined route, and it does not need to be: Azure prefers the system routes of peered virtual networks over propagated ones, even when a propagated prefix is more specific ([peering and BGP routes](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-network/virtual-network-troubleshoot-peering-sync-route-issues)). The table is kept, empty, so that propagation is stated on the subnet. Revisions up to 6.4 listed `To-Spokes` and `To-Hub` with next hop *Virtual Network*; in Auto mode such a route could equal a spoke's own prefix and take precedence over its peering route.

> **Role in chained tiers**: with ≥ 2 chained EW groups this table describes **group 1's client-facing subnet only** (returns/deliveries toward clients + the BGP on-prem return path). Group 1's *forward* leg leaves from `Subnet-EW-Forward` (`RT-EW-Forward`: per-spoke + platform prefixes → hop 2), and segments 2…n use `RT-EW-Internal-i`, see Section 19.5 for the full cascade tables.

### 7.6 RT-Platform-Identity, RT-Platform-Management, RT-Platform-Security (platform VNets)

One table per selected platform VNet, applied to every subnet of that VNet. Shown for `vnet-management`:

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| To-Internet | `0.0.0.0/0` | Virtual Appliance | `10.0.3.100` (ILB-NS-Outbound) |
| To-`<other platform VNet>`, one route each, exact prefix | `10.1.0.0/24`, `10.1.4.0/24` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-Spokes | `10.4.0.0/14` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-OnPremises | `<on-prem-supernet>` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-NVA-Mgmt *(only on the VNet that hosts the jump servers)* | `10.0.7.0/24` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |

**BGP Propagation**: Disabled

> **A table never lists its own VNet**: traffic inside a platform VNet stays on the VNet system route.

> **Summaries are safe here**: a platform VNet is peered only with the hub, so no peering route competes with `10.4.0.0/14`. Hub-side tables carry this VNet's exact prefix, so the return leg of every flow crosses the same inspection hop (Section 3.4.1).

> **No route for the hub**: DNS endpoints, Bastion and inspector addresses are reached over the peering route. `To-NVA-Mgmt` is the one exception: it keeps admin sessions from the jump servers symmetric with the replies `RT-NVA-Mgmt` steers back through the inspector (Section 7.7).

> **On-premises parameterisation**: Same guidance as Section 7.1, replace `<on-prem-supernet>` with the actual on-prem address space, or add one UDR per prefix if non-contiguous.

### 7.7 RT-NVA-Mgmt (Applied to Subnet-NVA-Management)

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| To-Internet | `0.0.0.0/0` | Virtual Appliance | `10.0.3.100` (ILB-NS-Outbound) |
| To-OnPremises | `<on-prem-supernet>` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-identity-`<region>`, To-management-`<region>`, To-security-`<region>`, **one route per selected platform VNet, exact prefix** | `10.1.0.0/24`, `10.1.2.0/23`, `10.1.4.0/24` | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |
| To-`<spoke-name>`, one route per spoke, exact prefix | `10.4.0.0/22`, `10.4.4.0/22`, … | Virtual Appliance | `10.0.5.100` (ILB-EW-Inspection) |

**BGP Propagation**: Disabled

> **Note**: Routes follow the platform pattern: management-plane traffic (vendor licensing/updates → Internet via NS NVA, admin sessions from on-prem/jump hosts via EW NVA) is inspected like any platform flow. On-prem admin sessions are symmetric because `RT-GatewaySubnet` carries the matching `To-NVA-Mgmt` route (Section 7.0). Intra-hub access from `Subnet-JumpServers` uses the direct system route (no SNAT, see Section 6.7). If the NVA vendor requires out-of-band management that must never depend on the data-plane NVAs, remove the `0.0.0.0/0` route and use a dedicated egress path instead, document the exception.

> **Out-of-band management egress (option)**: `RT-NVA-Mgmt` is planned without the `0.0.0.0/0` route. Licensing, updates and telemetry then leave the management subnet without crossing the NVAs' own data plane, so an appliance can activate before it forwards. The subnet needs its own egress: attach a **NAT gateway**, because default outbound access is retired (Section 12.6). Management traffic to spokes, platform VNets and on-premises keeps its routes and is still inspected, and `To-NVA-Mgmt` on `RT-GatewaySubnet` keeps on-premises admin sessions symmetric. This closes deviation D-4 where it is used.

### 7.8 DNS resolver subnets (no route table)

`Subnet-DNS-Inbound` and `Subnet-DNS-Outbound` are associated with **no** route table. Spokes, platform VNets and on-premises reach the endpoints over system routes, and the outbound endpoint reaches on-premises DNS servers over the gateway's BGP-learned prefixes. Section 3.2.2 has the paths and the reasoning.

### 7.9 RT-Spoke-AppGateway (Application Gateway subnet of Online spokes)

| Route Name | Address Prefix | Next Hop Type | Next Hop Address |
|------------|----------------|---------------|------------------|
| To-Internet | `0.0.0.0/0` | Internet | - |
| *every other route of `RT-Spoke-Workloads`* | platform VNets, other spokes, on-premises (Section 7.1) | unchanged | unchanged |

**BGP Propagation**: Disabled

> **One difference from `RT-Spoke-Workloads`, the default route**: Application Gateway v2 needs a direct path to the Internet for its management plane. Sending `0.0.0.0/0` through a virtual appliance, a hub or on-premises is **not supported** for v2, and a default route learned over BGP breaks it; propagation off and `0.0.0.0/0 → Internet` are the supported adjustments ([Application Gateway infrastructure configuration](https://learn.microsoft.com/en-us/azure/application-gateway/configuration-infrastructure#supported-user-defined-routes)).

> **Why the other routes stay**: the gateway talks to the platform VNets (domain controllers, Key Vault for certificates) and may serve internal clients on a private frontend. Platform VNets send spoke-bound replies to the East-West inspector, so the request has to cross the same hop: otherwise the reply reaches an inspector that never saw the request and is dropped (Section 6.7). The DNS endpoint `10.0.1.68` is reached directly over peering. These routes carry private prefixes only, so management-plane traffic is untouched. Microsoft documents the same pattern, `0.0.0.0/0 → Internet` plus private prefixes to the firewall ([backend health troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/azure/application-gateway/application-gateway-backend-health-troubleshooting#backend-health-status-unknown), [Firewall and Application Gateway](https://learn.microsoft.com/en-us/azure/architecture/example-scenario/gateway/firewall-application-gateway)), and also warns that UDRs on this subnet can turn backend health to *Unknown*: check it after associating the table.

> **Inbound path**: Internet → Application Gateway public frontend (WAF) → web tier in the same spoke (VNet system route, the spoke's own prefix is more specific than any UDR) → reply back through the gateway. Nothing on this path crosses the hub, which is why CAF keeps L7 inbound out of the hub (Section 5). A backend in another spoke is reached through the East-West inspector like any lateral flow.

---

## 8. BGP Propagation Guardrails

| Subnet / Route Table | BGP Propagation | Reason |
|----------------------|-----------------|--------|
| GatewaySubnet / RT-GatewaySubnet | Enabled (Required) | Must remain enabled for gateway functionality; disabling breaks the gateway. UDR used for spoke/platform routes only (no 0.0.0.0/0). |
| RouteServerSubnet | N/A (Azure-managed) | Cannot modify; no UDR or NSG supported |
| AzureBastionSubnet | N/A | UDR not supported on this subnet |
| RT-NS-External | Disabled | NS NVA external NICs face Internet via Public IPs; do not originate or terminate on-prem traffic. |
| RT-NS-Internal | Disabled | Table is empty (or carries only the chain-cascade 0/0), kept to pin BGP off; NS NVA does not participate in on-prem flows. |
| RT-NS-Internal-i / RT-FW-Internal-i (chain segments, Section 19.5) | Disabled (last EW/single segment: Enabled) | Mid segments use explicit cascade routes only; the LAST East-West/single segment needs gateway routes for on-prem deliveries. |
| RT-EW-Forward / RT-FW-Forward (Section 19.5) | Disabled | Forward-steering only, explicit cascade routes. |
| RT-AzureFirewallSubnet (when chained mid-slot, Section 20) | Disabled | Explicit cascade routes to the next chain hop. |
| RT-EW-External | Disabled | Management/future expansion only; no data-plane traffic in current design. |
| RT-EW-Internal | Enabled | EW NVA internal NICs participate in bidirectional on-prem flows; BGP-learned routes provide return path to on-premises. The table carries no route (Section 7.5). |
| RT-Spoke-Workloads | Disabled | Force all traffic through NVA via explicit UDRs. |
| RT-Platform-Identity / -Management / -Security | Disabled | Force all platform VNet traffic through inspection via explicit UDRs (Section 7.6). |
| RT-NVA-Mgmt | Disabled | Management plane follows the same inspected paths as platform workloads (Section 7.7). |
| RT-Spoke-AppGateway (Online spokes) | Disabled | Keeps a BGP-learned default route away from Application Gateway v2, whose management plane needs direct Internet (Section 7.9). |

> **Reference**: [VPN Gateway - BGP route propagation must be enabled](https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-about-vpn-gateway-settings#gateway-subnet)

---

## 9. Network Security Groups (NSGs)

### 9.1 NSG-Bastion (Required for AzureBastionSubnet)

> **Critical**: Azure Bastion requires these exact NSG rules. Missing or incorrect rules will cause deployment failure or block connectivity. These rules are verified against Microsoft documentation.

#### Inbound Rules

| Priority | Name | Source | Source Port | Destination | Dest Port | Protocol | Action |
|----------|------|--------|-------------|-------------|-----------|----------|--------|
| 120 | AllowHttpsInbound | Internet | * | * | 443 | TCP | Allow |
| 130 | AllowGatewayManagerInbound | GatewayManager | * | * | 443 | TCP | Allow |
| 140 | AllowAzureLoadBalancerInbound | AzureLoadBalancer | * | * | 443 | TCP | Allow |
| 150 | AllowBastionHostCommunication | VirtualNetwork | * | VirtualNetwork | 8080,5701 | **Any** | Allow |
| 4096 | DenyAllInbound | Any | * | Any | * | Any | Deny |

#### Outbound Rules

| Priority | Name | Source | Source Port | Destination | Dest Port | Protocol | Action |
|----------|------|--------|-------------|-------------|-----------|----------|--------|
| 100 | AllowSshRdpOutbound | * | * | VirtualNetwork | 22,3389 | **Any** | Allow |
| 110 | AllowAzureCloudOutbound | * | * | AzureCloud | 443 | TCP | Allow |
| 120 | AllowBastionCommunication | VirtualNetwork | * | VirtualNetwork | 8080,5701 | **Any** | Allow |
| 130 | AllowHttpOutbound | * | * | Internet | 80 | **Any** | Allow |
| 4096 | DenyAllOutbound | Any | * | Any | * | Any | Deny |

> **Reference**: [Configure NSG rules for Azure Bastion](https://learn.microsoft.com/en-us/azure/bastion/bastion-nsg) (re-verified 2026-06-11)

**Validation Notes:**
- **Documented conflict in the MS reference and how it is resolved**: the current `bastion-nsg` page contains a normative summary table ("The following table summarizes all required NSG rules") that specifies protocol **`*` (Any)** for exactly four rules, `AllowBastionHostCommunication`, `AllowSshRdpOutbound`, `AllowBastionCommunication`, `AllowHttpOutbound`, while the PowerShell sample on the *same page* still uses `Tcp` for all 8. Per our tiebreaker policy (normative requirements statement over how-to sample artifact), this design follows the **summary table**: 4 rules `Any`, 4 rules `Tcp`. Restricting these 4 rules to TCP-only is functionally narrower than Microsoft's stated requirement (e.g., it would block any UDP transport on the 22/3389 egress path), do not tighten them without lab validation against your Bastion SKU.
- Port 8080 and 5701 are required for Bastion host-to-host communication (data plane)
- Port 443 inbound from GatewayManager is required for control plane
- Port 443 inbound from AzureLoadBalancer is required for health probes
- Port 80 outbound to Internet is required for session validation, **Bastion Shareable Link**, and certificate validation (per current doc, no SKU qualifier; applies whenever an NSG is attached)
- Custom ports (if using Standard/Premium SKU) require the outbound 22/3389 rule to target the **VirtualNetwork** tag rather than specific subnets
- **Target VM subnets need their own rule**: per the same doc, every subnet that hosts Bastion-managed VMs must allow inbound 22/3389 (or custom ports) **from `AzureBastionSubnet` (`10.0.1.0/26`)**. Because the spoke/shared-services NSGs in this design end with a custom `DenyAllInbound` at 4096, the default `AllowVnetInBound` never fires, the explicit rule is mandatory (see Sections 9.6-9.9, rule 140).

### 9.2 NSG-NS-External

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowHTTPS-Inbound | Inbound | Internet | Any | 443 | TCP | Allow |
| 110 | AllowHTTP-Inbound | Inbound | Internet | Any | 80 | TCP | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **Closed unless a group takes inbound**: rules 100 to 150 exist only while the tier has an inbound path, which brings `ELB-NS-Inbound` (Section 5). Keep only the ports the NVAs actually terminate, one per load-balancing rule; HTTP(S) applications belong behind the Application Gateway of an Online spoke. With every group outbound only, the NSG holds `DenyAllInbound` alone: replies to outbound flows return on flow state.

> **Destination open**: a public load balancer delivers a packet addressed to the NIC, or, with Floating IP on the rule, to the public frontend address. Several vendor templates turn Floating IP on (Section 6.8), and a rule whose destination is the subnet would then match nothing. The source stays `Internet` and the port stays the published one. Until revision 6.4 the destination was the subnet.

> **No on-prem inbound rule**: per the traffic flow in Section 13.3, on-premises traffic arrives at the GatewaySubnet and is routed via `RT-GatewaySubnet` directly to `ILB-EW-Inspection`, it never reaches `Subnet-NS-External`. An `AllowVPN-Inbound` rule sourced from on-prem here would be dead weight and would create a misleading impression that on-prem traffic could enter via this path.

### 9.3 NSG-NS-Internal

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowFromSpokes | Inbound | `10.4.0.0/14` | Any | Any | Any | Allow |
| 110 | AllowFromSharedServices | Inbound | Platform VNets (`10.1.0.0/24`, `10.1.2.0/23`) | Any | Any | Any | Allow |
| 115 | AllowFromChainSegments *(chained tiers only)* | Inbound | all NS internal subnets (`10.0.3.0/24`, `10.0.8.0/24`, …) | Any | Any | Any | Allow |
| 120 | AllowFromEW | Inbound | `10.0.4.0/23` (+ EW chain/forward subnets when chained) | Any | Any | Any | Allow |
| 130 | AllowFromNvaMgmt *(not with out-of-band management)* | Inbound | `10.0.7.0/24` (+ `10.0.6.0/24` with a subnet per tier) | Any | Any | Any | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **Source scoped, destination open**: a packet routed to an NVA keeps its own destination, the Internet for outbound traffic and a workload on the inbound path (Section 6.4). A rule whose destination is the NVA subnet would match only traffic addressed to the appliance, and `DenyAllInbound` would drop everything in transit. Each rule therefore names who may send into the tier and leaves the destination to the appliance's own policy. `AllowFromNvaMgmt` admits the licensing and update traffic that `RT-NVA-Mgmt` sends here (Section 7.7). The single tier's `NSG-FW-Internal` is also the lateral inspector: it adds `AllowFromPlatform` (the hub block) and `AllowFromOnPrem`.

> **Chained tiers**: the NSG applies to **every** NS internal subnet (base + Section 19 chain segments). `AllowFromChainSegments` legalises the fabric-routed hop-to-hop forward legs (each hop is a NEW inbound flow at the next segment; returns ride NSG flow state and need no rule). Without it the custom `DenyAllInbound 4096` blocks chained traffic.

### 9.4 NSG-EW-External

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowFromSpokes | Inbound | `10.4.0.0/14` | Subnet-EW-External | Any | Any | Allow |
| 110 | AllowFromSharedServices | Inbound | Platform VNets (`10.1.0.0/24`, `10.1.2.0/23`) | Subnet-EW-External | Any | Any | Allow |
| 120 | AllowFromNS | Inbound | `10.0.2.0/23` | Subnet-EW-External | Any | Any | Allow |
| 130 | AllowFromPlatform | Inbound | `10.0.0.0/16` | Subnet-EW-External | Any | Any | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

### 9.5 NSG-EW-Internal

Applies to **all** East-West internal subnets: `Subnet-EW-Internal` (+ `Subnet-EW-Internal-i` chain segments and `Subnet-EW-Forward` when chained, Section 19).

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowFromEWExternal | Inbound | Subnet-EW-External | EW internal subnet(s) | Any | Any | Allow |
| 110 | AllowFromSpokes | Inbound | `10.4.0.0/14` | Any | Any | Any | Allow |
| 115 | AllowFromChainSegments *(chained tiers only)* | Inbound | all EW internal + forward subnets | Any | Any | Any | Allow |
| 120 | AllowFromSharedServices | Inbound | Platform VNets (`10.1.0.0/24`, `10.1.2.0/23`) | Any | Any | Any | Allow |
| 125 | AllowFromAzureFirewall *(when chained into E-W, Section 20)* | Inbound | `10.0.0.128/26` | Any | Any | Any | Allow |
| 130 | AllowFromPlatform | Inbound | `10.0.0.0/16` | Any | Any | Any | Allow |
| 135 | AllowFromOnPrem | Inbound | `<on-prem-supernet>` | Any | Any | Any | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **Source scoped, destination open**: traffic routed to the inspector is addressed to another VNet or to on-premises, never to this subnet (Section 6.4), so rules 110 to 135 leave the destination open. Rule 100 is the one exception: it covers traffic between the appliance's own two arms. **Rule 135** admits sessions that start on-premises: they arrive from the gateway with their on-premises address (`RT-GatewaySubnet`, Section 7.0). Without it every such session is dropped here, while sessions started in Azure still work because their replies ride flow state.

> **Note**: NSG-EW-Internal allows traffic from spokes and platform because `ILB-EW-Inspection` (`10.0.5.100`) is the entry point for all East-West inspection. Rule 115 is technically shadowed by rule 130 here, it is kept narrow and explicit for auditability of the chain legs.

### 9.6 NSG-DomainControllers and NSG-Monitoring

One NSG per VNet: an NSG belongs to one subscription, and the domain controllers (Identity) and the monitoring collectors (Management) live in different platform subscriptions. Up to revision 6.4 one `NSG-SharedServices` was drawn across both.

**NSG-DomainControllers** (`Subnet-DomainControllers`, Identity VNet)

#### Inbound Rules

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowAD-TCP | Inbound | `10.0.0.0/12`, `<on-prem-supernet>` | Subnet-DomainControllers | 53,88,135,389,445,464,636,3268,3269,49152-65535 | TCP | Allow |
| 105 | AllowAD-UDP | Inbound | `10.0.0.0/12`, `<on-prem-supernet>` | Subnet-DomainControllers | 53,88,123,389,464 | UDP | Allow |
| 140 | AllowBastionInbound | Inbound | `10.0.1.0/26` | Any | 22,3389 | TCP | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

**NSG-Monitoring** (`Subnet-Monitoring`, Management VNet)

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowMonitoring | Inbound | `10.0.0.0/12` | Subnet-Monitoring | 443 | TCP | Allow |
| 140 | AllowBastionInbound | Inbound | `10.0.1.0/26` | Any | 22,3389 | TCP | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **AD port set and sources**: a minimal rule (e.g., `389,636,88,445` TCP only) would **break Active Directory**: Kerberos (88) and DNS (53) also require UDP, domain join/replication require RPC Endpoint Mapper (135/TCP) plus the dynamic RPC range (49152–65535/TCP), Kerberos password change uses 464 (TCP+UDP), Global Catalog uses 3268/3269, and W32Time uses 123/UDP. The source includes `<on-prem-supernet>`, without it, on-prem DC replication and on-prem client logons against Azure DCs are denied by rule 4096 (on-prem is not inside `10.0.0.0/12`). Port list per [How to configure a firewall for Active Directory domains and trusts](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/config-firewall-for-ad-domains-and-trusts). Restrict the dynamic RPC range further only if your DCs pin a static RPC port.

> **Bastion ingress (rule 140)**: required by the Bastion NSG doc on every target-VM subnet; the custom `DenyAllInbound` (4096) otherwise blocks Bastion sessions to DCs/monitoring/jump VMs because the default `AllowVnetInBound` (65000) is never reached.

> **Key Vault endpoints**: the platform's Key Vault private endpoints live in `Subnet-PrivateEndpoints-Platform` and are governed by `NSG-PrivateEndpoints-Platform` (Section 11.3), like every other platform private endpoint. Up to revision 6.1 they had a subnet, and rule 115 here, of their own.

#### Outbound Rules

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| *(none)* | - | Outbound | - | - | - | - | - |

> **No outbound rules**: egress from these subnets is governed at the inspector, through the `0.0.0.0/0` route of the platform route tables (Section 7.6). Outbound *allow* rules without an outbound *deny* change nothing (the platform default already allows), and they read as if they restricted something. Revisions up to 5.4 listed two such rules; they are removed. Add outbound rules only together with an explicit `DenyAllOutbound` and the complete dependency list (AD replication, DNS, time, updates, monitoring).

> **Jump servers and NVA management behind a chained lateral tier**: a lone East-West group keeps the client's address toward platform and hub subnets, so `NSG-JumpServers` admits on-premises (`AllowAdminFromOnPrem`) and `NSG-NVA-Mgmt` admits the jump subnet and on-premises. A chained tier source-NATs at every hop (Section 19.1): both NSGs then admit the last hop's range instead (`AllowAdminViaInspection`), and the inspectors decide who may pass.

> **Note**: DNS rules removed from these NSGs. The DNS resolver subnets carry no NSG in this design (Section 3.2.1), and name resolution needs no rule here.

### 9.7 NSG-Spoke-Web (Example)

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowHTTPS | Inbound | inspector ranges: `10.0.5.0/24` (EW SNAT), `10.0.3.0/24` (NS), plus chain segments | ASG-WebServers | 443 | TCP | Allow |
| 110 | AllowHTTP | Inbound | same as rule 100 | ASG-WebServers | 80 | TCP | Allow |
| 115 | AllowFromOwnSpoke | Inbound | `<own spoke VNet CIDR>` | ASG-WebServers | 80,443 | TCP | Allow |
| 120 | AllowFromAppTier | Inbound | ASG-AppServers | ASG-WebServers | 8080 | TCP | Allow |
| 140 | AllowBastionInbound | Inbound | `10.0.1.0/26` | Any | 22,3389 | TCP | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **The source is not `Any`**: by the time traffic reaches a spoke NIC it has been translated by an inspector. Calls from other spokes and from on-premises arrive post-SNAT from the East-West tier (Section 6.5), published Internet traffic from the North-South tier. Only those ranges and the spoke's own range (intra-spoke clients ride the VNet system route untranslated) are admitted. **Azure Firewall is the exception**: its network rules keep the client's own address (no SNAT toward private ranges by default, Section 6.5), while application rules, DNAT publishing and always-SNAT present `AzureFirewallSubnet`. The source is then the Azure supernet plus the on-prem prefixes (rule 115 is not needed), to be narrowed to `AzureFirewallSubnet` once the Firewall Policy forces SNAT. With no central inspection nothing is translated and the source is the `VirtualNetwork` service tag.

> **Online spokes** use `NSG-Spoke-Web-Online` instead: one rule, `AllowFromAppGateway`, source = that spoke's Application Gateway subnet, ports 80,443. An Online workload is published only through its own gateway (Section 9.10).

### 9.8 NSG-Spoke-App (Example)

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowFromWebTier | Inbound | ASG-WebServers | ASG-AppServers | 8080,8443 | TCP | Allow |
| 140 | AllowBastionInbound | Inbound | `10.0.1.0/26` | Any | 22,3389 | TCP | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **No data-tier inbound rule**: NSGs are **stateful**: returns of app→data SQL sessions need no inbound rule, and no documented flow has the data tier *initiating* 1433 connections to the app tier. Dead allow rules widen the audit surface.

### 9.9 NSG-Spoke-Data (Example)

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowSQL | Inbound | ASG-AppServers | ASG-DataServers | 1433 | TCP | Allow |
| 110 | AllowBackupAgent *(backup servers only)* | Inbound | `10.1.3.96/27` | ASG-DataServers | 135,445,5718,5719,49152-65535 | TCP | Allow |
| 140 | AllowBastionInbound | Inbound | `10.0.1.0/26` | Any | 22,3389 | TCP | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **Rule 110 exists only with backup servers** (`Subnet-BackupServers`, off by default): these are the ports on which the DPM / MABS protection agent is reached ([firewall settings](https://learn.microsoft.com/system-center/dpm/configure-firewall-settings-for-dpm)). Azure Backup of VMs, and of SQL Server in VMs, needs no inbound rule.

> **Bastion ingress (rule 140 in Sections 9.7-9.9)**: the [Bastion NSG documentation](https://learn.microsoft.com/en-us/azure/bastion/bastion-nsg) requires every target-VM subnet to permit inbound 22/3389 from `AzureBastionSubnet` (`10.0.1.0/26`). With the custom `DenyAllInbound` at 4096, the platform default `AllowVnetInBound` (65000) is never evaluated, so without this rule all Bastion sessions into spokes are blocked. Scope the destination to the relevant ASGs if you want tier-level precision.

### 9.10 NSG-Spoke-AppGateway (Application Gateway subnet of Online spokes)

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowClients | Inbound | Internet | `<own Application Gateway subnet>` | 80,443 | TCP | Allow |
| 110 | AllowGatewayManager | Inbound | GatewayManager | Any | 65200-65535 | TCP | Allow |
| 150 | AllowAzureLoadBalancer | Inbound | AzureLoadBalancer | Any | Any | Any | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **Required by Application Gateway v2** ([infrastructure configuration](https://learn.microsoft.com/en-us/azure/application-gateway/configuration-infrastructure#network-security-groups)): the listener ports from the expected clients, `GatewayManager` on `65200-65535` for backend-health reporting, and the `AzureLoadBalancer` probes. Everything else inbound may be denied.

> **Never deny outbound to the Internet here**: the default outbound allow must stay, so this NSG has no outbound rules. When Azure Front Door is the only entry point, narrow rule 100 to the `AzureFrontDoor.Backend` service tag. A private frontend for internal clients needs one more rule on the listener ports, sourced as in Section 9.7.

---

## 10. Application Security Groups (ASGs)

### 10.1 Recommended ASG Structure

| ASG Name | Purpose | Example Members |
|----------|---------|-----------------|
| ASG-WebServers | Web tier VMs | IIS, Nginx, Apache servers |
| ASG-AppServers | Application tier VMs | API servers, middleware |
| ASG-DataServers | Database tier VMs | SQL Server, PostgreSQL |
| ASG-JumpServers | Administrative access | Bastion hosts, jump boxes |
| ASG-DomainControllers | AD infrastructure | Domain controllers |

### 10.2 ASG Benefits

- **Dynamic membership**: VMs automatically inherit rules when added to ASG
- **Simplified rules**: Reference ASG instead of IP addresses
- **Reduced rule count**: Single rule covers multiple VMs
- **Self-referencing**: Allow intra-tier communication easily

### 10.3 ASG Constraints

- ASGs must be in the same region as the NIC
- Cannot mix ASGs from different VNets in a single rule
- Maximum 3,000 ASGs per subscription

---

## 11. Private Endpoint Subnet Design

### 11.1 Platform Private Endpoint Subnet (`10.1.2.0/25`, `vnet-management`)

| Service | Example Endpoints |
|---------|-------------------|
| Key Vault | `kv-hub-001.privatelink.vaultcore.azure.net` |
| Storage | `sthub001.privatelink.blob.core.windows.net` |
| SQL | `sql-hub-001.privatelink.database.windows.net` |

### 11.2 Spoke Private Endpoint Subnet (per spoke)

- Allocate `/26` minimum per spoke for Private Endpoints
- Use dedicated NSG (`NSG-Spoke-PE`) with restrictive rules
- Set `privateEndpointNetworkPolicies` = **Enabled** on subnet to enforce NSG rules on Private Endpoint traffic

> **Important**: To apply NSG rules to Private Endpoint traffic, you must set `privateEndpointNetworkPolicies` to **Enabled**. If set to **Disabled**, NSG rules will **not** be enforced on Private Endpoint traffic.

### 11.3 Private Endpoint NSG Rules

Three NSGs carry these rules, one per VNet: `NSG-PrivateEndpoints-Platform` (Management VNet), `NSG-PrivateEndpoints-Security` (Security VNet) and `NSG-Spoke-PE`, the template instantiated per spoke as `nsg-pe-<spoke>-<env>-<region>`.

| Priority | Name | Direction | Source | Destination | Port | Protocol | Action |
|----------|------|-----------|--------|-------------|------|----------|--------|
| 100 | AllowFromEW-SNAT | Inbound | EW post-SNAT range, the **last** chain segment's internal subnet (`10.0.5.0/24` single-group) | Subnet-PE | 443 | TCP | Allow |
| 105 | AllowFromOwnSpoke *(spoke instantiations only)* | Inbound | `<own spoke VNet CIDR>` | Subnet-PE | 443 | TCP | Allow |
| 110 | AllowFromSharedServices *(platform instantiations; on a spoke only when there is no inspector)* | Inbound | Platform VNets (`10.1.0.0/24`, `10.1.2.0/23`) | Subnet-PE | 443 | TCP | Allow |
| 120 | AllowFromOnPrem *(only when there is no inspector)* | Inbound | `<on-prem-supernet>` | Subnet-PE | 443 | TCP | Allow |
| 4096 | DenyAllInbound | Inbound | Any | Any | Any | Any | Deny |

> **Own-spoke access (rule 105)**: intra-spoke traffic to the spoke's own private endpoints rides the VNet system route (the spoke's own prefix is always more specific than any UDR) and arrives **un-SNAT'd** with a spoke-local source, so rule 105 is required or the spoke's PEs are unreachable from their primary consumers. Each per-spoke NSG instantiation substitutes its own VNet CIDR; the **platform** PE subnet omits rule 105. Until revision 6.4 the rule carried priority 90, below the 100 Azure accepts as the lowest. Extend ports beyond 443 per service (e.g., 1433 for SQL private endpoints).

> **Post-SNAT source**: Rule 100 matches `10.0.5.0/24` (EW NVA internal NIC range), not the pre-SNAT workload range `10.4.0.0/14`. Azure NSGs evaluate the **post-SNAT source IP** at the destination NIC. Because the EW NVA SNATs spoke→PE traffic to its internal NIC IP (`10.0.5.x` per Section 6.5), a rule matching `10.4.0.0/14` would never fire for that path, the default `AllowVnetInBound` (priority 65000, source `VirtualNetwork`) would silently cover it, defeating the tight scoping this rule provides.

> **Platform path**: Rule 110 admits the platform VNets. Clients in the same VNet as the private endpoint (for example monitoring → a platform PE) use the VNet system route and are **not** SNAT'd, so rule 100 would never match them.

> **On-prem path**: on-premises clients reach private endpoints through the East-West inspector (`RT-GatewaySubnet` steers the platform VNet's exact prefix), which SNATs toward PE subnets, so they arrive through rule 100. Rule 120 is emitted only for a design without central inspection, where on-premises reaches the endpoint directly over the gateway.

> **Azure Firewall**: with Azure Firewall as the inspector, rule 100 names `AzureFirewallSubnet`. It matches only when the firewall source-NATs toward the endpoint: through an application rule, or with SNAT forced for the private-endpoint subnets. On a network rule Azure Firewall keeps the client's address, the rule does not match, and the endpoint's reply bypasses the firewall (Section 6.5). A firewall that closes the East-West or the single-tier chain always source-NATs, so rule 100 names `AzureFirewallSubnet` there as well (Section 20).

> **Direct Internet-initiated PE traffic**: Not permitted in this design, Private Endpoints are only reachable from within the VNet fabric or from on-prem via the Gateway.

### 11.4 DNS Configuration

- Use Azure Private DNS Zones for every Private Endpoint service in use
- Link every zone to the **Hub VNet** (where the DNS Private Resolver lives)
- Spokes do **not** link to Private DNS zones directly; they resolve through the Private Resolver's inbound endpoint (`10.0.1.68`) for simplicity and centralised control
- For on-premises resolution of Private Endpoints, configure on-prem DNS conditional forwarders to point to the inbound endpoint (`10.0.1.68`) for each `privatelink.*` zone
- The DNS forwarding ruleset on the outbound endpoint (`10.0.1.84`) forwards queries for on-prem domains out to on-prem DNS servers

> **Important**: `privateEndpointNetworkPolicies` on the PE subnet must be set to `Enabled` (applies both NSG and UDR) or to the more granular `NetworkSecurityGroupEnabled` (NSG only). Possible values per ARM/portal are `Disabled`, `NetworkSecurityGroupEnabled`, `RouteTableEnabled`, or `Enabled`. This design uses `Enabled` because both NSG (Section 11.3) and UDR (`RT-Spoke-Workloads`) enforcement are desired on PE traffic.

### 11.5 Private DNS Zone Linkage

Every Private Endpoint **must** have its corresponding `privatelink.*` zone linked to a VNet where the client can resolve it, otherwise the PE silently resolves to the service's **public** IP, defeating the private-link model.

#### 11.5.1 Required Zones by Service

| Service | Required `privatelink.*` Zone | Notes |
|---|---|---|
| Key Vault | `privatelink.vaultcore.azure.net` | - |
| Storage, blob | `privatelink.blob.core.windows.net` | One zone per sub-resource type if used |
| Storage, file | `privatelink.file.core.windows.net` | |
| Storage, queue | `privatelink.queue.core.windows.net` | |
| Storage, table | `privatelink.table.core.windows.net` | |
| Storage, DFS (Data Lake Gen2) | `privatelink.dfs.core.windows.net` | |
| Azure SQL Database / Managed Instance | `privatelink.database.windows.net` | |
| Cosmos DB (SQL API) | `privatelink.documents.azure.com` | Other APIs have their own zones |
| Azure Monitor / Log Analytics | `privatelink.monitor.azure.com`, `privatelink.oms.opinsights.azure.com`, `privatelink.ods.opinsights.azure.com`, `privatelink.agentsvc.azure-automation.net`, `privatelink.blob.core.windows.net` | Monitor requires the full AMPLS zone set |
| AKS private cluster | `privatelink.<region>.azmk8s.io` | Region-specific |
| App Service / Function Apps | `privatelink.azurewebsites.net`, `scm.privatelink.azurewebsites.net` | Both zones required |
| Azure Container Registry | `privatelink.azurecr.io` | |

> **Always check**: [Azure services DNS zone configuration](https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-dns) for the full, current list of zones per service. New services ship zones periodically.

#### 11.5.2 VNet Link Topology (This Design)

| Zone | Hub VNet linked? | Spoke VNets linked? | On-prem resolution |
|---|---|---|---|
| All `privatelink.*` zones | **Yes** | No, spokes resolve via `10.0.1.68` | on-prem conditional forwarder → `10.0.1.68` |

**Rationale**: centralising every zone on the Hub VNet means (a) no per-spoke zone-link sprawl, (b) new PE zones are onboarded in one place, (c) on-prem and Azure share the same resolution path through the inbound endpoint. Spoke VNets use `10.0.1.68` as their configured DNS server.

#### 11.5.3 Required On-Premises Configuration

For every `privatelink.*` zone in Section 11.5.1, on-prem DNS servers must have a conditional forwarder:

| Zone | Forward to |
|---|---|
| `privatelink.vaultcore.azure.net` | `10.0.1.68` |
| `privatelink.blob.core.windows.net` | `10.0.1.68` |
| `privatelink.database.windows.net` | `10.0.1.68` |
| *(every other zone in use)* | `10.0.1.68` |

> **Reference**: [Private Endpoint DNS integration overview](https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-dns) and [DNS Private Resolver hybrid resolution](https://learn.microsoft.com/en-us/azure/dns/private-resolver-hybrid-dns).

> **Anti-pattern**: Linking `privatelink.*` zones to the on-prem DNS system directly instead of forwarding to the inbound endpoint. This duplicates records and creates split-brain resolution risk.

---

> **Sections 12 and 13** (platform subnet hardening, default outbound access, the Azure Policy guardrail catalog, and the traffic-flow diagrams) are in **[IP Plan: rationale & governance](azure-landing-zone-ip-plan-rationale.md)**.

---

## 14. Visual Hierarchy

```
10.0.0.0/12 (Master Block, two regional /13s)
├── 10.0.0.0/13 (REGION 1)
│   ├── 10.0.0.0/16 (Platform LZ: hub plan block, the Hub VNet declares ONLY the /19)
│   │   ├── 10.0.0.0/19 (Connectivity Hub)              [Hub VNet prefix]
│   │   │   ├── 10.0.0.0/26 (GatewaySubnet)
│   │   │   ├── 10.0.0.64/26 (RouteServerSubnet)
│   │   │   ├── 10.0.0.128/26 (AzureFirewallSubnet)
│   │   │   ├── 10.0.0.192/26 (AzureFirewallManagementSubnet)
│   │   │   ├── 10.0.1.0/26 (AzureBastionSubnet)
│   │   │   ├── 10.0.1.64/28 (Subnet-DNS-Inbound) [Delegated, no route table]
│   │   │   ├── 10.0.1.80/28 (Subnet-DNS-Outbound) [Delegated, no route table]
│   │   │   ├── 10.0.2.0/24 (Subnet-NS-External)
│   │   │   ├── 10.0.3.0/24 (Subnet-NS-Internal)
│   │   │   ├── 10.0.4.0/24 (Subnet-EW-External)
│   │   │   ├── 10.0.5.0/24 (Subnet-EW-Internal) ← ILB-EW-Inspection VIP here
│   │   │   ├── 10.0.6.0/24 (Subnet-Reserved-Hub) [Reserved]
│   │   │   └── 10.0.7.0/24 (Subnet-NVA-Management)
│   │   └── 10.0.32.0–10.0.255.255 (plan-reserved, NOT VNet-assigned, Section 3.0)
│   ├── 10.1.0.0/16 (Platform VNets, each optional, each peered to the hub, Section 3.3)
│   │   ├── 10.1.0.0/24 (vnet-identity)                 [Identity subscription]
│   │   │   └── 10.1.0.0/26 (Subnet-DomainControllers)
│   │   ├── 10.1.2.0/23 (vnet-management)               [Management subscription]
│   │   │   ├── 10.1.2.0/25 (Subnet-PrivateEndpoints-Platform)
│   │   │   ├── 10.1.2.128/26 (Subnet-Monitoring)
│   │   │   ├── 10.1.2.192/26 (Subnet-Reserved-Management)
│   │   │   ├── 10.1.3.0/26 (Subnet-JumpServers)
│   │   │   ├── 10.1.3.64/27 (Subnet-AutomationWorkers)
│   │   │   └── 10.1.3.96/27 (Subnet-BackupServers, optional)
│   │   └── 10.1.4.0/24 (vnet-security)                 [Security subscription]
│   │       ├── 10.1.4.0/26 (Subnet-SecurityTools)
│   │       └── 10.1.4.64/26 (Subnet-PrivateEndpoints-Security)
│   ├── 10.2.0.0/15 (Platform growth, reserved, Section 2)
│   └── 10.4.0.0/14 (Application Landing Zones)
│       ├── 10.4.0.0/15 (Medium/Large pool: Medium /22 bottom-up, Large /20 top-down, Section 4.1.1)
│       ├── 10.6.0.0/16 (Small pool, /24)
│       └── 10.7.0.0/16 (Small overflow pool, /24)
└── 10.8.0.0/13 (REGION 2, reserved, identical internal template, Section 2.1)
```

---

## 15. Capacity Summary

### 15.1 Master Block (`10.0.0.0/12` = 1,048,576 addresses): two regional /13s

| Block | Addresses | Share of /12 |
|-------|-----------|--------------|
| **Region 1** (`10.0.0.0/13`) | 524,288 | 50% |
| ├─ Platform LZ (`10.0.0.0/16`) | 65,536 | 6.25% |
| ├─ Reserved, platform growth (`10.1.0.0/16` + `10.2.0.0/15`) | 196,608 | 18.75% |
| └─ Application LZs (`10.4.0.0/14`) | 262,144 | 25% |
| **Region 2, reserved** (`10.8.0.0/13`, identical template) | 524,288 | 50% |

### 15.2 Region 1 Platform LZ (`10.0.0.0/16` = 65,536 addresses)

| Measure | Addresses | Utilization |
|---------|-----------|-------------|
| **Declared on the Hub VNet** (one /19 prefix, Section 3.0) | 8,192 | 12.5% of the /16 plan block; the rest stays plan-reserved |
| Actually subnetted today (sum of all defined subnets, Section 3) | 3,936 | 6.0% of the /16 / 16.0% of the VNet |
| Plan-reserved, **not VNet-assigned** (`10.0.96.0`–`10.0.255.255`) | 40,960 | 62.5%, added to the VNet as future /19 prefixes (+ peering resync, Section 2.2) or used for separate platform VNets |

> **Note**: the 24,576 figure is the VNet's declared address space. It avoids the idle `/16` CAF warns about, but about five sixths of the declared space is still unsubnetted: that is deviation D-3 (Section 1.2.4), accepted for stable anchors, with the option to declare each section tighter.

### 15.3 Application LZ Spoke Capacity (with Section 4.1.1 T-shirt mixing)

| Resource | Capacity |
|----------|----------|
| Medium `/22` spokes (pure) | 128 max |
| Large `/20` spokes (pure) | 32 max |
| Medium + Large mixed | each Large consumes 4 Medium slots (e.g., 8 Large + 96 Medium) |
| Small `/24` spokes, first pool (`10.6.0.0/16`) | 256 max |
| Small `/24` spokes, overflow pool (`10.7.0.0/16`) | 256 max |

### 15.4 Platform Scale Guardrails (CAF): address space is *not* the binding constraint

Per the CAF [traditional-topology](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology) limits warning, two platform ceilings bind before the address plan does:

| Limit | Value | This design's consumption | Headroom verdict |
|---|---|---|---|
| **VNet peerings per VNet** (the Hub) | 500 | 1 per spoke (+1 if a Region-2 hub peers in) | **Binding constraint**: max ~499 concurrent spokes per regional hub, *below* the address plan's 640-spoke theoretical max. Track in IPAM; at ~400 spokes plan either a second hub VNet (from platform-growth space) or the Section 1.2.1 Virtual WAN re-evaluation. |
| **ER private-peering prefixes advertised Azure → on-prem** | 1,000 | 1 hub prefix (Section 3.0) + 1 per platform VNet (up to 3) + 1 per spoke (every spoke is single-prefix by design) | 1 + 3 + 496 = **500 ≤ 1,000**. By default each VNet advertises its own space, so **keep spokes single-prefix** (policy-level rule, enforced by G-1/Section 4.4 vending). Where many hubs share the same ExpressRoute circuits (Section 2.1) or the count climbs, set the gateway's **Advertised Gateway Prefixes** (`summarizedGatewayPrefixes`) so the VPN/ER gateway advertises a *summary* of the hub address space + covered spoke prefixes instead of every individual prefix, the sanctioned lever to stay under the 1,000-prefix limit without renumbering ([advertised gateway prefixes](https://learn.microsoft.com/en-us/azure/virtual-network/advertised-gateway-prefixes-overview)). |

| **UDRs per route table** | 400 default / **1,000 AVNM-managed** | per-spoke exact routes: 1 route per spoke in each hub-side steering table | At > 400 spokes the hub-side tables must be AVNM-managed ([UDR management](https://learn.microsoft.com/azure/virtual-network-manager/concept-user-defined-route), Microsoft names this exact hub-and-spoke-per-spoke-firewall-routes scenario); the ≈ 499-spoke ceiling stands only with AVNM. |

> **Design rule derived**: the practical Region-1 ceiling is **≈ 499 spokes**, not 640. The Section 4 pools deliberately over-provision address space relative to this ceiling, that is correct CAF behaviour (address space is cheap to reserve, impossible to retrofit), not waste.

> **Watch item, disable peering route propagation (preview)**: Azure is previewing a route-table setting that suppresses the system-generated peering routes on the associated subnets ([virtual network peering](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview)). Once generally available it could let hub-side tables use spoke summaries again instead of one exact route per spoke. It is **not** used in this design: re-evaluate the per-spoke route rule and this UDR budget when it reaches GA.

> **Note**: Section 24 lists the per-tier NVA-subnet capacity guardrails for NVA group chains (Section 19), the 96 static-NIC ceiling, the 155 chained-group VIP-ladder ceiling, and the exact 251-address-per-/24 check.

---

## 16. CIDR Quick Reference

| CIDR | Addresses | Typical Use |
|------|-----------|-------------|
| /28 | 16 (11 usable) | DNS Resolver endpoints |
| /26 | 64 (59 usable) | Gateway subnets, Bastion |
| /25 | 128 (123 usable) | Application tiers |
| /24 | 256 (251 usable) | Standard subnets |
| /22 | 1,024 (1,019 usable **only as one flat subnet**; templated spoke per Section 4.2 = 487 usable across its five subnets) | Standard spoke VNet |
| /19 | 8,192 | Hub sections |
| /16 | 65,536 | Platform Landing Zone |
| /14 | 262,144 | Application Landing Zones |
| /12 | 1,048,576 | Master allocation |

---

> **Sections 17 and 18** (implementation checklist and troubleshooting guide) are in **[IP Plan: runbook](azure-landing-zone-ip-plan-runbook.md)**.

---

## 19. NVA Group Chains

### 19.1 Model

Each inspection tier (North-South, East-West, or the single combined tier) holds an **ordered list of NVA groups**. A group is an independently deployed appliance cluster: a named set of 1–3 VM instances behind a Standard ILB, or a VMSS Flex scale set behind a Standard ILB.

| Property | Rule (fabric-routed cascade) |
|---|---|
| Order | Groups in the chain are **hops, in list order**. Hop 1 is where routed traffic enters. On the North-South tier the order is the **outbound** path: hop 1 on the workload side, the last hop on the Internet side. |
| Workload routing | **Every workload/gateway UDR references only hop 1.** Later hops are reached exclusively through the per-segment subnet route tables below. |
| Hop 1 | Keeps the anchor wherever it stands in the list: `ILB-NS-Outbound = <NS-internal>.100`, `ILB-EW-Inspection = <EW-internal>.100`, `ILB-FW-Inspection` for the single tier. |
| Segment subnets | **Each chained group i ≥ 2 owns a dedicated /24 internal subnet** (`Subnet-<tier>-Internal-i`, allocated from `10.0.8.0/24` upward, Section 3.1) with its VIP at that subnet's `.100` (`ILB-<TIER>-Hop<i>`, or `ILB-<TIER>-<Name>` for a named group; with CAF names `lbi-<tier>-hop<i>-<region>`). A chained East-West/single tier adds **one** `Subnet-EW-Forward`/`Subnet-FW-Forward` hosting group 1's forward NICs, as soon as anything follows group 1: a second group, or a chained Azure Firewall. Proxy and inbound groups stay in hop 1's subnet; proxies take the VIP ladder (`.101+`), inbound groups need no VIP. |
| Forwarding contract | **Segment i → i+1 steering is a per-subnet UDR**, not appliance configuration: NS segments carry `0.0.0.0/0 → <next hop>`; EW/single segments carry the lateral prefix set (one exact route per spoke + Shared /19 + Management /19 + Hub-PE /24 + NVA-Mgmt /24 + on-prem) → `<next hop>` (Section 19.5). The **last** group egresses normally (NS: external NICs → Internet; EW: Virtual Network to destination, BGP on for on-prem). **Why**: Azure forwards on the destination IP against the subnet's effective routes, a guest-OS next hop pointing at a VIP in the *same* subnet is **not honored** ([route selection](https://learn.microsoft.com/azure/virtual-network/virtual-networks-udr-overview#how-azure-selects-routes-for-traffic-routing)), and Microsoft's UDR guidance requires an NVA to sit in a **different subnet** than the resources routed through it. |
| Internet-facing NICs | On the North-South and single tiers a group has a NIC in the external subnet only if it talks to the Internet: the **last outbound hop** (egress), **inbound hop 1** (behind the public load balancer) and a proxy. Every other hop forwards from its internal NIC through its own subnet's route table, so it is single-arm and cannot reach the Internet past the hops after it. When an Azure Firewall holds the last chain slot, no NVA group egresses. |
| Symmetry | **Every group SNATs to the NIC it forwards from.** Each chain segment then satisfies the Section 6.7 invariant independently (both directions of each segment traverse the same ILB/instance), so returns retrace the chain hop-by-hop; a spoke reaches each NVA's SNAT address over the peering system route, because no spoke route covers the hub (Section 7.1). A group that does not SNAT breaks its segment's state table, hard requirement, identical in spirit to Section 6.5. Destinations in platform VNets and in the hub therefore see the last hop's range as the source: in a chained lateral tier `NSG-JumpServers` and `NSG-NVA-Mgmt` admit that range instead of on-premises and the jump subnet (Section 9.6). |

### 19.2 Address law per segment subnet 

Usable host range of a /24: `.4 – .254` (Azure reserves `.0–.3` and `.255`; 251 usable, Section 16). The law applies **per subnet**:

| Range | Purpose | Capacity |
|---|---|---|
| `.4 – .99` | **Static NVA NICs** of the groups resident in that subnet (hop 1's subnet also hosts proxy and inbound groups) | **96 static NICs per subnet, hard limit** |
| `.100` | The resident chained group's **VIP** | 1 per segment subnet |
| `.101 – .254` | **VIP ladder for proxy groups** co-resident in hop 1's subnet | **154 proxy groups, hard limit** |
| remaining free addresses | **VMSS dynamic NICs** (Azure-assigned) | `251 − statics − VIPs` |

Capacity equations, checked exactly by the tool:

```
per segment subnet:  need = Σ static VM NICs + Σ ILB VIPs + Σ VMSS max instances ≤ 251
per segment subnet:  Σ static VM NICs ≤ 96   (beyond this, the group must be VMSS)
per tier:            chained groups ≤ free /24s in the Connectivity /19 (section-exhaustion check)
```

**Worked example (the Test scenario)**: NS = 4 chained groups × 2 VMs → `Subnet-NS-Internal` + `-2/-3/-4` (10.0.9–11), each at 3/251 (2 statics + 1 VIP). EW = 3 chained groups + `Subnet-EW-Forward` (10.0.12–14). Six chain subnets consume 6 of the ~23 spare /24s in the Connectivity /19.

**Cross-tier**: the shared constraint is `Subnet-NVA-Management` (/24): **all static instances across all tiers ≤ 251 management NICs**. VMSS management NICs are dynamic.

> **Deployment-order rule**: create the ILB frontends (VIPs) and static NICs **before** any VMSS scales out, so Azure's dynamic allocator can never grab a planned address.

### 19.3 When NOT to chain: Microsoft-aligned decision record

Per the [HA-NVA guide](https://learn.microsoft.com/azure/architecture/networking/guide/network-virtual-appliance-high-availability), the ILB-sandwich is Microsoft's reference for private inline NVAs, chains of 2–3 groups (e.g., vendor firewall → dedicated IDS/IPS → SSL inspector) are an accepted extension of it. **The tool emits a WARN whenever a tier's chain (including a chained Azure Firewall) exceeds 3 elements.** Beyond that, re-evaluate:

1. **Gateway Load Balancer** is Microsoft's purpose-built service for transparent NVA insertion on **public/North-South** paths (bump-in-the-wire, no UDR management). Prefer it over deep NS chains when the NVA vendor supports GWLB.
2. Every chain hop adds latency, an ILB, and an operational failure domain. If two groups run the **same** vendor/function, merge them into one group (scale instances instead).
3. **Azure Firewall + NVA** is already covered as a 2-element chain (Section 20), don't model the firewall as an NVA group.

### 19.4 Directions of a group: both, outbound, inbound, proxy

A North-South group has one of four directions. East-West groups are in the chain or outside it.

| Role | In the chain | Fronted by | Reached by |
|---|---|---|---|
| **Both** (default for a new North-South group) | Yes, as a hop | Internal load balancer, HA ports; the public one too when it is inbound hop 1 | Route tables in both directions: outbound from the hop before it, inbound from the inbound hop before it |
| **Outbound only** (the chain; default for East-West) | Yes, as a hop | Internal load balancer, HA ports | Route tables: hop 1 from workloads, each later hop from the hop before it |
| **Proxy** | No | Internal load balancer on the VIP ladder (`.101+`) | Its clients, directly: an **explicit forward proxy** that browsers or PAC files address on its port. It then egresses through the chain or its own public IP, per its configuration |
| **Inbound only** (North-South and single tier) | No, a hop of the inbound path | **Public** load balancer `ELB-NS-Inbound` as inbound hop 1, an internal one after that | The Internet on the published ports, or the inbound hop before it |

A proxy keeps its name, its instances or scale set and its capacity in hop 1's subnet, and **no UDR ever points at it**. A lone inbound-only group lives there too; in a longer inbound path each inbound-only group has its own subnet (Section 19.6). Rules: at least **one chained group per tier**; groups outside the chain do not shift Azure Firewall chain slots; capacity math counts them normally; East-West has no Internet side and therefore no inbound direction. Designs saved before revision 6.2 call a proxy group "standalone".

**Shared or separate inbound**: Microsoft's load-balancer pattern for NVAs puts a public load balancer (inbound) and an internal one (outbound, east-west) in front of the same appliances ([HA NVA guide](https://learn.microsoft.com/azure/architecture/networking/guide/network-virtual-appliance-high-availability)). That is the default here, and it suits a small estate. Firewall vendors describe the same choice at scale: one common set for every flow, or a set dedicated to inbound so that inbound load and exposure stay away from outbound and east-west traffic. Section 19.6 covers the paths in between, where some hops are shared and some are not.

### 19.5 Chain-segment route tables (normative)

For a tier with chained elements `E1 … En` (NVA groups and, optionally, one Azure Firewall slot, Section 20):

| Subnet | Route table | Routes | BGP |
|---|---|---|---|
| `Subnet-NS-Internal` (E1, North-South) | `RT-NS-Internal` | `0.0.0.0/0 → hop(E2)`, or **no routes** when n = 1 | Disabled |
| `Subnet-NS-Internal-i` (mid segments) | `RT-NS-Internal-i` | `0.0.0.0/0 → hop(E[i+1])` | Disabled |
| `Subnet-NS-Internal-n` (last) | `RT-NS-Internal-n` | *(empty, egress via external NICs)* | Disabled |
| `Subnet-EW-Internal` (E1 client side, East-West) | `RT-EW-Internal` | *(no routes: returns and deliveries use the peering system routes)* | Enabled |
| `Subnet-EW-Forward` (E1 forward side) | `RT-EW-Forward` | lateral set → `hop(E2)`: one exact route per spoke + Shared `/19` + Management `/19` + Hub-PE `/24` + NVA-Mgmt `/24` + on-prem | Disabled |
| `Subnet-EW-Internal-i` (mid segments) | `RT-EW-Internal-i` | lateral set → `hop(E[i+1])` | Disabled |
| `Subnet-EW-Internal-n` (last) | `RT-EW-Internal-n` | *(no routes)*, delivers over the peering system routes | Enabled |
| `AzureFirewallSubnet` (firewall slot, non-last) | `RT-AzureFirewallSubnet` | NS chain: `0.0.0.0/0 → hop(next)`; EW/single chain: lateral set (+ `0.0.0.0/0` on the single tier) → `hop(next)` | Disabled |
| `Subnet-NS-Inbound-n` (inbound-only group) | `RT-NS-Inbound-n` | one exact route per spoke and platform VNet → `hop(next inbound)`; **empty** for the last inbound hop | Disabled |
| `Subnet-NS-Internal-i` of a hop that serves both directions | `RT-NS-Internal-i` | its outbound default route, plus the same per-VNet routes → `hop(next inbound)` unless it is the last inbound hop | Disabled |

Design rationale: only group 1 both **forwards** spoke-destined traffic (to E2) and **delivers** toward spoke clients (returns), those two intents collide on one subnet, hence the dedicated forward subnet on the EW/single tier. Mid segments never deliver to clients; the last segment never forwards, both are single-subnet. Returns between segments target NVA NIC addresses (hub-internal) and ride system routes plus NSG flow state; returns to workloads ride the spoke RTs' `To-NVA-Internal-Direct` exemptions (Section 7.1).

### 19.6 The inbound path

Inbound is a chain of its own, with an order of its own. Outbound hops are numbered from the workloads, inbound hops from the Internet, and each path is listed in the order traffic crosses it: **inbound hop 1 is where Internet traffic enters**. A group on both paths can stand anywhere on each. Two firewall layers are crossed inner-then-outer going out and outer-then-inner coming in; a group can as well keep the same place on both.

Example: inbound A → B → C → D and outbound E → B → F, with B shared.

| Group | Direction | Outbound hop | Inbound hop | Subnet | Receives through |
|---|---|---|---|---|---|
| D | Inbound only | - | 4, delivers | `Subnet-NS-Inbound-3` | `ILB-NS-D` |
| C | Inbound only | - | 3 | `Subnet-NS-Inbound-2` | `ILB-NS-C` |
| E | Outbound only | 1 | - | `Subnet-NS-Internal` | `ILB-NS-Outbound` |
| B | Both | 2 | 2 | `Subnet-NS-Internal-2` | `ILB-NS-B`, in both directions |
| F | Outbound only | 3, egress | - | `Subnet-NS-Internal-3` | `ILB-NS-F` |
| A | Inbound only | - | 1, faces the Internet | `Subnet-NS-Inbound-1` | `ELB-NS-Inbound` (public) |

| Property | Rule |
|---|---|
| Entry | The public load balancer fronts the external NICs of inbound hop 1 only. That hop applies DNAT. |
| Forwarding | The same per-subnet mechanism as the outbound chain: the route table of each hop's subnet hands workload-bound traffic to the next inbound hop, **one exact route per spoke and platform VNet**, so each wins over its peering route. The last inbound hop has no such route and delivers over the peering. |
| Symmetry | **Every hop source-NATs to the NIC it forwards from.** The workload answers the last hop's NIC, that hop answers the NIC before it, and so on back to hop 1, which answers through the public load balancer. No route is needed for the return: each reply is addressed to an interface inside the hub. |
| Subnets | An inbound-only group gets its own `/24`, `Subnet-NS-Inbound-<n>` numbered along the inbound path, once the path has two hops or more; a lone inbound-only group stays in hop 1's subnet. A group that serves both directions uses its outbound subnet. |
| Load balancers | Inbound hop 1: the public one. Every later inbound hop: an internal one with HA ports, at `.100` of its subnet. A shared hop uses the one internal load balancer for both directions. |
| Route tables | `RT-NS-Inbound-<n>` for an inbound-only group's subnet. A shared hop's own table, `RT-NS-Internal-<i>`, carries its outbound default route **and** the inbound routes; they never collide, because one matches the Internet and the others match workload prefixes. |

Three arrangements cannot be routed, and AzIP-Ranger refuses them with the way out:

1. **Outbound hop 1 cannot hand inbound traffic on.** It returns outbound replies straight to the workloads, so its subnet cannot also route workload prefixes to another hop. It may serve inbound only as the **last** inbound hop. Make it the last inbound hop, or take it off the inbound path.
2. **In the single tier only the last hop may serve both directions**, and only as the last inbound hop: every earlier hop's route table already steers workload-bound traffic along the inspection chain. Inbound-only groups in front of it are fine.
3. An inbound hop 1 that serves both directions **without being the last outbound hop** is allowed, with a warning: it faces the Internet for inbound, yet its own Internet-bound traffic must leave through its internal NIC toward the next outbound hop, or it would skip the hops after it.

Where this comes from: Microsoft's NVA pattern is one hop in both directions ([HA NVA guide](https://learn.microsoft.com/azure/architecture/networking/guide/network-virtual-appliance-high-availability)). Its own layered inbound designs put a reverse proxy and a firewall in series, in either order, steering one into the other with a route on the first one's subnet ([Azure Firewall and Application Gateway](https://learn.microsoft.com/azure/architecture/example-scenario/gateway/firewall-application-gateway)), which is the mechanism used here hop by hop. A chain deeper than two or three hops adds a load balancer, a subnet and a failure domain per hop (Section 19.3).

---

## 20. Chained Azure Firewall

`AzureFirewallSubnet` supports three deployable patterns, all keeping the NVA tiers intact:

| Pattern | Routing | SNAT rule |
|---|---|---|
| **Chained into N-S (dual-tier)** | Workload `0.0.0.0/0` → AzFW (`.132` private IP) → `RT-AzureFirewallSubnet` `0/0` → NS entry VIP → Internet | AzFW SNATs to its private range so internet returns retrace it ([SNAT doc](https://learn.microsoft.com/azure/firewall/snat-private-range)) |
| **Chained into E-W (dual-tier)** | Spoke/on-prem lateral routes + `RT-GatewaySubnet` → EW group 1 → `RT-EW-Forward` → AzFW → destination, or `RT-AzureFirewallSubnet` (spokes/platform/mgmt/on-prem) → the next group | **Always-SNAT** (`255.255.255.255/32`): every hop translates, so each reply returns to the hop before it. Slot 2 or later |
| **Chained on the single tier** | Everything → NVA group 1 → `RT-FW-Forward` → AzFW → Internet and destinations, or `RT-AzureFirewallSubnet` (0/0 + spokes + platform + mgmt + on-prem) → the next group | As the E-W row. Internet-bound traffic leaves from the public IP when the firewall is last, from its private range when it hands on |
| **Azure Firewall only** | native exit ramp: firewall takes both roles | `255.255.255.255/32` (always-SNAT) for spoke↔spoke (Section 6.5) |

**Chain position**: in the North-South chain the firewall may occupy **any slot** (1 = entry … N+1 = last). In a chain that carries lateral traffic, the East-West tier and the single tier, it starts at **slot 2**. As slot 1 it would receive workload traffic first, and `RT-AzureFirewallSubnet` would have to carry the workload prefixes toward the next hop; the firewall's replies to a workload leave through that same table, so they would re-enter the chain instead of reaching the client. A subnet has one next hop per destination, and no SNAT setting removes that. The North-South table carries `0.0.0.0/0` only, so replies to workloads take the peering route. AzIP-Ranger offers slots 2 and later for those tiers, and plans a design saved with slot 1 as slot 2, with a warning. Workload route tables always target chain slot 1, whichever element owns it. Every hand-off is a fabric-routed per-subnet UDR: mid-chain, `RT-AzureFirewallSubnet` forwards to the next element's hop, and the **preceding group's segment route table** (Section 19.5) steers to the firewall's private IP (never appliance OS next hops, which Azure does not honor across a shared subnet). Last slot: **no** `RT-AzureFirewallSubnet`, the firewall egresses natively (Internet: SNAT to its public IP; East-West: VNet system/peering routes), and the preceding segment's RT targets the firewall IP.

Rules carried over: only **one** `AzureFirewallSubnet` per VNet; `AzureFirewallManagementSubnet` keeps Azure-managed routing (no UDR); `RT-AzureFirewallSubnet` runs with BGP propagation **disabled**; the NVA tier's internal NSG gains `AllowFromAzureFirewall` (source = the /26).

**Management subnet**: while the firewall hands Internet-bound traffic to a later hop, `RT-AzureFirewallSubnet` carries `0.0.0.0/0` to a virtual appliance. Azure accepts a default route other than *Internet* on that subnet only when the firewall runs with its management interface ([forced tunnelling](https://learn.microsoft.com/en-us/azure/firewall/forced-tunneling), [management NIC](https://learn.microsoft.com/en-us/azure/firewall/management-nic)). `AzureFirewallManagementSubnet` is therefore always planned in a North-South or single-tier chain unless the firewall is the last hop, whatever was selected, and AzIP-Ranger says so. Inbound DNAT is not available on a firewall that forwards its default route this way. In the East-West chain the firewall's table carries private prefixes only, and the management subnet stays a choice.

**A firewall after a single group**: on the East-West and single tiers group 1 forwards from `Subnet-EW-Forward` / `Subnet-FW-Forward` (Section 19.5). That subnet is planned as soon as anything follows group 1, a lone group followed by the firewall included; it takes the next free `/24` after the anchors, so nothing else moves. Until revision 6.4 it was planned only for two groups or more, and a firewall behind a single group received no traffic. The firewall always source-NATs in these chains, so when it is the last hop workloads see `AzureFirewallSubnet` as the source (Section 11.3).

**Always-SNAT in a lateral chain**: Azure Firewall drops a flow whose reply does not pass through it, and on network rules it keeps the source toward private ranges. Every NVA group of a chain translates to the NIC it forwards from (Section 19.1), so the element after the firewall would answer to the hop *before* the firewall, around it. With Private IP ranges set to `255.255.255.255/32` the firewall translates as well, and the reply returns to it. AzIP-Ranger raises a warning on every design that chains the firewall into the East-West or the single tier. Revisions up to 6.4 kept the default and accepted that returns bypassed the firewall; Microsoft documents that such flows are dropped ([troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/azure/firewall/troubleshoot-common-issues#traffic-bypasses-the-firewall-or-routing-is-asymmetric)).

**Single tier closed by the firewall**: when the firewall is the last hop of the single tier it faces the Internet, and every NVA hop hands workload-bound traffic on toward it. A group of the outbound chain cannot also receive Internet inbound there: its second data NIC is the forward NIC, and what it forwarded to a workload would cross the firewall one way only. Such a group is planned on the outbound chain only, with a note, and inbound lands on the firewall's public IP through DNAT rules. A group that is on the inbound path only still works: it sits outside the chain and delivers over the peering.

**Spoke-side return**: replies to flows the firewall SNATs (DNAT publishing, application rules, always-SNAT east-west) are addressed to a firewall instance inside `AzureFirewallSubnet`. No spoke route covers the hub, so they follow the peering system route straight back to the owning instance and can never be handed to the firewall VIP (Section 7.1).

---

## 21. VMSS-based NVAs

| Aspect | Rule |
|---|---|
| Orchestration | VMSS **Flexible**, zone-spread, behind the group's Standard ILB (HA ports). |
| Addressing | Instance NICs are **dynamic**: the plan reserves *capacity* (max instances), never specific addresses. The **VIP is the only stable address**; routing never changes on scale events. |
| Scale floor | **min ≥ 2.** A floor of 1 is a periodic single point of failure (scale-in, zone loss), the tool warns. |
| Image contract | The vendor image must join the ILB backend pool on scale-out and SNAT via its internal NIC. It needs no loopback VIP (Section 6.4). Validate Section 17 Phase-7 symmetry tests after every scale event. |
| Management | VMSS management NICs are dynamic in `Subnet-NVA-Management`; the NSG attaches via the scale-set NIC profile. |

---

## 22. Catalog-driven spokes & CAF naming

### 22.1 Free-form spoke catalog
Spokes are a list of `{ name, environment, size, type }`, environments are **labels, not pools**, and `type` is the CAF archetype (Section 22.1.2, default Corp). Sizes follow the Section 4.1.1 T-shirt catalog (S /24 · M /22 · L /20, extensible via `config.js`).

- **Reference mode** allocates **by size** into the standard pools: M+L → `10.4.0.0/15` (two-pointer: M bottom-up, L top-down), S → `10.6.0.0/16` with `10.7.0.0/16` as overflow. Custom prefixes require Auto mode.
- **Auto mode** creates one right-sized pool per environment (next-power-of-two, optional ≈2× headroom); prefixes ≤ /20 fill top-down, the rest bottom-up by ascending prefix.

#### 22.1.1 Locked spokes

Allocation is recomputed on every change, so an unlocked spoke can receive a different range when a spoke before it is removed or resized. That is fine while planning and unacceptable once a VNet is deployed: a virtual network cannot change its address range without being rebuilt. **Locking** a spoke stores its range in the design and takes it out of the recomputation.

| Rule | Behaviour |
|---|---|
| Locked range | Taken exactly as stored. Never moved by adding, removing, resizing or reordering other spokes, nor by hub changes. |
| Unlocked spokes | Re-packed around the locked ones on every build: Medium and Small into the lowest free slot of the pool, Large into the highest. |
| New spokes | First free slot that fits, so the hole left by a removed spoke is reused. |
| Existing VNets | Lock the spoke and type its real range, or add it through the list import with the range on the line. The prefix decides the size. |
| Reference mode | A locked range must lie in the pool for its size (Section 4.1): Medium/Large in `10.4.0.0/15`, Small in `10.6.0.0/16` or `10.7.0.0/16`, so the pool summaries in routes and NSGs still cover it. |
| Auto mode | Locked ranges anchor their environment's pool: the pool becomes the aligned block around them and no longer follows the hub or its neighbours. Spokes that do not fit around the locked ranges get a further pool for that environment. A locked range may not overlap the hub block. |
| Unusable lock | Wrong prefix for the size, misaligned, outside the supernet or its pool, or overlapping another locked range: an error on that spoke, which stays unallocated until the range is corrected or the lock is removed. The tool never repairs a lock by moving it, and reports cannot be exported while the error exists. |
| Fragmentation | Locked Mediums can leave free space that no longer holds a whole Large. The spoke that cannot be placed gets its own error naming the pool. |

**Operating rule**: lock a spoke at the moment its range is reserved in IPAM (Section 4.4), and unlock it only when the landing zone is decommissioned and the reservation released. The lock and its range are stored in the design file (`locked` and `cidr` on the spoke, file schema 3); files saved by earlier versions load unchanged, with every spoke unlocked.

#### 22.1.2 Spoke archetypes (Corp · Online · Sandbox)

CAF groups workload landing zones by how they connect, not by environment ([management groups](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/resource-org-management-groups)). Each spoke carries one type:

| | **Corp** (default) | **Online** | **Sandbox** |
|---|---|---|---|
| Purpose | Internal workloads that need the corporate network | Workloads with public inbound | Experiments and proofs of concept |
| Hub peering | Yes | Yes | **No** |
| Address range | From the Section 4 pools | From the Section 4 pools | Not from the plan: every sandbox reuses one non-routable block |
| Routing | `RT-Spoke-Workloads` | `RT-Spoke-Workloads`, plus `RT-Spoke-AppGateway` on the gateway subnet: same routes, default route to Internet (Section 7.9) | None |
| Public inbound | None (policy G-7 denies public IPs) | Its own Application Gateway (WAF) in the spoke; Azure Front Door in front for global entry | Out of scope |
| Extra subnet | - | `snet-appgw`: `/24` in a Medium, `/26` in a Small (Section 4.2) | - |
| Web tier NSG | What the inspector presents + own spoke (Section 9.7) | Only its own Application Gateway subnet | Template defaults |
| Counts against hub peerings, UDRs, ER prefixes | Yes | Yes | **No** |
| Lock (Section 22.1.1) | Yes | Yes | Not applicable |

**Sandbox isolation**: CAF requires sandbox subscriptions to stay disconnected from the landing zones, with no peering and no ExpressRoute/VPN ([sandbox environments](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/considerations/sandbox-environments)). A sandbox therefore takes nothing from the address plan. The tool gives every sandbox the same non-routable block, `100.64.0.0/16` by default (it moves to another block if the supernet or an on-prem prefix already uses that one), sized by the T-shirt. Because the block is reused, it must never be peered or advertised; outbound access needs the sandbox's own NAT gateway, since default outbound access is retired (Section 12.6). A spoke whose *environment* is `sandbox` but whose type is Corp or Online raises a warning: the label says isolated, the plan connects it.

**Online publishing**: the gateway reaches backends in its own spoke directly and everything else (hub DNS, Key Vault, a backend in another spoke) through the East-West inspector; only its default route differs, pointing to the Internet as v2 requires (Section 7.9). An Online spoke is otherwise a normal routed spoke: its east-west, on-premises and outbound traffic is inspected exactly like a Corp spoke's.

### 22.2 Naming convention ([CAF abbreviations](https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/resource-abbreviations))

| Resource | Pattern | Example |
|---|---|---|
| Hub VNet | `vnet-hub-<region>` | `vnet-hub-westeurope` |
| Spoke VNet | `vnet-<name>-<env>-<region>` (duplicates get `-002…`) | `vnet-crm-prod-westeurope` |
| Spoke subnet | `snet-<tier>-<name>-<env>-<region>` | `snet-web-crm-prod-westeurope` |
| Spoke NSG | `nsg-<tier>-<name>-<env>-<region>` | `nsg-web-crm-prod-westeurope` |
| Spoke route table | `rt-<name>-<env>-<region>` (the RT-Spoke-Workloads route set, instantiated per spoke) | `rt-crm-prod-westeurope` |
| NVA instance | `nva-<group>-NN` (individually overridable) | `nva-fortigate-01` |
| NVA scale set | `vmss-<group>`. An unnamed group is `<tier>` (hop 1), `<tier>-hop<i>`, `<tier>-inbound` or `<tier>-proxy` | `vmss-ns-hop2` |
| Load balancer of a further hop or a proxy | `lbi-<tier>-hop<i>-<region>`, or `lbi-<tier>-<name>-<region>` for a named group (hop 1 keeps the standard name) | `lbi-ns-hop2-westeurope`, `lbi-ns-fortigate-westeurope` |

Platform objects keep their standard identifiers (`RT-GatewaySubnet`, `NSG-Bastion`, `ILB-NS-Outbound`, Azure-mandated subnet names).

**Hub and platform objects**: the names used throughout this document (`RT-GatewaySubnet`, `NSG-Bastion`, `ILB-NS-Outbound`, `Subnet-NS-Internal`) are descriptive identifiers. With **CAF names** on, the default for new designs, AzIP-Ranger shows and exports the same objects with CAF abbreviations. The mapping is mechanical, so either name leads to the other:

| Object | Descriptive identifier | CAF name |
|---|---|---|
| Route table | `RT-GatewaySubnet`, `RT-NVA-Mgmt` | `rt-gateway-subnet-<region>`, `rt-nva-mgmt-<region>` |
| Platform route table | `RT-Platform-Identity`, `RT-Platform-Management`, `RT-Platform-Security` | `rt-identity-<region>`, `rt-management-<region>`, `rt-security-<region>` |
| NSG | `NSG-Bastion`, `NSG-EW-Internal` | `nsg-bastion-<region>`, `nsg-ew-internal-<region>` |
| Internal load balancer | `ILB-NS-Outbound`, `ILB-EW-Inspection`, `ILB-NS-Hop2` | `lbi-ns-outbound-<region>`, `lbi-ew-inspection-<region>`, `lbi-ns-hop2-<region>` |
| Public load balancer | `ELB-NS-Inbound` | `lbe-ns-inbound-<region>` |
| Inbound-only subnet and its route table | `Subnet-NS-Inbound-1`, `RT-NS-Inbound-1` | `snet-ns-inbound-1`, `rt-ns-inbound-1-<region>` |
| Second management subnet | `Subnet-NVA-Management-EW` | `snet-nva-management-ew` |
| Subnet | `Subnet-NS-Internal`, `Subnet-DomainControllers` | `snet-ns-internal`, `snet-domain-controllers` |
| ASG | `ASG-WebServers` | `asg-web-servers` |
| Per-spoke template | `RT-Spoke-Workloads`, `NSG-Spoke-Web` | `rt-spoke-workloads`, `nsg-spoke-web` (no region: the deployed name is `rt-<spoke>-<env>-<region>`) |

Rules: the abbreviation is lower case, words are split with hyphens, hub-scoped route tables, NSGs and load balancers end with the region, subnets and ASGs do not. Names that Azure mandates never change: `GatewaySubnet`, `AzureFirewallSubnet`, `AzureFirewallManagementSubnet`, `AzureBastionSubnet`, `RouteServerSubnet`. A design saved without a naming choice keeps the descriptive names, so nothing already deployed is renamed.

### 22.3 Configuration file
All selectable values live in `js/config.js` (`AZIP_CONFIG`): Azure regions, environments, spoke sizes (with prefix), allowed VM counts per NVA group (default 1–3; more ⇒ VMSS). Editing the file updates dropdowns, naming and sizing, no code change.

---

## 23. Operational gating rules (tool behaviour)

1. **No on-prem network ⇒ no hybrid connectivity**: ER/VPN are disabled and the GatewaySubnet is not deployed (reference mode keeps the slot Reserved). Model point-to-site-only entry with a placeholder on-prem prefix.
2. On-prem present but no gateway selected ⇒ prefixes are planned but flagged unreachable; **no connectivity line** is drawn.
3. ER + VPN together ⇒ ER is the primary (solid), VPN the backup (dashed), matching Section 1.1's "VPN is backup only".
4. **Region-2 reservation** (`10.8.0.0/13` in the reference plan): an equal-sized block kept unallocated so a second region can deploy the identical template later without renumbering, purely an IP-plan reservation, nothing is created in Azure (CAF: plan per region, non-overlapping).
5. **Locked spokes** keep their stored range through every rebuild; unlocked spokes are re-packed around them, and an unusable lock is an error, never a silent move (Section 22.1.1).
6. **Sandbox VNets** are never peered, never routed and never counted: no route table, NSG source, peering or capacity figure mentions them (Section 22.1.2). **Online spokes** add an Application Gateway subnet with its own route table and NSG.
7. **One layout.** The hub holds connectivity only; Identity, Management and Security are optional platform VNets (Section 3). A design saved with hub-hosted services is re-planned in this layout when opened, with a warning that its platform addresses changed (Section 3.4.4).
8. **Defaults apply to new designs only.** A new design starts with Azure Firewall, CAF names, and the Identity and Management VNets. A saved design keeps its architecture, its names and its selection of platform VNets.
9. **Options never move an anchor.** Single-arm East-West, out-of-band NVA management and the tight hub declaration change which objects exist and what the hub declares, never the address of a subnet that stays (Sections 3.0, 6.1.1, 7.7).

---

## 24. Updated capacity guardrails

| Limit | Value | Notes |
|---|---|---|
| Hub VNet peerings | 500 (practical ≈ 499 spokes) | hub peering ceiling |
| ER private-peering advertised prefixes | 1,000 | hub prefixes + 1 per spoke |
| Static NVA NICs per tier subnet | **96** (`.4–.99`) | beyond this, use VMSS |
| Chained groups per tier | **155** (VIP ladder `.100–.254`) | practical designs: ≤ 20 |
| Tier subnet total (statics + VIPs + VMSS max) | **251** | exact check per /24 |
| Static mgmt NICs (all tiers) | **251** (`Subnet-NVA-Management` /24) | shared across all tiers |
| Chain-segment subnets per tier | free /24s in the Connectivity `/19` (≈ 23 in the reference layout) | each chained group ≥ 2 consumes one /24 (+1 forward subnet for EW/single); section-exhaustion check errs |
| UDRs per route table | **400** default / **1,000** AVNM-managed | per-spoke exact routes add 1 route/spoke to every hub-side steering table; tool warns > 400, errs > 1,000 |

---

## 25. Microsoft Documentation References

| Topic | URL |
|-------|-----|
| **Azure DNS Private Resolver** | https://learn.microsoft.com/en-us/azure/dns/dns-private-resolver-overview |
| **DNS Private Resolver, Hybrid Resolution** | https://learn.microsoft.com/en-us/azure/dns/private-resolver-hybrid-dns |
| **Azure Bastion NSG Requirements** | https://learn.microsoft.com/en-us/azure/bastion/bastion-nsg |
| **GatewaySubnet Requirements (VPN)** | https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-about-vpn-gateway-settings#gateway-subnet |
| **ExpressRoute Gateway Subnet** | https://learn.microsoft.com/en-us/azure/expressroute/expressroute-about-virtual-network-gateways#gateway-subnet |
| **Route Server FAQ / Limitations** | https://learn.microsoft.com/en-us/azure/route-server/route-server-faq |
| **Azure Firewall SNAT Private Ranges** | https://learn.microsoft.com/en-us/azure/firewall/snat-private-range |
| **Azure Firewall: asymmetric routing** | https://learn.microsoft.com/en-us/troubleshoot/azure/firewall/troubleshoot-common-issues#traffic-bypasses-the-firewall-or-routing-is-asymmetric |
| **Load Balancer: multiple frontends and Floating IP** | https://learn.microsoft.com/en-us/azure/load-balancer/load-balancer-multivip-overview |
| **Private endpoints through an NVA without SNAT** | https://learn.microsoft.com/en-us/azure/private-link/private-link-disable-snat |
| **CAF: traditional Azure networking topology** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology |
| **Private Endpoint Network Policies** | https://learn.microsoft.com/en-us/azure/private-link/disable-private-endpoint-network-policy |
| **Private Endpoint DNS Integration** | https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-dns |
| **Virtual Network Peering Overview** | https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview |
| **Virtual Network UDR / Custom Routes** | https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview |
| **Subnet Delegation Overview** | https://learn.microsoft.com/en-us/azure/virtual-network/subnet-delegation-overview |
| **AD Firewall Port Requirements** | https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/config-firewall-for-ad-domains-and-trusts |
| **HA NVA Patterns (flow symmetry)** | https://learn.microsoft.com/en-us/azure/architecture/networking/guide/network-virtual-appliance-high-availability |
| **Default Outbound Access Retirement** | https://learn.microsoft.com/en-us/azure/virtual-network/ip-services/default-outbound-access |
| **Azure Firewall Known Issues / Limitations** | https://learn.microsoft.com/en-us/azure/firewall/firewall-known-issues |
| **Secure Route Server Deployment** | https://learn.microsoft.com/en-us/azure/route-server/secure-route-server |
| **Dsv5 VM Series (network bandwidth)** | https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dsv5-series |
| **CAF, What is an Azure landing zone?** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/ |
| **CAF, ALZ design principles** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-principles |
| **CAF, Network topology & connectivity design area** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/network-topology-and-connectivity |
| **CAF, Define an Azure network topology** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/define-an-azure-network-topology |
| **CAF, Traditional Azure networking topology** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology |
| **CAF, Plan for IP addressing** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing |
| **Update VNet peering address space (resync)** | https://learn.microsoft.com/en-us/azure/virtual-network/update-virtual-network-peering-address-space |
| **Advertised gateway prefixes (summarise Azure → on-prem advertisements)** | https://learn.microsoft.com/en-us/azure/virtual-network/advertised-gateway-prefixes-overview |
| **VNet flow logs (NSG flow logs successor)** | https://learn.microsoft.com/en-us/azure/network-watcher/vnet-flow-logs-overview |
| **NSG flow logs retirement notice** | https://azure.microsoft.com/updates/v2/Azure-NSG-flow-logs-Retirement |
| **Virtual network traffic routing (route selection / LPM)** | https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview#how-azure-selects-routes-for-traffic-routing |
| **AVNM user-defined route management (1,000 UDRs/table)** | https://learn.microsoft.com/en-us/azure/virtual-network-manager/concept-user-defined-route |
| **Azure IPAM (open-source)** | https://azure.github.io/ipam |
| **ALZ policy assignments baseline** | https://aka.ms/alz/policies |
| **Gateway Load Balancer (transparent NVA insertion)** | https://learn.microsoft.com/en-us/azure/load-balancer/gateway-overview |
| **CAF resource naming** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/resource-naming |
| **CAF resource abbreviations** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/resource-abbreviations |
| **Application Gateway infrastructure configuration (subnet size, NSG, UDR rules)** | https://learn.microsoft.com/en-us/azure/application-gateway/configuration-infrastructure |
| **Hub-and-spoke topology (what belongs in the hub)** | https://learn.microsoft.com/en-us/azure/networking/design-guide/hub-spoke |
| **Identity and access management for landing zones** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/identity-access-landing-zones |
| **Azure subscription & service limits** | https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits |
| **Azure Firewall hub-and-spoke routing (hub workloads, hub-prefix UDR pitfalls)** | https://learn.microsoft.com/en-us/azure/firewall/firewall-multi-hub-spoke |
| **Virtual Network FAQ (usable address ranges, RFC 6598)** | https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-faq |
| **Azure Virtual Network Manager IPAM** | https://learn.microsoft.com/en-us/azure/virtual-network-manager/concept-ip-address-management |
| **Prevent overlapping address space with Azure Policy + IPAM** | https://learn.microsoft.com/en-us/azure/virtual-network-manager/prevent-overlapping-ip-address-space-policy-ipam |
| **CAF, management groups (Corp / Online / Sandbox / Decommissioned / Local)** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/resource-org-management-groups |
| **CAF, landing zone sandbox environments** | https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/considerations/sandbox-environments |
| **Virtual network peering (incl. disable peering route propagation, preview)** | https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-peering-overview |
| **Load Balancer Floating IP** | https://learn.microsoft.com/en-us/azure/load-balancer/load-balancer-floating-ip |
| **Inspect traffic destined to a private endpoint with Azure Firewall** | https://learn.microsoft.com/en-us/azure/private-link/inspect-traffic-with-azure-firewall |
| **Azure Firewall forced tunnelling and management NIC** | https://learn.microsoft.com/en-us/azure/firewall/forced-tunneling |
| **Peering routes and BGP routes (precedence)** | https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-network/virtual-network-troubleshoot-peering-sync-route-issues |

