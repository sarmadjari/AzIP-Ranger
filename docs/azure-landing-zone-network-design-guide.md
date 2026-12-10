# Azure Landing Zone Network Design Guide

## Document Control
- **Version:** 1.3
- **Created:** 2025-07-04
- **Last updated:** 2026-12-10

## 1. Purpose
This guide provides a practical, implementation-ready blueprint for designing Azure Landing Zone networking effectively and efficiently. It aligns architecture choices, IP planning, route tables, and NSG controls so platform teams can scale without readdressing or routing rework.

This guide is designed to complement detailed IP plans (such as the companion [IP Plan](azure-landing-zone-ip-plan.md), with its [rationale](azure-landing-zone-ip-plan-rationale.md) and [runbook](azure-landing-zone-ip-plan-runbook.md) files) by defining the core standard and operating model. The deep-dive on highly available NVAs lives in [Highly Available NVAs](highly-available-nvas.md).

## 2. Source Alignment (Microsoft Learn)
This guide is aligned to the following Microsoft guidance:
- https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/
- https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-principles
- https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/network-topology-and-connectivity
- https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/define-an-azure-network-topology
- https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/traditional-azure-networking-topology
- https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/azure-best-practices/plan-for-ip-addressing
- https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview#how-azure-selects-routes-for-traffic-routing
- https://learn.microsoft.com/en-us/azure/architecture/networking/guide/network-virtual-appliance-high-availability
- https://learn.microsoft.com/en-us/azure/firewall/firewall-multi-hub-spoke
- https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/resource-org-management-groups
- https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/considerations/sandbox-environments
- https://learn.microsoft.com/en-us/azure/virtual-network-manager/concept-ip-address-management

## 3. Design Principles Applied
1. Subscription and network boundaries are intentional and policy-driven.
2. Network topology is chosen by scale and transit needs, not by habit.
3. IP spaces are allocated centrally and non-overlapping from day one.
4. Routing is deterministic and inspection-aware.
5. NSGs implement segmentation and least privilege, not broad allow lists.
6. Network policy, IP allocation, and deployment are automated via IaC and IPAM APIs.

## 4. Topology Decision Standard

### 4.1 Use Traditional Hub-and-Spoke when
- You need granular manual control over UDRs and inspection paths.
- You have one or a few regions and limited cross-region transit.
- Branch/site connectivity is limited and manageable.
- You rely on centralized NVAs or Azure Firewall with explicit route control.

### 4.2 Use Virtual WAN when
- You need global transit at scale across many regions.
- You require large branch integration and simplified operations.
- You need managed transitive routing between VPN and ExpressRoute scenarios.
- You want lower operational overhead than maintaining many peerings and UDR sets.

## 5. Management Group Networking Intent
- Connectivity MG: Hosts hub networking services (gateways, firewall, DNS private resolver, shared routing services).
- Corp MG: Internal/private workloads that require controlled hybrid routing.
- Online MG: Public-facing workloads isolated from Corp blast radius, with controlled communication back to internal services.
- Sandbox MG: Experimentation subscriptions. Isolated by design: never peered to the hub or to a landing zone, no ExpressRoute/VPN, address space not taken from the routable pools.
- Platform subscriptions: Connectivity (the hub), Identity (domain controllers, in the ALZ reference a VNet of its own peered to the hub), Management and Security (PaaS estates whose network touchpoints are private endpoints).

This separation is mandatory for policy clarity and reduced attack surface.

## 6. IP Address Planning Standard

### 6.1 Non-Negotiable Rules
1. Use RFC1918 address space for private Azure VNets (Azure also treats RFC 6598 `100.64.0.0/10` as private; use it only when RFC1918 space is exhausted).
2. Never allow overlap between on-prem, Azure regions, and landing zones.
3. Reserve growth blocks per region and per workload class.
4. Account for Azure subnet reservation of 5 IPs in every subnet.
5. Avoid over-allocating large VNets without evidence-based need.
6. Maintain a central IPAM source of truth with API integration (Azure Virtual Network Manager IPAM or the open-source Azure IPAM).

### 6.2 Address Exclusions
Do not use these ranges in private network designs:
- 224.0.0.0/4
- 255.255.255.255/32
- 127.0.0.0/8
- 169.254.0.0/16
- 168.63.129.16/32

### 6.3 Regional Allocation Model (Recommended)
1. Enterprise allocates a global Azure supernet (example: 10.0.0.0/12).
2. Split supernet into regional blocks (example: /13 per region).
3. Inside each region:
- 1 hub block (platform connectivity services).
- 1 platform shared services block.
- 1 management block.
- 1 or more spoke pools by size class.
- 1 explicit reserved growth block.

Whether the hub, shared-services and management blocks are sections of one hub VNet (the companion IP Plan) or separate peered VNets (the ALZ reference, and Microsoft's advice to keep workloads out of the hub) is a recorded design decision: see IP Plan Section 1.2.4, deviation D-2 ([rationale & governance](azure-landing-zone-ip-plan-rationale.md)).

### 6.4 Spoke Sizing Catalog (T-shirt)
- Small: /24 (256 total addresses)
- Medium: /22 (1024 total addresses)
- Large: /20 (4096 total addresses)

Use this catalog in subscription vending and landing zone provisioning workflows.

## 7. Reference CIDR Blueprint (Example)
This is a sample blueprint that can be adapted to your approved enterprise ranges. The values match the companion IP Plan (Sections 2-4).

### 7.1 Enterprise and Regional Blocks
- Azure enterprise supernet: 10.0.0.0/12
- Region A platform and spokes: 10.0.0.0/13
- Region B (reserved, identical template): 10.8.0.0/13
- Further regions: a new non-overlapping block, reserved in IPAM first

### 7.2 Region A Internal Carve (Example)
- Platform landing zone block: 10.0.0.0/16
  - Hub VNet prefix, Connectivity section: 10.0.0.0/19
  - Hub VNet prefix, Shared Services section: 10.0.32.0/19
  - Hub VNet prefix, Management section: 10.0.64.0/19
- Reserved platform growth: 10.1.0.0/16 + 10.2.0.0/15
- Spoke pool, Medium /22 and Large /20: 10.4.0.0/15
- Spoke pool, Small /24: 10.6.0.0/16 (overflow 10.7.0.0/16)

### 7.3 Hub Subnet Pattern (Example)
- GatewaySubnet: /26
- RouteServerSubnet: /26
- AzureFirewallSubnet: /26 (if used)
- AzureBastionSubnet: /26
- North-south NVA external: /24
- North-south NVA internal: /24
- East-west NVA external: /24
- East-west NVA internal: /24
- NVA management: /24
- Hub private endpoints: /24

Note: Keep dedicated subnets for managed services that require them.

## 8. Route Table Design Standard

### 8.1 Routing Intent Model
Define routes by traffic class, not by ad-hoc prefixes:
1. Internet egress path
2. East-west inter-spoke path
3. On-prem path (ExpressRoute/VPN)
4. Platform services path
5. Cross-region path

### 8.2 Baseline Route Tables
- RT-Spoke-Workloads:
  - 0.0.0.0/0 -> Hub security egress next hop (firewall or NVA ILB)
  - Hub VNet prefixes (EXACT match per declared prefix) -> Hub east-west next hop
  - On-prem supernet(s) -> Hub east-west/connected routing next hop
- RT-Platform-Workloads and RT-GatewaySubnet:
  - One route PER SPOKE with the spoke VNet's exact prefix -> Hub inspection next hop
  - Only where explicitly required and validated; avoid unnecessary custom routes
  - RT-GatewaySubnet additionally: one route per platform subnet block that on-prem must reach through inspection (shared services, management, NVA management), never the whole hub prefix

### 8.2.1 Route-specificity rule (mandatory)
Azure selects routes by longest-prefix-match across ALL route sources first; the User > BGP > System priority applies only between routes with the identical prefix. VNet peering injects one system route per remote VNet address-space prefix. Therefore a UDR that must override reachability to a peered VNet MUST use a prefix exactly equal to (or more specific than) the peered VNet's prefix, summary routes (e.g., a /14 covering all spokes, or a /16 covering a hub that declares /19s) silently lose and traffic bypasses inspection. Budget UDRs accordingly: 400 per route table by default, 1,000 with AVNM-managed route tables. Reference: https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-udr-overview#how-azure-selects-routes-for-traffic-routing

### 8.2.2 NVA chaining rule
Azure forwards on destination IP against the subnet's effective routes; guest-OS next hops toward another appliance in the same subnet are not honored. Chain multiple inline appliance groups only via (a) per-group subnets with per-subnet UDR cascades, (b) Gateway Load Balancer for public/North-South insertion, or (c) vendor overlay tunnels, never via same-subnet OS routing. Keep chains at 2-3 elements.

### 8.2.3 Hub-prefix rule (mandatory)
Never steer a whole hub VNet prefix from the GatewaySubnet, and never let a GatewaySubnet route overlap the GatewaySubnet's own range: the gateways' control traffic would be sent to the inspector. When spoke route tables steer a hub prefix (needed to inspect spoke-to-hub-workload traffic while workloads live in the hub), add more-specific direct routes for every subnet that answers from its own addresses: the NVA internal subnets, AzureFirewallSubnet and AzureBastionSubnet. Otherwise replies to SNAT'd flows are sent to the inspector VIP instead of the instance that owns the session. Keeping workloads out of the hub removes the need for this rule altogether. Reference: https://learn.microsoft.com/en-us/azure/firewall/firewall-multi-hub-spoke#hub-virtual-network-workloads

### 8.3 BGP Propagation Rules
1. Use BGP propagation carefully where gateway-learned routes are desired.
2. Disable BGP propagation on spoke route tables when learned routes bypass required inspection.
3. Validate effective routes after every change.

### 8.4 Transit Rules
- VNet peering is non-transitive by design.
- Transit must be implemented intentionally via UDR + NVA/Firewall, Route Server, or Virtual WAN.
- If VPN-to-ExpressRoute transitivity is required in hub-and-spoke, Route Server is typically required.

## 9. NSG Design Standard

### 9.1 NSG Layering Strategy
1. Subnet NSGs enforce coarse segmentation and shared controls.
2. Workload-specific NSGs enforce app-tier policy.
3. Default deny inbound and tightly scoped outbound allows.
4. Minimize broad Any-Any rules and temporary exceptions.

### 9.2 Baseline NSG Patterns by Zone
- Hub gateway subnets: Follow Azure service restrictions where NSGs are unsupported or constrained.
- NVA subnets: Allow only required health, management, and transit flows.
- Spoke web tier: Allow only ingress from approved front door/app gateway/WAF paths.
- Spoke app tier: Allow from web tier and platform dependencies only.
- Spoke data tier: Allow from app tier only; deny direct internet paths.
- Private endpoint subnets: Explicitly allow required private service traffic and deny lateral access.

### 9.3 Corp and Online Segmentation Rules
- Corp workloads: Internal access patterns, hybrid dependencies, no direct public exposure by default.
- Online workloads: Public exposure only through approved ingress services, restricted reach-back to Corp.

## 10. Inspection and Symmetry Requirements

### 10.1 Symmetry baseline
1. Ensure flow symmetry for stateful inspection devices.
2. Keep request and response traffic through the same security path where required by NVA design.
3. Standardize ILB/backend pool design for NVA HA and predictability.
4. Validate that UDRs and peering flags support forwarded traffic behavior.

### 10.2 HA pattern selection
Choose the inspection HA pattern before sizing load balancers, driven by two questions in order: **(1) do you need a third-party NVA at all**, then **(2) what traffic must it carry**. Do not start from "how many load balancers".

**Decision zero, native vs third-party.** Azure Firewall provides native HA, autoscale, and symmetric inspection for **both** north-south and east-west with no load-balancer, SNAT, or symmetry plumbing to design. Select a third-party NVA only for a specific vendor mandate, existing licensing, or a capability the platform service does not provide (for example a particular IPS/TLS-inspection feature or an SD-WAN integration). This standard's reference implementation (IP Plan Sections 5-7) uses the Load Balancer pattern with a third-party NVA, a deliberate choice, not the only valid one.

**One canonical catalog.** The four Microsoft-documented HA patterns, the scenario-to-pattern table, the decision tree, per-pattern detail, and the implementation checklist live in the companion deep-dive **[Highly Available NVAs](highly-available-nvas.md)** — treat that file as the single source of truth and do not restate it here. This section states only the standard-level rules a compliant design must satisfy:

1. Decide native-vs-third-party **before** sizing any load balancer.
2. A stateful third-party NVA must solve flow symmetry at the appliance (see 10.3); load-balancer count alone does not.
3. Gateway Load Balancer is the preferred insertion for stateful **north-south** internet NVAs and does **not** carry east-west; use an internal ILB + HA Ports for east-west.
4. Mind SNAT port exhaustion at scale; use an Azure NAT gateway for egress.

### 10.3 Symmetry is an appliance-layer property
The load-balancer count does not determine symmetry, the appliance does. A stateful third-party NVA must use exactly **one** symmetry mechanism per tier — **SNAT**, **active-passive**, or **active-active with vendor session-state sync** (mechanism trade-offs in [Highly Available NVAs](highly-available-nvas.md)). Two scope rules that are routinely overstated:
- **HA Ports preserves symmetry only when both directions of a flow traverse the same internal load balancer** (the east-west force-tunnel pattern, IP Plan Section 6.7). It is **not** the symmetry mechanism for internet north-south, which spans a separate public LB and the internal ILB and therefore requires SNAT or Gateway Load Balancer.
- **Each stateful tier in a chain solves symmetry independently.** An upstream tier (for example an SD-WAN or routing group) does not make a downstream firewall tier symmetric; every chained group must SNAT or keep both legs on its own ILB (IP Plan Sections 19.1, 19.3).

## 11. DNS and Private Endpoint Considerations
1. Use Azure Private DNS and Private Resolver with dedicated delegated subnets where applicable.
2. If using private endpoint network policies, validate route/NSG behavior intentionally.
3. Ensure DNS forwarding paths are allowed through inspection devices.
4. Avoid wildcard forwarding patterns that conflict with gateway or resolver constraints.

## 12. IPv6 Guidance
1. Adopt dual-stack where business or scale requires it.
2. Keep IPv4 and IPv6 rule sets aligned in NSGs and route controls.
3. Use required IPv6 subnet sizing (/64).
4. Use staged adoption to reduce migration risk.

## 13. Scale and Limits Checklist
Validate these limits during design and quarterly review:
- VNet peering limits per VNet
- ExpressRoute route advertisement limits
- Gateway throughput and tunnel limits
- Firewall/NVA throughput and connection scale
- Route table and NSG rule scale limits
- User-defined routes per route table (400 by default, 1,000 when the table is managed by Azure Virtual Network Manager)

## 14. Validation and Operational Runbook

### 14.1 Pre-Deployment Validation
1. IPAM overlap checks pass for all planned prefixes.
2. Route intent documented for each subnet category.
3. NSG rules reviewed for least privilege and shadowed rules.
4. Platform policy assignments validated for connectivity, Corp, and Online scopes.

### 14.2 Post-Deployment Validation
1. Validate effective routes for representative spoke subnets.
2. Validate effective NSG rules for representative NICs/subnets.
3. Run connectivity tests for:
- Spoke to internet egress
- Spoke to on-prem
- Spoke to shared platform services
- Spoke to spoke (approved paths only)
4. Verify inspection logs for expected traffic classes.

### 14.3 Change Management
1. Any CIDR change requires impact analysis and peering/route resync plan.
2. Any route change requires inspection-path validation.
3. Any NSG exception requires expiry date and owner.
4. Decommissioned workloads must release address space in IPAM.

## 15. Implementation Templates

### 15.1 Route Table Template (Logical)
- Name: RT-<zone>-<purpose>
- Association: <subnet list>
- Routes:
  - Default route: 0.0.0.0/0 -> <hub security next hop>
  - On-prem summary: <corp ranges> -> <hub transit next hop>
  - Optional regional summary: <region summary> -> <inspection next hop>
- BGP propagation: Enabled or disabled per inspected-routing policy

### 15.2 NSG Template (Logical)
- Name: NSG-<zone>-<tier>
- Inbound:
  - Allow from approved source groups only
  - Deny all remaining inbound
- Outbound:
  - Allow to approved dependencies only
  - Deny direct lateral or internet where not required
- Governance:
  - Rule naming convention
  - Rule owner tag
  - Expiry tag for temporary exceptions

## 16. Golden Rules for Effective and Efficient Design
1. Never allocate a spoke before IPAM reservation is complete.
2. Never deploy a route table without a documented traffic intent.
3. Never allow broad NSG exceptions without owner and expiry.
4. Never trust transitivity assumptions in Azure peering.
5. Never mix Corp and Online traffic domains without explicit controls.
6. Always reserve future space before it is urgently needed.
7. Always validate effective routes and NSG behavior after every network change.
8. Never expect a summary UDR to override a more-specific peering system route, steering routes must match the peered VNet prefix exactly (see 8.2.1).
9. Never design NVA-to-NVA forwarding inside one subnet, Azure routes by destination via effective routes only (see 8.2.2).
10. Always start NVA HA design with the native-vs-third-party decision; if you deploy a stateful third-party NVA, solve symmetry at the appliance (SNAT, active-passive, or session sync) and never assume HA Ports alone guarantees symmetry for internet north-south (see 10.2, 10.3).
11. Never route a whole hub prefix from the GatewaySubnet, and always exempt inspector and Bastion subnets when a spoke route covers a hub prefix (see 8.2.3).

## 17. Final Recommendation
For most enterprises starting or standardizing landing zones:
1. Begin with traditional regional hub-and-spoke using strict IPAM and standardized UDR/NSG patterns.
2. Add global transit with Virtual WAN when scale and operational complexity justify the transition.
3. Keep design artifacts versioned and enforce them through policy plus IaC pipelines.

This approach gives strong control now while preserving a clean path to global scale later.
