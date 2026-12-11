# Azure Landing Zone IP Plan – Implementation & Troubleshooting Runbook

## Document Control
- **Version:** 6.5
- **Created:** 2025-07-04
- **Last updated:** 2026-12-10

## Document set

The IP Plan is **one specification published as three files**. Section numbers are global: "Section 12.7" means the same section wherever it is cited, in these files, in the [Network Design Guide](azure-landing-zone-network-design-guide.md) and in AzIP-Ranger's notes.

| File | Sections | Read it when |
|---|---|---|
| [IP Plan: reference](azure-landing-zone-ip-plan.md) | 1, 1.1, 2–11, 14–16, 19–25 | You need an address, a subnet, a route, an NSG rule or a limit |
| [IP Plan: rationale & governance](azure-landing-zone-ip-plan-rationale.md) | 1.2, 12, 13 | You need to know why: CAF/ALZ alignment, deviation register, platform constraints, policy guardrails, traffic flows |
| **IP Plan: runbook** (this file) | 17, 18 | You are deploying or troubleshooting |

---

> How to deploy and operate the plan. Every step cites the section of the [reference](azure-landing-zone-ip-plan.md) or the [rationale](azure-landing-zone-ip-plan-rationale.md) it implements.

## 17. Implementation Checklist

### Phase 0: CAF Governance Prerequisites
- [ ] Confirm the Section 1.2.1 topology decision record still holds (regions ≤ 2, branches < 30, ER primary), re-run if any trigger fired
- [ ] Validate `<on-prem-supernet>` and all individually advertised on-prem prefixes do **not** overlap `10.0.0.0/12` (Section 2.2); record VPN-NAT exceptions per overlapping legacy site
- [ ] Deploy the chosen IPAM (**AVNM IPAM** or **Azure IPAM**) and seed it with the Section 2 regional /13 template; wire allocation into subscription vending (Section 4.4)
- [ ] Create the **Connectivity subscription** under the Connectivity MG; confirm Corp/Online MG hierarchy and ALZ baseline policy assignments are in place (Section 1.2.2)
- [ ] Deploy the single **DDoS Network Protection plan** in the Connectivity subscription (Section 1.1)
- [ ] Assign the Section 12.7 guardrail policies (G-1…G-12) at the appropriate MG scopes
- [ ] Decide AVNM adoption: connectivity configuration for hub-and-spoke peering at scale, security-admin rules for absolute denies (Section 4.3 note, Section 12.7)
- [ ] Create region-scoped resource groups for hub resources (Section 2.1 rule 4); enable Network Watcher + network insights in every in-scope region

### Phase 1: Foundation
- [ ] Lock down SKU choices per Section 1.1 and document any deviation
- [ ] Confirm on-premises supernet(s) and replace `<on-prem-supernet>` placeholders in Sections 7.1 and 7.6
- [ ] Create the Hub VNet with **one address prefix**, `10.0.0.0/19` (Section 3.0; **not** the full `/16`, CAF), and associate the DDoS plan from Phase 0
- [ ] Create all hub subnets per Section 3 (including DNS subnets with delegation `Microsoft.Network/dnsResolvers`), each with `defaultOutboundAccess = false` (Section 12.6)
- [ ] Verify VNet encryption is **disabled** on the Hub VNet (DNS Private Resolver requirement)
- [ ] Deploy VPN/ExpressRoute Gateway at the SKU chosen in Section 1.1, note the gateway will advertise **one hub prefix**, plus one per platform VNet and per spoke, to on-prem (Section 15.4)
- [ ] **Verify** ExpressRoute FastPath is **disabled** if DNS Private Resolver is the on-prem → PE resolution path (Section 3.2.1)
- [ ] Create `RT-GatewaySubnet` with spoke/platform routes (Section 7.0) and associate to GatewaySubnet
- [ ] **Verify** RT-GatewaySubnet has BGP propagation **enabled** and does NOT contain a `0.0.0.0/0` route
- [ ] Deploy Azure Bastion with NSG-Bastion (Section 9.1), confirm the protocol split: `Any` for `AllowBastionHostCommunication`, `AllowSshRdpOutbound`, `AllowBastionCommunication`, `AllowHttpOutbound`; `Tcp` for the remaining 4 (per the MS summary table; see Section 9.1 validation notes on the doc's internal conflict)
- [ ] Deploy Azure Private DNS Resolver with inbound and outbound endpoints
- [ ] Platform VNets (Section 3.3), for each one selected:
  - [ ] Hub DNS subnets at `10.0.1.64/28` and `10.0.1.80/28`, **without a route table** (Section 3.2.2)
  - [ ] Create `vnet-identity-<region>` (`10.1.0.0/24`), `vnet-management-<region>` (`10.1.2.0/23`) and, if selected, `vnet-security-<region>` (`10.1.4.0/24`) with the subnets of Section 3.3
  - [ ] Peer each platform VNet to the hub with the spoke flags (Section 4.3); do **not** peer them to spokes or to each other
  - [ ] Associate each VNet's route table (`rt-identity-<region>`, `rt-management-<region>`, `rt-security-<region>`, Section 7.6); add each platform VNet's exact prefix to `RT-GatewaySubnet` and the other hub-side tables
  - [ ] Set every VNet's DNS server, and every on-premises conditional forwarder, to `10.0.1.68`

### Phase 2: Security Infrastructure
- [ ] Deploy North-South NVAs (active-active) with 2 NICs each
- [ ] Deploy East-West NVAs (active-active) with 2 NICs each
- [ ] Configure East-West NVA SNAT for spoke traffic (Section 6.5)
- [ ] **Verify** the DNS resolver subnets have **no** route table: name resolution is direct and needs no firewall rule (Section 3.2.2)
- [ ] Create all ILBs with HA ports; set Floating IP as the vendor's template does (Sections 6.4, 6.8)
- [ ] Enable IP forwarding on every NVA data NIC; set accelerated networking as the vendor documents (Section 6.8)
- [ ] Check the vendor points of Section 6.8: probe port and reply path, interface order, state-sync link, egress SNAT capacity, zones
- [ ] Azure Firewall chained into the East-West or the single tier: set Private IP ranges (SNAT) to `255.255.255.255/32` on the Firewall Policy (Section 20)
- [ ] Configure health probes (TCP 443 or custom port)
- [ ] Create Application Security Groups (ASGs)

### Phase 3: Routing
- [ ] Create all route tables per Section 7
- [ ] **Verify** RT-EW-Internal carries **no** route and that no route table names a spoke or platform VNet with next hop `Virtual Network` (Section 7.5)
- [ ] **Verify** RT-Spoke-Workloads carries **no** route for a hub prefix (Section 7.1)
- [ ] **Verify** `RT-GatewaySubnet` carries `To-NVA-Mgmt`, and that none of its routes covers the whole hub prefix or the GatewaySubnet range (Section 7.0)
- [ ] **Verify** from a spoke NIC (Effective routes / Network Watcher Next hop) that an inspector instance address and the DNS endpoint `10.0.1.68` resolve to the peering path, not to an inspector VIP (Section 7.1)
- [ ] **Verify** chain-segment route tables resolve hop-by-hop to the next element (incl. the Azure Firewall slot) per Section 19.5, `tests/run.js` automates this
- [ ] **Verify** RT-EW-Internal has BGP propagation **enabled** (required for on-prem return path)
- [ ] **Verify** RT-NS-External has BGP propagation **disabled**
- [ ] Associate route tables to subnets
- [ ] Verify BGP propagation settings per Section 8
- [ ] Test routing with traceroute/packet capture

### Phase 4: Network Security
- [ ] Create all NSGs per Section 9
- [ ] Verify AllowAzureLoadBalancer rules on all NVA subnets
- [ ] **Verify** the inspector NSGs: every transit rule has destination `Any`, and the lateral inspector admits the on-premises prefixes (Sections 9.3, 9.5)
- [ ] Azure Firewall with private endpoints: reach them through application rules, or force SNAT toward the private-endpoint subnets (Section 6.5)
- [ ] Associate NSGs to subnets (DNS Resolver subnets, see Section 12.5 for current guidance)
- [ ] Enable **VNet flow logs** (not NSG flow logs), **NSG flow logs are retired**: no *new* NSG flow logs can be created after 30 Jun 2025, and the feature retires 30 Sep 2027 ([retirement notice](https://azure.microsoft.com/updates/v2/Azure-NSG-flow-logs-Retirement)). Enable [VNet flow logs](https://learn.microsoft.com/en-us/azure/network-watcher/vnet-flow-logs-overview) at the **Hub and every spoke VNet** (one resource per VNet, no per-NSG/per-NIC duplication across the many subnets and NSGs in this design), and turn on **Traffic Analytics**. VNet flow logs additionally record **AVNM security-admin-rule** allow/deny (this design uses them, Section 12.7), plus gateway traffic and VNet-encryption status. Note `Subnet-DNS-Inbound/Outbound` (DNS Private Resolver) are **not** supported by flow logs, capture resolver-egress diagnostics on the NVA instead (Section 3.2.2). If migrating an existing estate, **disable NSG flow logs before enabling VNet flow logs** on the same workloads to avoid duplicate capture and cost.
- [ ] Configure ASG membership for VMs

### Phase 5: Spoke Deployment
- [ ] Reserve the spoke CIDR via the **IPAM API in the vending pipeline** at the requested T-shirt size (Section 4.1.1, Section 4.4), never hand-pick addresses
- [ ] **Lock the spoke** in the AzIP-Ranger design with the reserved range (Section 22.1.1), so later edits to the plan can never renumber a deployed VNet
- [ ] Create spoke VNet from the matching template (Section 4.2 Medium/Large, Section 4.2.1 Small) as a **single-prefix** VNet (Section 15.4), with the DDoS plan associated and `defaultOutboundAccess = false` on every subnet
- [ ] Peer spoke to hub, **explicitly set all flags per Section 4.3** (or let the AVNM hub-and-spoke connectivity configuration create it):
  - [ ] Spoke side: `UseRemoteGateways = true`, `AllowForwardedTraffic = true`, `AllowVirtualNetworkAccess = true`
  - [ ] Hub side: `AllowGatewayTransit = true`, `AllowForwardedTraffic = true`, `AllowVirtualNetworkAccess = true`
  - [ ] Confirm spoke does **not** also host its own VPN/ER gateway (mutually exclusive with `UseRemoteGateways = true`)
- [ ] Apply RT-Spoke-Workloads to all spoke subnets, verify it carries Internet, one route per platform VNet, other spokes and on-premises, and nothing for the hub (Section 7.1)
- [ ] **Vending step**: add the new spoke's exact-prefix route to every hub-side steering table (RT-GatewaySubnet, RT-NVA-Mgmt, RT-NS-External, RT-AzureFirewallSubnet where present), and remove it on decommission; at scale manage these via AVNM UDR configurations (Section 15.4)
- [ ] Apply appropriate NSGs to spoke subnets
- [ ] Configure Private Endpoints per Section 11
- [ ] **Set** `privateEndpointNetworkPolicies = Enabled` on PE subnets (or `NetworkSecurityGroupEnabled` if only NSG enforcement is needed)
- [ ] Online spokes only: deploy the application's **AppGW/WAF inside the spoke** (Section 1.2.2, Section 5 inbound note), never in the hub
  - [ ] Create `snet-appgw` from the Online template (Section 4.2) and associate `RT-Spoke-AppGateway`: the `RT-Spoke-Workloads` routes with the default route changed to `0.0.0.0/0 → Internet`, BGP propagation off (Section 7.9)
  - [ ] Apply `NSG-Spoke-AppGateway` (GatewayManager `65200-65535`, AzureLoadBalancer, listener ports; no outbound deny) and `NSG-Spoke-Web-Online` on the web tier (Sections 9.7, 9.10)
  - [ ] Verify the gateway resolves names through the hub DNS endpoint and that backend health shows Healthy, not Unknown
- [ ] Sandbox subscriptions: **no peering, no route table, no gateway** (Section 22.1.2); assign the *deny cross-subscription peering* policy and give the VNet its own NAT gateway for outbound

### Phase 6: DNS & Private Endpoint Resolution
- [ ] Create every Private DNS zone listed in Section 11.5.1 for the services in scope
- [ ] **Link every `privatelink.*` zone to the Hub VNet**: without this, PEs silently resolve to public IPs
- [ ] Configure spoke VNets to use `10.0.1.68` as their DNS server (custom DNS at VNet level)
- [ ] Configure DNS forwarding ruleset on the outbound endpoint for on-prem domains, and **link the ruleset to the Hub VNet** (spoke links are ignored because spokes use custom DNS, see Section 18.9)
- [ ] If a wildcard `.` forwarding rule exists in the ruleset, confirm the resolver and the ExpressRoute gateway are not constrained by the wildcard caveat in Section 3.2.1
- [ ] Configure on-prem DNS conditional forwarders → `10.0.1.68` for every `privatelink.*` zone in use (Section 11.5.3)
- [ ] Validate resolution from a spoke VM: `nslookup <pe-fqdn>` must return the **private** IP, not the public IP
- [ ] Validate resolution from on-prem: `nslookup <pe-fqdn>` from on-prem must also return the private IP

### Phase 7: Validation
- [ ] Test Internet outbound from spoke
- [ ] Test spoke-to-spoke communication (verify SNAT return path)
- [ ] Test spoke-to-on-premises communication (every documented on-prem prefix)
- [ ] Test on-premises-to-spoke communication (verify the EW NVA inspects, return path works)
- [ ] Test an on-premises admin session to an NVA management IP (both directions must cross the EW NVA, Section 7.0)
- [ ] Test platform-to-spoke communication
- [ ] Verify NVA inspection logs
- [ ] Verify symmetric routing (same NVA for request/response)
- [ ] Test ILB health probe functionality
- [ ] Validate DNS resolution for Private Endpoints (from spoke, hub, and on-prem)
- [ ] Verify SNAT is working for East-West traffic
- [ ] **Verify** no routing loops on NVA subnets
- [ ] Test DNS resolution from spokes to Azure Private DNS Zones
- [ ] Test DNS forwarding to on-premises DNS servers
- [ ] Effective routes on a spoke NIC show **no user route for a hub prefix**; a spoke reaches a domain controller through the East-West hop in both directions; DNS resolves from a spoke and from on-premises without a firewall rule (Section 3.4.1)

---

## 18. Troubleshooting Guide

### 18.1 ILB Health Probe Failures

**Symptom**: NVAs marked unhealthy, traffic not flowing

**Checklist**:
1. Verify `AllowAzureLoadBalancer` NSG rule exists (source: `AzureLoadBalancer` service tag)
2. Verify NVA is listening on probe port
3. Check NVA firewall allows probe traffic
4. Verify probe port matches ILB configuration

### 18.2 Asymmetric Routing / SNAT Return Failures

**Symptom**: Connections timeout, stateful inspection fails, ~50% packet loss in Active-Active

**Checklist**:
1. Verify HA Ports enabled on all ILBs
2. Verify RT-Spoke-Workloads has **no** route covering `10.0.5.0/24`: the reply to the NVA's SNAT address must follow the peering system route
3. Confirm SNAT is configured on East-West NVA for spoke-to-spoke traffic
4. Verify NVA SNATs to its internal interface IP (`10.0.5.x`)
5. Check BGP propagation is disabled where required
6. Verify NVA session tables

### 18.3 NVA Routing Loop (Sandwich Loop)

**Symptom**: Traffic loops indefinitely between NVA interfaces, TTL expires, no connectivity

**Checklist**:
1. Verify no route table on an NVA subnet sends a spoke or platform prefix back to that tier's own ILB
2. Verify RT-EW-Internal carries no route: the NVA delivers over the peering system routes (Section 7.5)
3. Verify the NVA's own routing table does not point spoke prefixes at the VIP
4. Use `traceroute` from NVA to spoke to confirm path

### 18.4 Spoke Cannot Reach Internet

**Checklist**:
1. Verify RT-Spoke-Workloads has `0.0.0.0/0` → `10.0.3.100`
2. Verify NSG allows outbound traffic
3. Verify NS NVA is healthy
4. Check NVA NAT configuration

### 18.5 Platform Cannot Reach Spokes

**Checklist**:
1. Verify the platform VNet's route table (RT-Platform-Identity / -Management / -Security) is applied to its subnets
2. Verify the destination spoke's **exact-prefix** route → `10.0.5.100` exists (a `/14` summary never fires, Section 7.6)
3. Verify EW NVA allows platform-to-spoke traffic
4. Check NSG-EW-Internal allows platform source IPs

### 18.6 Traffic Is Routed to the Inspector but Never Arrives

**Symptom**: effective routes point at the inspector, yet the NVA logs nothing, or only sessions started on-premises fail

**Checklist**:
1. Check the NSG of the NVA subnet in VNet flow logs: a routed packet keeps its real destination, so a rule whose destination is the NVA subnet never matches it (Sections 6.4, 9.3, 9.5)
2. Verify every transit rule has destination `Any` and a source that covers the sender
3. Verify `AllowFromOnPrem` on the lateral inspector: sessions started on-premises arrive with their on-premises address
4. Verify IP forwarding is enabled on the NVA NICs
5. Verify Floating IP matches the vendor's template. With it on, the appliance must own the frontend address (Section 6.4)
6. Verify the appliance answers the health probe from `168.63.129.16` through the NIC the probe arrived on (Section 6.8)

### 18.7 Azure Bastion Deployment Fails

**Symptom**: Bastion deployment or connectivity fails

**Checklist**:
1. Verify NSG-Bastion has all required rules (Section 9.1)
2. Verify subnet name is exactly `AzureBastionSubnet`
3. Verify subnet size is at least /26
4. Check no UDR is associated with AzureBastionSubnet
5. Verify all outbound rules allow required destinations

### 18.8 DNS Private Resolver Deployment Fails

**Symptom**: Cannot create inbound or outbound endpoints

**Checklist**:
1. Verify subnets are delegated to `Microsoft.Network/dnsResolvers`
2. Confirm DNS Resolver subnets have **no NSG attached** (this design omits them by choice); if one was attached experimentally, remove it and retry before debugging further
3. Verify no other resources exist in the delegated subnets
4. Verify subnet size is at least /28
5. Verify subnets are not IPv6-enabled
6. Verify inbound and outbound endpoints use separate subnets
7. Verify the VNet does not have encryption enabled

### 18.9 DNS Resolution Not Working from Spokes

**Symptom**: VMs cannot resolve Azure Private DNS Zone records

**Checklist**:
1. Verify spoke VNet DNS servers point to DNS Resolver inbound endpoint IP (`10.0.1.68`)
2. Verify Private DNS Zones are linked to Hub VNet
3. Verify the DNS forwarding ruleset is linked to the **Hub VNet** (the VNet hosting the resolver). Linking it to spoke VNets has **no effect** here: per the resolver's documented query process, a VNet configured with **custom DNS servers** (as all spokes are, pointing at `10.0.1.68`) does **not** consult its own ruleset links, the query is processed by the ruleset linked to the resolver's VNet.
4. Check that no route table is associated with the DNS subnets and that no spoke route covers the hub (DNS is reached directly, Section 3.2.2)

### 18.10 Private Endpoint NSG Rules Not Working

**Symptom**: NSG rules on Private Endpoint subnet are ignored

**Checklist**:
1. Verify `privateEndpointNetworkPolicies` is set to **Enabled** on the subnet
2. If set to **Disabled**, NSG rules will not be enforced on Private Endpoint traffic
3. Update subnet properties and re-test

### 18.11 Private Endpoint Unreachable Through Azure Firewall

**Symptom**: a client in another VNet or on-premises cannot reach a private endpoint, although the firewall rule allows it

**Checklist**:
1. Check which rule type allowed the flow: a network rule keeps the client's address, an application rule source-NATs
2. With network rules, force SNAT toward the private-endpoint subnets in the Firewall Policy (Section 6.5)
3. Verify the private-endpoint NSG admits `AzureFirewallSubnet` (rule 100, Section 11.3)
4. Verify `privateEndpointNetworkPolicies` is **Enabled**, so the route to the firewall applies

### 18.12 Flows Through a Chained Azure Firewall Open Halfway and Reset

**Symptom**: with Azure Firewall chained into the East-West or the single tier, connections between spokes or to on-premises start and then reset; the firewall log shows the request and no reply

**Checklist**:
1. Verify Private IP ranges (SNAT) on the Firewall Policy is `255.255.255.255/32`: without it the reply returns to the hop before the firewall and goes around it (Section 20)
2. Verify the firewall is not the first hop of that chain: its own route table would send replies for a workload on to the next hop (Section 20)
3. Verify no route covers `AzureFirewallSubnet` itself: replies are addressed to a firewall instance, not to the firewall's private IP
4. Check effective routes on both sides: traffic in both directions must pass through the same firewall
