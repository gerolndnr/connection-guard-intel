# Sources (Phase 0 review, 6 October 2026)

Each source is fetched without a key. `redistribute` (in `intel/sources.py`) says whether its data may go into the published lists. Sources that are not cleared are used for evaluation only (`--all`).

| Source | Category | Terms as published | Redistribute |
| --- | --- | --- | --- |
| Tor bulk exit list (check.torproject.org) | TOR | Published by the Tor Project so that services can identify Tor exits | yes |
| Tor Project CollecTor exit lists, one snapshot per day of the last 3 days (collector.torproject.org/recent/exit-lists) | TOR | Published by the Tor Project for research and for identifying Tor exits | yes (added 7 Oct 2026) |
| Apple iCloud Private Relay egress ranges | RELAY | Published by Apple so that services can recognise Private Relay (RFC 8805 geofeed); no licence text | yes |
| Cloudflare WARP and Gateway egress: RIPEstat announced prefixes of AS13335 inside 104.28.0.0/14 and 2a09:bac0::/29 | RELAY | RIPE NCC routing data, free with attribution. Cloudflare publishes no WARP list; it repurposed 104.28.0.0/14 for Gateway and WARP when it took the block out of its CDN ranges (2021). Cloudflare's CDN ranges (cloudflare.com/ips) are never included. Added 7 Oct 2026 | yes |
| AWS ip-ranges.json, Google Cloud cloud.json, Oracle public_ip_ranges.json | HOSTING | Published by the providers for firewall and routing use | yes |
| DigitalOcean, Linode/Akamai geofeeds | HOSTING | RFC 8805 self-published geofeeds, meant for public consumption | yes |
| RIPEstat announced prefixes (RIS) for the hosting ASNs in `HOSTING_ASNS` | HOSTING | RIPE NCC, free with attribution | yes |
| RIPEstat announced prefixes for `VPN_OPERATOR_ASNS` | VPN (`operator-asn`) | RIPE NCC routing data; ownership by the VPN operator from public records | yes |
| Mullvad relays API | VPN | Public API used by its apps; no licence text | yes (owner decision, 6 Oct 2026) |
| NordVPN servers API | VPN | Undocumented public API used by its apps; no licence text | yes (owner decision, 6 Oct 2026) |
| IVPN servers.json | VPN | Public list used by its open-source apps; no licence text | yes (owner decision, 6 Oct 2026) |
| PIA server list | VPN | Public list used by its apps; no licence text | yes (owner decision, 6 Oct 2026) |
| Surfshark clusters (host names, resolved by DNS) | VPN | Public list used by its apps; no licence text | yes (owner decision, 6 Oct 2026) |
| AirVPN status API | VPN | Public status API, no licence text | yes (owner decision, 6 Oct 2026; added 7 Oct) |
| Windscribe server list | VPN | Public list used by its apps, no licence text | yes (added 7 Oct 2026) |
| IPVanish OpenVPN configuration archive (host names, resolved by DNS) | VPN | Public download, no licence text | yes (added 7 Oct 2026) |
| IPVanish via gluetun-servers (`pkg/servers/ipvanish.json`), because IPVanish answers GitHub's build runners with 403 | VPN | MIT licence (gluetun) | yes (added 7 Nov 2026). Measured on 7 Nov: 1,873 addresses, 1,861 of them also in the archive's 3,597 |
| PrivadoVPN OpenVPN configuration archive (host names, resolved by DNS) | VPN | Public download, no licence text | yes (added 7 Oct 2026) |
| OVPN server API | VPN | Public API used by its apps, no licence text | yes (added 7 Oct 2026) |
| AzireVPN locations (pool host names, resolved by DNS) | VPN | Public API, no licence text | yes (added 7 Oct 2026) |
| PrivateVPN, vpn.ac, FastestVPN server pages (host names, resolved by DNS) | VPN | Public web pages, no licence text | yes (added 7 Oct 2026) |
| WorldVPN server page (printed addresses and host names, resolved by DNS) | VPN | Public web page; footer "All Rights Reserved", no reuse terms. Only the addresses are taken | yes (added 13 Oct 2026, owner decision) |
| gluetun-servers (github.com/qdm12/gluetun-servers, `pkg/servers/<provider>.json`) for CyberGhost, ExpressVPN, Giganews, ProtonVPN, PureVPN, SlickVPN, TorGuard, VPN Unlimited, VPNSecure and VyprVPN: host names resolved by DNS, plus the recorded addresses while the provider file is at most 120 days old | VPN | MIT licence; the gluetun project's own collection of the operators' public server data | yes (added 25 Oct 2026). Measured on 25 Oct: 9,333 addresses, 3,352 not yet in the VPN list, 0 of the 310 benchmark negatives hit. HideMyAss parsed empty and is left out |
| Certificate Transparency logs (crt.sh, CertSpotter) | VPN | Public logs | not used (tested 25 Oct 2026): operators use wildcard certificates (`*.pointtoserver.com`, `*.hideservers.net`), so the logs name few servers; crt.sh answered 502 for most queries and CertSpotter allows 10 unauthenticated queries an hour, too few for a daily build |
| NymVPN exit-gateway directory (mainnet-node-status-api.nymtech.cc `/dvpn/v1/directory/gateways/exit`) | VPN | Public directory used by the NymVPN apps, no licence text. The gateways are run by independent node operators; each listed address is a live NymVPN exit | yes (added 27 Nov 2026, same safeguards as the operator lists). Gateways the directory places in a residential network (`asn.kind`, 35 of 492 on 28 Nov 2026) run on someone's home connection: they go to the P2P label with exact addresses, no /64 |
| X4BNet lists_vpn (github.com/X4BNet/lists_vpn) | VPN | No licence file | partly (27 Nov 2026): its reviewed VPN operator ASNs (`input/vpn/ASN.txt`) are in `VPN_OPERATOR_ASNS`, and its PIA data comes from the original collection (next row). Its finished lists are not used: besides that list they add every network whose name contains "VPN", which catches companies (Delta Air Lines' B2B VPN, Nomura, Kirkland & Ellis, a police academy, Comserv PNG). Their Cloudflare, Fastly and Frontier entries are not the problem: those blocks are VPN sub-leases or WARP, already in `vpn.txt` or `relay.txt`. The genuine VPN networks among the keyword matches are taken over individually (Hosting and operator ASNs) |
| Lars-/PIA-servers `export.csv` (PIA server addresses collected from PIA's rotating DNS, with the time each was last seen; addresses seen in the last 14 days) | VPN | No licence | yes (added 27 Nov 2026, owner decision: quality, not terms). Counts as PIA, not as a second operator, for the dense-ASN rule |
| ipapi.is public table of observed VPN exits (ipapi.is/vpn-exit-nodes.html; commercial providers seen in the last 7 days; Mysterium, VPN Gate, Urban VPN and Hola are left out because their exits are users' home connections, and so are exits the table attributes to a carrier's customer NAT pool) | VPN | ipapi.is terms forbid redistribution and matching for third parties | yes (added 27 Nov 2026, owner decision: quality, not terms). Does not count as an operator for the dense-ASN rule |
| Mudfish node status page (mudfish.net/server/status; host names `node-<country>-<id>.mudfish.net`, resolved by DNS) | BOOSTER | Public page, no licence text; robots.txt allows it | yes (added 25 Oct 2026). 654 nodes, 640 addresses |
| RIPEstat announced prefixes for `MOBILE_ASNS` (18 mobile-only carriers, holder names checked on RIPEstat) | MOBILE | RIPE NCC, free with attribution | yes (added 25 Oct 2026). Carriers whose network also serves fixed lines are left out |
| Connection Guard network signals (`api.connectionguard.net/v1/intel/signals.json`) | SHARED | Our own data: prefixes and counts only, published by the cloud for prefixes that at least 3 sources and 10 accounts report (privacy policy, section 4.6) | evaluation only until measured (plan, phase 5). A prefix whose servers' own rules let in more than 10 % of its logins is left out |
| ExitLag, NoPing, WTFast, GearUP | BOOSTER | No public server list found (25 Oct 2026) | – |
| Proton logicals | VPN | Needs a Proton login since 2026 ("Invalid access token"); we use no accounts and imitate no app. ProtonVPN is covered by Proton AG's VPN networks (below) and the hosting rules | no |
| VPN Gate public server list (vpngate.net/api/iphone, University of Tsukuba; servers up right now) | P2P | Public API used by VPN Gate clients, no licence text | yes (added 28 Nov 2026, owner decision): volunteers' home connections that rotate, so a label of their own (`p2p.txt`), exact addresses only |
| ipapi.is public table of observed VPN exits, peer-to-peer providers (Mysterium, VPN Gate, Urban VPN, Hola; seen in the last 3 days) | P2P | as above | yes (added 28 Nov 2026, owner decision). Exact addresses, no /64 around IPv6 exits. P2P addresses inside a relay or mobile network are left out, because blocking a carrier-grade NAT address hits other players |
| Vultr geofeed | HOSTING | To be added (TLS chain issue on the test machine only) | – |

## Operator server lists

Addresses are facts, but in the EU a server list can be protected as a database (sui generis database right). The owner decided on 6 October 2026 to include the lists, with these safeguards:

- Only addresses are published; names, locations and keys are not.
- Attribution per operator, in each list's header.
- Takedown: an operator who objects writes to legal@connectionguard.net, and its source is switched off with the next build.

Without these lists, VPN detection drops from 97 % to 10 % on the benchmark dataset (see README).

## Inference

A published list covers only the servers an operator names, and other services rent the same data centres. Three rules extend the lists, and none of them ever reaches outside a published hosting range:

- **/24:** a hosting /24 with at least one published VPN server.
- **/22:** a hosting /22 with at least two such /24s.
- **VPN-dominated hosting network:** a hosting ASN in which at least **four** different VPN operators publish servers counts as VPN as a whole. This is the owner's decision of 7 October 2026. The networks marked this way are listed in each `manifest.json` under `inference.dense_asns`, with the operators found in them. Networks that may also serve business or consumer customers are excluded (`DENSE_ASN_EXCLUDE`). NymVPN's exit gateways and the ipapi.is exit table do not count as an operator for this rule (`DENSE_ASN_IGNORE_SOURCES`): independent node operators run Nym's gateways, and the ipapi.is table mixes many providers in one source. They count for the /24 and /22 rules.

The rules were chosen by leaving each of the 14 operators out of the build in turn and measuring how many of its servers the others still find (README).

## Hosting and operator ASNs

`HOSTING_ASNS` and `VPN_OPERATOR_ASNS` are reviewed by hand. Rules:

- No consumer ISP belongs on either list.
- An operator ASN needs public evidence that the VPN operator runs the network:
  - AS209854 Cyberzone S.A. is Surfshark's operating company.
  - AS39351 31173 Services AB is Mullvad's.
  - AS136787, AS147049, AS207137 and AS141039 PacketHub S.A. belong to Nord Security.
  - AS62651, AS140952 and AS22781 Strong Technology LLC run StrongVPN and IPVanish (Ziff Davis), whose published servers sit there.
  - AS209103, AS199218 and AS208172 are registered to Proton AG as "ProtonVPN", "ProtonVPN-2" and "PV-HOSTED" (RIPE). AS62371, Proton's mail and company network, is not listed.

    A one-off spot check on 7 October 2026 resolved 176 ProtonVPN entry servers from the host names in its configuration files (30 countries). Nothing was published from it. Before Proton's networks were added, 82 % of those servers were already on the list, through the hosting rules (M247, Datacamp); with them, 89 %.
  - AS22363 Powerhouse Management, Inc. (ARIN registrant) and AS40861 Paradise Networks LLC (administrative contact "Powerhouse Management Admin") run VyprVPN: every VyprVPN server in its published list (gluetun) sits in these two networks, checked 27 November 2026. Powerhouse Management owns VyprVPN. AS40861's routing contact is the IPXO support team, so its prefixes are checked again if they start to appear under another holder.
  - From X4BNet lists_vpn's reviewed list (`input/vpn/ASN.txt`, with issue links), checked on RIPEstat on 27 November 2026: AS216025 Mullvad VPN AB, AS398391 Perimeter 81 (Check Point SASE), AS20448 Peace Communications (VPNtranet), AS32751 Nuclearfallout Enterprises (Octovpn), AS401401 and AS401720 Unredacted, AS200373 and AS198571 3xK Tech (PlainProxies), AS207957 SERV.HOST, AS397282 Castle VPN, AS27683 VPN de Mexico, AS218908 SSS VPN Technical, AS208765 Bullet Proof VPN and AS219329 Flash Edge (Flashproxy). Also from its keyword matches, checked by holder name on RIPEstat on 28 November 2026: AS214879 SkyVPN, AS214234 RoomVPN, AS203619 IVPN Limited, AS209827 InfosecVPN, AS62635 VPNWholesaler (Webistics), AS394104 IPLockVPN (Westdata) and AS60729 Torservers.net. Left out: companies whose network name only contains "VPN" (see the X4BNet row), AS152208 AOSVPN (an insurance institute's network) and AS46868 VPNET INC (business not confirmed). The listed ASNs that announce no prefixes (Privado VPN AS50525, Mullvad AS197141, SUYOU VPN, FREE VPN GLOBAL, Free VPN One, Gaming VPN) are left out until they do.
- The hosting ASNs added on 27 November 2026 come from where commercial VPN exits without a published server list sit (Speedify, X-VPN, TunnelBear, Planet VPN and others), taken from ipapi.is's public table of observed exits (now also a source, see above). Each network was checked by name and by its self-declared type on PeeringDB. Left out were networks that call themselves Cable/DSL/ISP (Packet Exchange, Seflow, ReadyIDC, HongKong Global Network), transit carriers (Cogent, GTT), research and government networks, leasing platforms (IPXON) and networks whose business could not be confirmed (Trunk Networks, Network Edge, Data Bridge, Cyber Data).
- The hosting ASNs added on 7 October 2026 come from where the 14 published server lists actually sit (bgp.tools prefix table), reviewed by name. Transit carriers (Cogent, GTT) and a consumer ISP (Afrihost) were left out.

## Open proxies (added 7 October 2026)

`proxy.txt` takes an address when public proxy lists of at least two different maintainers name it on the same day, and keeps it for 7 days. Addresses inside a RELAY range are never listed. Only the address is published, never the port.

[PaperStream Intel](https://paperstream.dev/api) supplements that list with its signed
offline snapshot of public open proxies. PaperStream names
[monosans/proxy-list](https://github.com/monosans/proxy-list) (MIT) as an upstream proxy source.
The build verifies the publisher's Ed25519 signature and accepts the snapshot for up
to 72 hours from its database build time. Only `proxy: true` with the `open-proxy`
reason contributes. The build imports individual addresses, including small runs of
adjacent addresses the database explicitly groups, and excludes relay, mobile and
gaming-booster networks. It imports no community reports, VPN or hosting flags, or
other fields and does not add these observations to the seven-day history.
This is supplementary evidence, not an independent second vote for monosans.

| List | Licence | Published |
| --- | --- | --- |
| monosans/proxy-list | MIT | yes (added 27 Nov 2026) |
| proxifly/free-proxy-list | GPL-3.0 | yes (added 27 Nov 2026, owner decision) |
| jetkai/proxy-list | MIT | yes |
| clarketm/proxy-list | MIT | yes |
| sunny9577/proxy-scraper | MIT | yes |
| ErcinDedeoglu/proxies | MIT | yes |
| TheSpeedX/PROXY-List, ShiftyTR/Proxy-List, hookzof/socks5_list, roosterkid/openproxylist, mmpx12/proxy-list, zloi-user/hideip.me, prxchk/proxy-list | no licence published | yes (owner decision, 7 Oct 2026) |
| MuRongPIG/Proxy-Master | GPL-3.0 | yes (owner decision, 7 Oct 2026) |
| proxyscrape free API | commercial service, terms not reviewed | yes (owner decision, 7 Oct 2026) |

With the MIT lists alone, 4,590 addresses met the two-maintainer rule on 7 October 2026, because most addresses come from one maintainer (ErcinDedeoglu). With all twelve maintainers, 31,905 did, and the benchmark's proxy cohort went from 17 to 68 of 100 listed, with no home or mobile address listed.

monosans and proxifly are used since 27 November 2026. Until then they were left out because mc-antivpn-bench builds its proxy cohort from them (with vakhov), so Intel's proxy coverage on that cohort was not circular. The owner decided that product quality comes first: these are checked lists and among the ones bot tools load. Since then Intel's result on the benchmark's proxy cohort is circular, and the benchmark says so. vakhov is not used because its lists have not changed since February 2026.
