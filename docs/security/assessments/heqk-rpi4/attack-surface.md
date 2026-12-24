# Attack surface

Source analysis at `8aa47b83f`, **shipping feature set only** (`tools/ci/shipping-features.txt`:
`hboot,apmc,wifi-bigtx,appersist,wpa3,neuro,ari,emmchs,gem-async-tx,smp,conring,idle-deep,ctl-kick-fast,credit-probe,eth1-rx-ack,cleanroom-drivers`).
Nothing on this page has been confirmed on metal yet. The earlier Pi 4 assessment found only TCP
80/443 open from the LAN (T-LAN1, [pi4-assessment](../../pi4-assessment.md)).

**Not in shipping builds:** quictap, httplens, storsvc (TCP 7443), htplive, lanbridge, wasmhost,
wifi-core, the hsh UART shell (`hsh-dev`, which release builds refuse), wifi-inject.

## Listeners and responders

| Service | Port / protocol | Reachable from | Code | Auth |
|---|---|---|---|---|
| Mission Control HTTP (308 to HTTPS once a certificate exists) | TCP 80, 16 sockets | Management VLAN after the `mgmt in` ACL; Wi-Fi LAN only in setup mode (`mc_wifi`, no management VLAN) | `kernel/src/mcserve.rs:41,369,502`; `http.rs:371-411` | `GET /login`, `POST /api/login`, `POST /api/logout`, `GET /api/health` are open; everything else needs a session |
| Mission Control HTTPS (rustls in EL0 `el0-tlshost`) | TCP 443, 8 TLS slots + 8 held SYNs | Same | `mcserve.rs:42,380,1274-1460`; `hal/src/tlsabi.rs:47` | Same; owner writes also need Origin == Host, a CSRF token, a sequence number, and sometimes re-auth |
| DHCP server (128 leases, shared by Wi-Fi and wired `eth1`) | UDP 67 | Wi-Fi LAN, `eth1` | `arch-aarch64/src/cyw43.rs:6041-6103`; `dhcpd.rs`; parsing in EL0 lansvc | None |
| ARP for the AP address | ARP | Wi-Fi LAN, `eth1` | `cyw43.rs:6046-6056`; also fed to the Mission Control stack at `main.rs:5709-5713` (H-05) | None |
| Proxy-ARP / station relay (mDNS, SSDP, LLMNR, NS) | L2 | Wi-Fi LAN | `apcore.rs:1698-1739`; `lanrelay.rs` | Lease-checked |
| ICMP echo to the AP | ICMP | Wi-Fi LAN, `eth1` | `apcore.rs:893-918` | Lease binding |
| Shield DNS (answers blocked names, NAT-redirects the rest) | UDP 53; TCP 53/853 handling | Wi-Fi LAN, IPv4 only | `shield.rs:870-960` | None |
| mDNS responder (own names) | UDP 5353 | Wi-Fi LAN in setup mode; management after the ACL | `main.rs:5733-5739`; `mdnsresp.rs` | None |
| IPv6 LAN router (RS→RA, NS, echo) | ICMPv6 | Wi-Fi LAN when a prefix is delegated | `arch-aarch64/src/ip6lan.rs:492-596` | First-come SAVI, max 8 per MAC |
| SNTP client | UDP 40123 → 123 | Node | `mcserve.rs:278,624-668` | Nonce + server match, unauthenticated time |
| WAN: DHCPv4, DHCPv6-PD, RA, PPPoE, SNTP | Various | WAN | `wanntp.rs`; EL0 lansvc parsers | — |
| G19 Noise tunnel | UDP 7654/7655, only from the configured PoP | WAN | `g19.rs:25-26,502-517` | Noise IK + pinned PoP key; off unless a signed `tunnel` line exists |
| Alert webhook (outbound plain HTTP, HMAC body) | TCP to owner-set ip:port | LAN or management | `alerthook.rs:13` | n/a |

The WAN side serves nothing to Mission Control: `wan_in_new` (`apcore.rs:544`) applies policy and
rate-limited rejects only.

## Ingress datapath (Wi-Fi client, IPv4)

1. `cyw43::ap_poll` (`cyw43.rs:5889`): SDPCM header, Ethernet offset from the frame; EAPOL to the key handshake.
2. `ApEvent::Data` (`main.rs:5667`):
   - observe-only taps;
   - `apcore::lan_l2_ids` (ARP/VLAN to the IDS);
   - `ap_handle_data` (ARP for us, DHCP);
   - discovery;
   - ARP to the Mission Control node;
   - then exactly one of `station_relay`, `client6` or `client4`.
3. `client4` (`apcore.rs:855`):
   1. lease binding `binding_ok(MAC, src IP)`;
   2. `net::parse`;
   3. `packet::verdict_lan`, the detection tiers in `packet.rs:377-513`, then `verdict.rs:418 decide`;
   4. Mission Control, echo, relay;
   5. `forward4`.
4. `forward4` (`apcore.rs:270`), in order:
   - policy `in` → route → `out`;
   - refuse-to-self (A-03), upstream-private block (A-01);
   - ADR 0053 hold → device policy → exfil (observe) → Shield;
   - NAT `outbound_redirect`.
5. IPv6: `client6` (`apcore.rs:1453`) → `ip6lan::on_lan` → WAN. **It skips the hold and device-policy steps (F-03).**
6. Wired `eth1`: same lease table and `client4`. Without `lanbridge` there is no port/MAC ownership check (`main.rs:5994`); N4 is pending.

## Parsers on the path

| Parser | Where | Fuzzed? |
|---|---|---|
| Ethernet / VLAN (≤ 3 tags, more fail closed) | `net.rs:302-322`, `packet.rs:160` | yes (`tools/fuzz`) |
| IPv4 (IHL, total length, fragments) | `net.rs:358` | yes |
| IPv6 + ≤ 8 extension headers + fragment | `net.rs:400` | yes |
| DNS question / names (16 backward jumps, ≤ 253 B) | `dnswire.rs:7-106` | yes |
| TLS ClientHello (single segment; SNI capped at 64 B and filtered) | `tlshello.rs:105-256` | yes |
| QUIC Initial (bench only) | `hal/src/quicinit.rs` | yes |
| DHCP, PPPoE, SDPCM/BCDC, EAPOL/RSN/SAE (hal wire) | `hal/src/*` | yes |
| apcore fixed-offset readers, NAT, Shield framing, mDNS responder, ND/DHCP watchers, lanrelay, ip6lan, HTTP request | various | **no** |

## Fixed tables one LAN client can reach

| Table | Size / eviction | Per-client limit | Code |
|---|---|---|---|
| NAT mappings | 4096; linear-probe index of 8192; 32-slot sweep, then LRU | **none** (F-05) | `nat.rs:19,121-158,236-295` |
| DHCP leases | 128; offered-not-acked reclaimed after 60 s | none | `dhcpd.rs:12-16,103-135` |
| IPv6 neighbours | 64; never evicts an active binding | 8 per MAC | `ip6lan.rs:18-22,237-276` |
| IPv6 flows | 256; LRU; idle 600 s | none | `ip6lan.rs:23-25,332-351` |
| Mission Control sockets | 16 HTTP + 8 HTTPS + 8 held SYNs | none | `mcserve.rs:37-51,1122` |
| Login throttle | 16 source slots, 5/min each, 60/min global | partial (F-06) | `mcauth.rs:138-185` |
| Rate / flow / scan meters | direct-mapped, a collision resets the slot | none | `ratelimit.rs:24,276` |
| JA4 seen-ring, Shield stats | 64 / 256, global | none | `ja4.rs:160`; `shield.rs:1036-1038` |
