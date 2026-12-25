# Environment

Recorded 2026-12-24 (UTC) during phase 1 reconnaissance. Addresses are placeholders; see [README](README.md#identifiers).

## Source

| | |
|---|---|
| Repository | `hookprobe` (public) |
| Commit | `8aa47b83f4fbbe1812d77be42665b62bdc4f35dd` (origin/main, 2026-12-24 20:23Z) |
| Kernel workspace | `os/kernel/` (one nightly `no_std` Cargo workspace) |

## Assessment workstation (Raspberry Pi 4)

| | |
|---|---|
| Hostname | bench Pi 4 |
| OS | Debian GNU/Linux 13 (trixie), Raspberry Pi OS |
| Kernel | Linux 6.18.50+rpt-rpi-v8, aarch64 |
| `eth0` | `<ws-mgmt-ip>`, management LAN (reached from the dev host) |
| `wlan0` | Onboard BCM43455 (brcmfmac), associated to `<target-ssid>` as `<ws-lan-ip>`; also has a SLAAC address in the bench IPv6 prefix |
| `wlan1` | USB RTL8811AU dongle, owned by the receive-only Wi-Fi sensor (`pi4-wsensor`); **not used by this assessment** |
| Routes | Default via the management gateway (metric 100) and via `<target-lan-ip>` on `wlan0` (metric 600) |
| Tools present | tcpdump 4.99.5, tshark 4.4.19, nmap, curl, openssl, dig, iperf3, python3, nc |
| Tools missing | Scapy, hping3, ncat |
| Privilege | Interactive sudo (password from the operator, never stored), plus a scoped NOPASSWD rule for the sensor services |

## Target (bench CM5)

| | |
|---|---|
| Hardware | Raspberry Pi CM5 on the bench carrier |
| Software | heqk (the image on the unit is normally a lens image that collects for a research window) |
| LAN identity | `<target-lan-ip>`, MAC `<target-lan-mac>`; also the IPv6 router on the LAN (RA + DHCPv6) |
| Management | Mission Control over HTTPS at `<target-mgmt-ip>` on the management VLAN |
| Path from the workstation | One 802.11 hop: the Pi 4 is a station on the CM5's own AP; the CM5 relays and inspects client traffic (no bridge) |
| Reachability | IPv4 ICMP echo 3/3, RTT avg 21.5 ms; IPv6 link-local echo 2/2, RTT avg 1.4 ms (test RC-01, 2026-12-24 20:40Z, measured during a 100 Mbit/s iperf3 load from another session; the v4/v6 difference is an observation, not a finding) |
| Build kind | Not yet confirmed from the device (development vs shipping). Pending a read of the version endpoint after the bench window. |

## Bench state during phase 1

The kernel session ran a 30-minute trial from 2026-12-24 20:30Z, then started its 24-hour thermal
release gate (REL-06) at 21:01Z, running to about 2026-12-25 21:45Z, with steady iperf3/HTTP/DNS load
through the AP from the Pi 4's `wlan0`. During that window this assessment sends **no** traffic through `wlan0` or to the target
and runs no captures on the Pi.

Before the run was known, tests RC-00 to RC-02 (20:39–20:42Z) ran during the 30-minute trial, not
the 24-hour run. The kernel session noted them and says nothing was spoiled. The capture holds only the REL-06
iperf3 flow, so it says nothing about the target's own traffic. It will be repeated after the run.
