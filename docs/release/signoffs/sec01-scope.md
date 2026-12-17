# Sign-off: SEC-01, parsers in isolated EL0 servers (ADR 0050 D4), scope

Approved-by: homepods (operator)
Date: 2026-12-17
Decision: SEC-01 is accepted as re-scoped in `tools/release-gate/items.txt`. ADR 0050 D4 steps 1 (TLS + HTTP), 2a (Shield DNS), 2b (DHCP server), 3 (WAN DHCP/RA/DHCPv6/PPPoE/PPP), 5a (EAPOL-Key + RSNE) and 5 (WPA2 4-way, SAE, PMKSA and the keys in el0-wpa, in-kernel keying compiled out of shipping) are done and metal-proven. Step 4 (Noise) and the fixed-format reply handlers (SNTP, ARP, ICMP) stay in the kernel by the operator decision of 2026-11-11 (identity key custody).
Evidence: `docs/design/heqk-gate-status.md` C1 (ADR 0065 D4.3/D6 realized on metal); ADR 0050; ADR 0065.

The operator gave this approval in the kernel session on 2026-12-17 ("accept sign off"). The file was written by the
agent from that approval; the operator's merge of this file is the sign-off (`docs/release/signoffs/README.md`).
