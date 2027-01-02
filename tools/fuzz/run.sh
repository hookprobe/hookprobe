#!/usr/bin/env bash
# tools/fuzz/run.sh [seconds-per-target] — coverage-guided libFuzzer runs over the host-buildable heqk
# parsers (the `hal` crate: POLICY.TXT, WAN.TXT, frame facts / VLAN tags, SDIO glom, the A/B OTA slot derivation) and `boot-abi` (the signed-image verifier). The kernel-crate parsers
# network-facing parsers run from the SAME source files via tools/fuzz/heqk-kernel (HTTP request + form bodies, DNS
# wire, TLS ClientHello / JA4, frame classifier), and tools/fuzz/heqk-securechannel the control channel's record layer
# (W4 rekey); fixed-layout MAC-verified stores stay with the in-kernel [P-fuzz].
# Needs: nightly + `cargo install cargo-fuzz`. Exit 1 on any crash (the reproducer stays in artifacts/).
set -u
T="${1:-60}"; FUZZ="$(cd "$(dirname "$0")" && pwd)"
# A target fuzzes on one core. In CI (a machine of its own) as many run at a time as there are cores; elsewhere one,
# unless FUZZ_JOBS says otherwise. Each still gets its full time.
JOBS="${FUZZ_JOBS:-}"; [ -n "$JOBS" ] || { JOBS=1; [ -z "${CI:-}" ] || JOBS="$(nproc)"; }
FAILED="$(mktemp)"; trap 'rm -f "$FAILED"' EXIT
# rustup installs a missing toolchain on first use. Once, here: several targets doing it at the same time break it.
cargo +nightly --version || { echo "FUZZ: FAIL (no nightly toolchain)"; exit 1; }

# fuzz_one <crate dir> <target> <max_len> [seed dir]: run one target; on failure say whether it CRASHED or did not
# BUILD / start, and print the lines that show why. (The kernel / boot-abi / securechannel targets used to print only
# "crash or build error — see /tmp/...", a file CI never shows: #1264 was a build break triaged as "unknown".)
# A seed dir, when given, is a second corpus libFuzzer reads and never writes to.
fuzz_one() {
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
  fuzz_target "$@" &
}
fuzz_target() {
  local dir=$1 t=$2 ml=$3 seeds=${4:-} log="/tmp/heqk-fuzz-$2.log"
  mkdir -p "$FUZZ/$dir/corpus/$t"
  if (cd "$FUZZ/$dir" && cargo +nightly fuzz run --fuzz-dir . "$t" "corpus/$t" ${seeds:+"$seeds"} -- -max_total_time="$T" -max_len="$ml") > "$log" 2>&1; then
    echo "  ok   $t: $(grep -oE 'Done [0-9]+ runs' "$log" | tail -1)"
  elif grep -qE "panicked at|SUMMARY: libFuzzer|deadly signal" "$log"; then
    echo "  FAIL $t (crash — reproducer in tools/fuzz/$dir/artifacts/$t/)"; grep -E "panicked at|SUMMARY" "$log" | head -3; echo "$t" >> "$FAILED"
  else
    # Not a crash: the harness did not build or libFuzzer did not start. Say so instead of crying "crash".
    echo "  FAIL $t (build/setup error, not a crash)"; grep -E "^error|^ *--> |could not|No such file" "$log" | head -8; echo "$t" >> "$FAILED"
  fi
}

for t in policy wan_cfg frame_facts glom sdpcm_hdr el0_ring wpa_keyer abslot dhcp_wire pppoe_disc ppp_ctl eapol_wire mgmt_records wpa_auth sae_wire rsn_assoc sta_info workload bcdc_reply el0_wifi_msgs; do
  ml=4096; [ "$t" = abslot ] && ml=32768   # abslot spans 64 sectors
  [ "$t" = workload ] && ml=16384   # an HQW1 package carries 7,920 B of signatures
  fuzz_one heqk-hal "$t" "$ml"
done
# the OS-update / boot verifier (boot_abi::verify: header gates, streamed digest, Ed25519 + SLH-DSA, SVN floor)
fuzz_one heqk-boot-abi payload_header 8192
# the firmware DTB reader HBoot uses for platform discovery (boot_abi::fdt — ADR 0061 D1, ADR 0062 T0)
fuzz_one heqk-boot-abi fdt_parse 131072
# the kernel crate's network-facing parsers (same source files, #[path]) — SEC-02; owner_journal = A9 (journal replay)
# p0_node = the Conductor's P0 node on untrusted capability/request bytes (ADR 0071, kernel/src/p0node.rs)
for t in http_req dns_wire tls_hello frame_meta cfg_bundle owner_journal p0_node; do
  fuzz_one heqk-kernel "$t" 4096
done
# the control channel's record layer (securechannel.rs: rekey epochs, replay windows, key retirement) — W4
fuzz_one heqk-securechannel record_rx 4096
# a passkey registration / sign-in as a hostile browser could send it (os/kernel/passkey, ADR 0092)
fuzz_one heqk-passkey passkey 2048
# a customer's chain of signed identity changes as a tampered database could return it (os/kernel/idlog, ADR 0092 D9)
fuzz_one heqk-passkey idlog 3072
# what a taken-over connector answers, and what it is asked (os/kernel/idstore, ADR 0092 D9)
fuzz_one heqk-passkey idstore 6144
# a whole customer's sign-in against a database in an attacker's hands, with power cuts (os/kernel/idhost, ADR 0092 D9)
fuzz_one heqk-passkey idhost 2048
# what a visitor of a public website sends, and a package of its pages (os/kernel/site)
fuzz_one heqk-site request 4096
fuzz_one heqk-site package 8192
fuzz_one heqk-inbox form 16384
# ADR 0089 D7 / KN-7: a client's QUIC Initials (hal::quicinit: header, AEAD, CRYPTO reassembly) into tlshello (JA4 'q')
fuzz_one heqk-kernel quic_initial 8192
# Receive-only RF sensing (os/rf; backlog R0-2 and "malformed event inputs"): the Remote ID message decoder, the
# readers that lift a Remote ID payload out of Bluetooth reports and Wi-Fi frames, the ingest path behind them with
# its state, and the DJI DroneID decoder. The properties are os/rf/rf-fuzz, which os/rf's own tests also run with a
# fixed seed. The seed corpus is not stored: rf-fuzz's `seeds` example writes it (made-up bytes, no recording).
if (cd "$FUZZ/../../os/rf" && cargo run -q --locked -p rf-fuzz --example seeds -- "$FUZZ/heqk-rf/seeds") > /tmp/heqk-fuzz-rf-seeds.log 2>&1; then
  for t in rid_message rid_framing dji_droneid ais_line adsb_frame burst_list spectra correlate iq_samples emitter_area update_store track_pair clock_life airtime airtime_meter graph_ledger band_lookup node_exchange heard_by_both peer_clock two_nodes node_restarts station_peers channel_occupancy channel_change tracks_several aircraft_samples ship_samples channel_cut droneid_levels droneid_samples navigation_health; do
    fuzz_one heqk-rf "$t" 4096 "seeds/$t"                 # burst_list: a list of bursts before the sorter and the hop detectors;
  done                                                    # spectra: frames of spectra through the whole path to events;
                                                          # correlate: firings, frames and spans through the stage that forms hypotheses;
                                                          # iq_samples: a recording of complex samples, in four formats, from its bytes on;
                                                          # emitter_area: stations and bursts through the arithmetic that says where an emitter is;
                                                          # update_store: a sensor unit's life through the update rules and their two-copy store;
                                                          # track_pair: two position reports of one sender through the track check;
                                                          # clock_life: a sensor's clock through the estimate of common time evidence is stamped with;
                                                          # airtime: a receiver's slices through the tally of time on air within an hour;
                                                          # airtime_meter: made-up spectra through the meter that counts that time from them;
                                                          # graph_ledger: records as writes to the model of the evidence graph's tables;
                                                          # band_lookup: spans looked up in the band plan;
                                                          # node_exchange: two nodes telling each other what they measured;
                                                          # heard_by_both: what two nodes measured at once;
                                                          # peer_clock: how a peer's clock lies to this node's;
                                                          # two_nodes: two whole nodes and a peer that lies;
                                                          # node_restarts: a node whose power goes in any write;
                                                          # station_peers: a node with its store and three peers in the same places;
                                                          # channel_occupancy: energy readings of the sixteen 802.15.4 channels, window after window;
                                                          # channel_change: what the shares of those channels show, window after window;
                                                          # tracks_several: position reports of several senders, paired and counted;
                                                          # aircraft_samples: samples at 1090 MHz, and frames put on air by the check;
                                                          # ship_samples: samples of a ship channel, and messages put on air by the check;
                                                          # channel_cut: one channel cut out of the samples of a band;
                                                          # droneid_levels: the levels of a DroneID burst through its error-correcting code;
                                                          # droneid_samples: samples of the band one is in, and bursts put on air by the check;
                                                          # navigation_health: the serial line of a navigation module, and what is said of it
  for t in rid_ingest radio_environment sensor_ingest sensor_command sensor_detect; do
    fuzz_one heqk-rf "$t" 8192 "seeds/$t"                 # a sequence of events, each with its own bytes
  done
  # These three hold their checks in the target itself and have no seeds: each makes valid input out of any bytes.
  for t in adsl_packet adsl_samples own_clients; do
    fuzz_one heqk-rf "$t" 4096                            # adsl_packet: a light aircraft's packet at 868 MHz;
  done                                                    # adsl_samples: samples of its channel, and packets put on air by the target;
                                                          # own_clients: joins, leaves and resets, and a watch that starts again
else
  echo "  FAIL heqk-rf (the seed corpus could not be written, not a crash)"; grep -E "^error|^ *--> |could not|No such file" /tmp/heqk-fuzz-rf-seeds.log | head -8; echo seeds >> "$FAILED"
fi
wait
if [ -s "$FAILED" ]; then echo "FUZZ: FAIL ($(sort "$FAILED" | tr '\n' ' '))"; exit 1; fi
echo "FUZZ: PASS (${T}s per target, $JOBS at a time)"
