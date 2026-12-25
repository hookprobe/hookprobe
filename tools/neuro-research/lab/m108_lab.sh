#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 108 attack lab (v7, amendment 2): local login brute force vs heavy ordinary login use.
#   m108_lab.sh run <name>     two stages of DUR seconds each, aligned to 300 s windows -> pcap/<name>.pcap
#   m108_lab.sh check <name>   the same with DUR=240 and no alignment, for rates only
#   m108_lab.sh clean
# One internal Docker /16 in the doc 64 Colima VM, no internet. Devices on 172.31.63.0/24, target on 172.31.64.10, so
# doc 107's same-/24 rule keeps the flows. All containers are created before stage 1; each device works only in its
# own stage. --init reaps finished processes: without it v3 to v6 piled up dead sshd processes until the VM's limit.
# Run it detached (nohup): it must outlive the shell that started it. Raw captures stay in the cache.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
L=~/.cache/hookprobe-neuro/lab
export PATH="$L/bin:$PATH" COLIMA_HOME="$L/colima-home" DOCKER_HOST="unix://$L/colima-home/default/docker.sock"
M=~/.cache/hookprobe-neuro/m108; PCAP="$M/pcap"; W="$M/tgt"; mkdir -p "$PCAP" "$W"
IMG=hplab108/login; NET=m108net; SUBNET=172.31.0.0/16; TGT=172.31.64.10
MODE="${1:-}"; NAME="${2:-}"; GAP=300; DUR="${DUR:-3000}"
S1="21:hydra 22:hydra 23:medusa 24:medusa 101:admin 102:fetch 103:backup 104:ftpsync 105:monitor"
S2="31:ncrack 32:ncrack 33:patator 34:patator 111:admin 112:fetch 113:backup 114:ftpsync 115:monitor"

say(){ printf '%s %s\n' "$(date -u +%FT%TZ)" "$*"; }
clean(){ docker ps -aq --filter name=m108- | while read -r c; do docker rm -f "$c" >/dev/null; done; }
[ "$MODE" = clean ] && { clean; docker network rm $NET >/dev/null 2>&1 || true; exit 0; }
[ "$MODE" = run ] || [ "$MODE" = check ] && [ -n "$NAME" ] || { echo "usage: $0 run|check <name> | clean"; exit 2; }
[ -e "$PCAP/$NAME.pcap" ] && { echo "refused: $NAME.pcap exists"; exit 1; }
[ "$MODE" = check ] && { DUR=240; GAP=30; }

clean
cur=$(docker network inspect $NET --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null || true)
[ "$cur" = "$SUBNET" ] || { docker network rm $NET >/dev/null 2>&1 || true; docker network create --internal --subnet $SUBNET $NET >/dev/null; }
cp "$HERE/m108_device.py" "$W/"
python3 - "$W/pw.txt" <<'PY'
import sys, random
random.seed(108)
syl = "ba ro ki mo lu ta ne si fa zu pe gi".split()
open(sys.argv[1], "w").write("".join("".join(random.choice(syl) for _ in range(3)) + str(random.randint(10, 99)) + "\n" for _ in range(6000)))
PY
docker run -d --init --oom-score-adj -900 --name m108-tgt --network $NET --ip $TGT $IMG sh -c '
  useradd -m -s /bin/sh labuser; echo "labuser:labpass" | chpasswd
  mkdir -p /run/sshd /var/run/vsftpd/empty /srv/lab && head -c 50000 /dev/urandom > /srv/lab/report.bin && chmod 644 /srv/lab/report.bin
  sed -i "s/^#\?PasswordAuthentication.*/PasswordAuthentication yes/" /etc/ssh/sshd_config
  printf "MaxStartups 2000:30:5000\nLoginGraceTime 30\n" >> /etc/ssh/sshd_config
  printf "listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nwrite_enable=YES\nseccomp_sandbox=NO\nmax_clients=0\nmax_per_ip=0\npasv_min_port=30000\npasv_max_port=32000\n" > /etc/vsftpd.conf
  /usr/sbin/sshd; /usr/sbin/vsftpd /etc/vsftpd.conf & exec sleep infinity' >/dev/null
sleep 5
docker run -d --init --oom-score-adj -900 --name m108-cap --network container:m108-tgt -v "$PCAP:/cap" $IMG \
  tcpdump -i eth0 -B 65536 -s96 -w "/cap/$NAME.pcap" 'tcp port 22 or tcp port 21' >/dev/null

T0=$(( $(date +%s) + 60 )); [ "$MODE" = run ] && T0=$(( (T0 / 300 + 1) * 300 ))
E0=$((T0 + DUR)); T1=$((E0 + GAP)); E1=$((T1 + DUR))
dev(){ docker run -d --init --name "m108-d$1" --network $NET --ip "172.31.63.$1" -v "$W:/w:ro" $IMG python3 /w/m108_device.py "$2" $TGT "$3" "$4" >/dev/null; }
for d in $S1; do dev "${d%%:*}" "${d##*:}" $T0 $E0; done
for d in $S2; do dev "${d%%:*}" "${d##*:}" $T1 $E1; done
python3 - "$NAME" "$S1" "$S2" > "$PCAP/$NAME.manifest.json" <<'PY'
import json, sys
bad = {"hydra", "medusa", "ncrack", "patator"}
dev = {"172.31.63." + d.split(":")[0]: {"harmful": d.split(":")[1] in bad, "stage": s, "kind": d.split(":")[1]}
       for s in (1, 2) for d in sys.argv[1 + s].split()}
print(json.dumps({"captures": [sys.argv[1] + ".pcap"], "devices": dev}, indent=1))
PY
say "$MODE $NAME: stage 1 $T0-$E0, stage 2 $T1-$E1, containers $(docker ps -q --filter name=m108- | wc -l | tr -d ' ')"
while [ "$(date +%s)" -lt $((E1 + 15)) ]; do
  sleep 60
  [ -n "$(docker ps -q --filter name=m108-cap)" ] || { say "ABORT: the capture died"; clean; exit 1; }
  say "target: $(docker exec m108-tgt sh -c 'echo "tasks $(cut -d" " -f4 /proc/loadavg) load $(cut -d" " -f1 /proc/loadavg) dead $(ps ax -o stat | grep -c Z)"' 2>&1 || true)"
done
docker stop -t 60 m108-cap >/dev/null; docker logs m108-cap 2>&1 | grep -E 'captured|dropped' || true
for d in $S1 $S2; do echo "d${d%%:*} $(docker logs "m108-d${d%%:*}" 2>&1 | tail -1)"; done
chmod 444 "$PCAP/$NAME.pcap" "$PCAP/$NAME.manifest.json"
(cd "$PCAP" && shasum -a 256 "$NAME.pcap" "$NAME.manifest.json") | tee "$PCAP/$NAME.sha256"
clean; say "done"
