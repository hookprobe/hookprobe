#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# lab.sh OUTPUT_DIR BATCH_FILE   (needs: docker build -t hplab118/kali .)
# Doc 118 virtual lab: attacks between our own containers. Two internal networks (no way out): "home" 10.99.0.0/24 and a stand-in internet 45.99.0.0/24.
# The addresses 45.99.0.x exist only inside this lab: both networks are created with --internal and it is checked before any attack.
set -u; HERE=$(cd "$(dirname "$0")" && pwd); K=hplab118/kali; T=hplab/tcpdump; O=$1; [ -f "${2:-}" ] || { echo "usage: lab.sh OUTPUT_DIR BATCH_FILE"; exit 2; }; mkdir -p "$O"; O=$(cd "$O" && pwd)
R="docker run -d --init --label hplab118=1"
clean(){ docker ps -aq --filter label=hplab118=1 | xargs -r docker rm -f >/dev/null; docker network rm h118 w118 >/dev/null 2>&1; }
clean; trap clean EXIT
docker network create --internal --subnet 10.99.0.0/24 --gateway 10.99.0.254 h118 >/dev/null; docker network create --internal --subnet 45.99.0.0/24 --gateway 45.99.0.254 w118 >/dev/null
$R --name r118 --network h118 --ip 10.99.0.1 --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 $K sleep 3600 >/dev/null; docker network connect --ip 45.99.0.1 w118 r118
prep(){ # default route through our router, and no merged frames (the capture must show what is on the wire)
 docker run --rm --network container:$1 --cap-add NET_ADMIN --entrypoint sh $T -c "ip route del default 2>/dev/null; ${2:+ip route add default via $2}" >/dev/null 2>&1
 docker run --rm --network container:$1 --cap-add NET_ADMIN -v $HERE:/l:ro $K python3 -I /l/nooffload.py; }
prep r118
h(){ $R --name $1 --network h118 --ip 10.99.0.$2 --cap-add NET_RAW --cap-add NET_ADMIN -v $HERE:/l:ro ${5:-} $3 ${4:-sleep 3600} >/dev/null; prep $1 10.99.0.1; }
$R --name inet118 --network w118 --ip 45.99.0.10 -v $HERE:/l:ro $K python3 -I /l/inet.py >/dev/null; prep inet118 45.99.0.1
SSHD="sh -c 'useradd -m tester; echo tester:$(head -c 12 /dev/urandom | base64) | chpasswd; mkdir -p /run/sshd; ssh-keygen -A >/dev/null; exec /usr/sbin/sshd -D'"
for i in 20 21 22 23 24 25 26 27 28 29; do eval "$R --name s$i --network h118 --ip 10.99.0.$i $K $SSHD" >/dev/null; done
for i in 20 21 22 23 24 25 26 27 28 29; do prep s$i 10.99.0.1 & done; wait
$R --name dvwa118 --network h118 --ip 10.99.0.30 vulnerables/web-dvwa >/dev/null; prep dvwa118 10.99.0.1
docker exec r118 sh -c 'curl -s -m 3 -o /dev/null http://1.1.1.1 && exit 1 || exit 0' || { echo 'the lab has a way out: stop'; exit 1; }; docker run --rm --network h118 $K sh -c "curl -s -m 3 -o /dev/null http://${LAN_PROBE:-192.0.2.1} && exit 1 || exit 0" || { echo 'the lab has a way out: stop'; exit 1; }; echo 'no way out: ok'
B=br-$(docker network inspect -f '{{.Id}}' h118 | cut -c1-12); $R --name cap118 --network host --cap-add NET_RAW --cap-add NET_ADMIN -v "$O":/o $T tcpdump -i $B -s0 -B 65536 -w /o/all.pcap >/dev/null; sleep 2
n=100; : > "$O/who.tsv"
a(){ n=$((n+1)); printf '%s\t10.99.0.%s\n' $1 $n >> "$O/who.tsv"; h $1 $n $K; ( docker exec $1 sh -c "$2" > "$O/$1.log" 2>&1; echo "rc=$?" >> "$O/$1.log" ) & }
W=45.99.0.10; V=10.99.0.20
. "$2"
wait $(jobs -p); sleep 2; docker logs cap118 >/dev/null 2>&1; docker kill -s INT cap118 >/dev/null; sleep 2; docker logs cap118 2>&1 | grep -i packets; ls -la "$O/all.pcap"; for f in "$O"/*.log; do echo "$(basename $f .log): $(tail -1 $f)"; done
