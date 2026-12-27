#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 126, part 1: relay_lab.sh OUTPUT_DIR NUMBER MEAN_PAGE_KB ORDERS_PER_HOUR MINUTES. Three containers on a network with no way out; recorded at the box.
set -u; HERE=$(cd "$(dirname "$0")" && pwd); O=$1; X=$2; W=n126$X; I=hplab108/login; mkdir -p "$O"; O=$(cd "$O" && pwd); N=10.126.$X
clean(){ docker rm -f shops126$X box126$X oper126$X >/dev/null 2>&1; docker network rm $W >/dev/null 2>&1; }; clean; trap clean EXIT
docker network create --internal --subnet $N.0/24 $W >/dev/null
for x in shops:2 box:3 oper:4; do docker run -d --init --name ${x%:*}126$X --network $W --ip $N.${x#*:} --cap-add NET_ADMIN --cap-add NET_RAW -v "$HERE":/l:ro -v "$O":/o --entrypoint sleep -u 0 $I $(($5 * 60 + 300)) >/dev/null || exit 1; docker exec ${x%:*}126$X python3 -I /l/attacks118/nooffload.py; done
docker exec box126$X python3 -c "import socket;socket.create_connection(('1.1.1.1',80),2)" 2>/dev/null && { echo "the lab has a way out: stop"; exit 1; }
docker exec shops126$X sh -c "for i in \$(seq 101 150); do ip addr add $N.\$i/24 dev eth0; done"
docker exec -d shops126$X python3 -I /l/relay_lab.py shops
docker exec -d box126$X tcpdump -i eth0 -s 64 -B 32768 -w /o/relay$X.pcap tcp; sleep 1
docker exec oper126$X python3 -I /l/relay_lab.py operator $N $3 $4 $5 $X & P=$!; sleep 2
docker exec -d box126$X python3 -I /l/relay_lab.py box $N.4; wait $P
docker exec box126$X pkill -INT tcpdump; sleep 1; ls -l "$O/relay$X.pcap"
