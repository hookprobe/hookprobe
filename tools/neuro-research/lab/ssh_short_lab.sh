#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 121, question 3: ssh_short_lab.sh OUTPUT_DIR [REPEATS] [DELAY_MS each way] [NUMBER, for runs side by side]. Failed and real SSH connections between two of our own
# containers on a network with no way out. One server port per case, so a capture needs no labels.
set -u; HERE=$(cd "$(dirname "$0")" && pwd); O=$1; N=${2:-15}; D=${3:-0}; X=${4:-1}; S=s121$X; C=c121$X; W=n121$X; I=hplab108/login; mkdir -p "$O"; O=$(cd "$O" && pwd)
clean(){ docker rm -f $S $C >/dev/null 2>&1; docker network rm $W >/dev/null 2>&1; }; clean; trap clean EXIT
docker network create --internal --subnet 10.121.$X.0/24 $W >/dev/null
for x in $S:2 $C:3; do docker run -d --init --name ${x%:*} --network $W --ip 10.121.$X.${x#*:} --cap-add NET_ADMIN --cap-add NET_RAW -v "$HERE/attacks118":/l:ro -v "$O":/o --entrypoint sleep $I 900 >/dev/null; docker exec -u 0 ${x%:*} python3 -I /l/nooffload.py; [ $D = 0 ] || docker run --rm --network container:${x%:*} --cap-add NET_ADMIN --entrypoint tc -u 0 $I qdisc add dev eth0 root netem delay ${D}ms 3ms || exit 1; done
docker exec $C sh -c 'timeout 3 python3 -c "import socket;socket.create_connection((\"1.1.1.1\",80),2)" 2>/dev/null && exit 1 || exit 0' || { echo "the lab has a way out: stop"; exit 1; }
PW=$(head -c 12 /dev/urandom | base64 | tr -d '/+=')
docker exec -u 0 $C sh -c 'mkdir -p /root/.ssh; ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id; ssh-keygen -q -t rsa -b 3072 -N "" -f /root/.ssh/rsa; cat /root/.ssh/*.pub' > "$O/pub"
docker exec -u 0 -e PW="$PW" $S sh -c 'useradd -m -s /bin/sh t121; echo "t121:$PW" | chpasswd; mkdir -p /run/sshd ~t121/.ssh; cp /o/pub ~t121/.ssh/authorized_keys; chown -R t121 ~t121/.ssh; chmod 700 ~t121/.ssh; chmod 600 ~t121/.ssh/authorized_keys; ssh-keygen -A >/dev/null; P=""; for p in $(seq 2201 2216); do P="$P -p $p"; done; /usr/sbin/sshd -4 $P -o MaxStartups=300 -o MaxSessions=50 -o PasswordAuthentication=yes -o PubkeyAuthentication=yes; for i in $(seq 1 200); do head -c 200 /dev/urandom | base64 > ~t121/f$i; done'
sleep 1; docker exec -u 0 $S pgrep -f 'sshd.*listener' >/dev/null || { echo 'the server did not start: stop'; exit 1; }   # sshd takes 16 sockets at most
docker exec -d -u 0 $S tcpdump -i eth0 -s 96 -B 32768 -w /o/lab.pcap 'tcp portrange 2201-2216'; sleep 1
docker exec -u 0 -e PW="$PW" -e N="$N" -e X="$X" $C bash -c '
H=t121@10.121.$X.2; Q="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"; K="$Q -i /root/.ssh/id -o IdentitiesOnly=yes"; C="-o KexAlgorithms=curve25519-sha256"
P="$Q -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1"; head -c 1000 /dev/urandom > /tmp/k1; head -c 1000000 /dev/urandom > /tmp/m1; seq -f "wrong%g" 1 $N > /tmp/w
r(){ for i in $(seq $N); do eval "$1" >/dev/null 2>&1 </dev/null; echo "$?"; done | sort | uniq -c | tr "\n" " " | sed "s/^/$2 exit codes: /"; echo; }
r "sshpass -p no ssh $P -p 2201 $H true" bad_password &
r "sshpass -p no ssh $P $C -p 2202 $H true" bad_password_small_kex &
r "timeout 5 python3 -c \"import socket;s=socket.create_connection((\\\"10.121.$X.2\\\",2203),4);s.recv(99);s.close()\"" port_check &
r "ssh-keyscan -T 4 -t ed25519 -p 2215 10.121.$X.2" key_scan &
r "timeout 20 ssh $K -p 2216 -W 127.0.0.1:1 $H" ok_refused_forward &
( hydra -I -t 4 -l t121 -P /tmp/w ssh://10.121.$X.2:2204 >/dev/null 2>&1; echo "hydra exit $?" ) &
r "ssh $Q -i /root/.ssh/none -o PasswordAuthentication=no -p 2205 $H true" no_key &
r "sshpass -p $PW ssh $P -p 2206 $H true" ok_password_true &
r "ssh $K -p 2207 $H true" ok_key_true &
r "ssh $K $C -p 2208 $H true" ok_key_small_kex_true &
r "sshpass -p $PW ssh $P $C -p 2209 $H true" ok_password_small_kex_true &
r "ssh $K -tt -p 2210 $H \"ls; sleep 1; id\"" ok_terminal &
r "scp $K -P 2211 /tmp/k1 $H:k1" ok_copy_1kB &
r "scp $K -P 2212 /tmp/m1 $H:m1" ok_copy_1MB &
r "ssh $K -p 2213 $H \"ls -l; tar c f1 f2 f3\"" ok_backup_small &
r "ssh $K $C -p 2214 $H \"test -f f1\"" ok_monitor_check &
wait'
sleep 1; docker exec -u 0 $S pkill -INT tcpdump; sleep 1; rm -f "$O/pub"; ls -l "$O"
