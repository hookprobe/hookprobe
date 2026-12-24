#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 108 attack lab: local login brute force vs heavy ordinary login use, for the G1 separability test.
# Everything runs in the doc 64 Colima VM on the Mac, on ONE internal Docker network (no internet). One target
# container runs sshd + vsftpd; each device is a private source. A capture sidecar shares the TARGET netns and
# records every flow to ports 22/21 (what the box sees in front of the servers). Raw pcap + manifest stay in
# ~/.cache/hookprobe-neuro/m108. Password lists are GENERATED here (never a list a package ships); no payload text
# is committed. Labels are by construction, written to manifest.json for m108_score.py.
set -euo pipefail
L=~/.cache/hookprobe-neuro/lab
export PATH="$L/bin:$PATH" COLIMA_HOME="$L/colima-home"
export DOCKER_HOST="unix://$COLIMA_HOME/default/docker.sock"
M=~/.cache/hookprobe-neuro/m108; PCAP="$M/pcap"; mkdir -p "$PCAP"
IMG=hplab108/login
NET=m108net; SUBNET=172.31.63.0/24; TGT=172.31.63.10
DUR_ATTACK="${DUR_ATTACK:-1500}"     # seconds a tool runs (>= 5 windows of 300 s)
DUR_BENIGN="${DUR_BENIGN:-3300}"     # benign runs across both attack stages
NPW="${NPW:-6000}"                   # generated password-list length

say(){ printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
clean(){ docker ps -aq --filter "name=m108-" | xargs -r docker rm -f >/dev/null 2>&1 || true; }
netup(){ docker network inspect $NET >/dev/null 2>&1 || docker network create --internal --subnet $SUBNET $NET; }

# --- generated, licence-clean password list (never a packaged wordlist) ---
mkpw(){ python3 - "$1" "$NPW" <<'PY'
import sys,random
random.seed(108)
out,n=sys.argv[1],int(sys.argv[2])
syl="ba ro ki mo lu ta ne si fa zu pe gi".split()
with open(out,"w") as f:
    for i in range(n):
        w="".join(random.choice(syl) for _ in range(3))+str(random.randint(10,99))
        f.write(w+"\n")
    f.write("labpass\n")   # the one real account password, last, so a full sweep still ends
PY
}

target_up(){
  clean; netup
  mkdir -p "$M/tgt"
  # one container, sshd + vsftpd, a single lab account; permissive (high MaxStartups, no FTP client cap) so an
  # aggressive device can exceed the class L floor, as against a default-config real server. sshd stays the
  # foreground keeper; vsftpd runs in the background and the container survives if it dies.
  docker run -d --name m108-tgt --network $NET --ip $TGT "$IMG" sh -c '
    useradd -m -s /bin/sh labuser 2>/dev/null || true; echo "labuser:labpass" | chpasswd
    mkdir -p /run/sshd /srv/ftp && chown labuser /srv/ftp
    sed -i "s/^#\?PasswordAuthentication.*/PasswordAuthentication yes/;s/^#\?PermitRootLogin.*/PermitRootLogin no/" /etc/ssh/sshd_config
    printf "MaxStartups 800:30:1000\nMaxSessions 200\n" >> /etc/ssh/sshd_config
    printf "listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nwrite_enable=YES\nseccomp_sandbox=NO\nallow_writeable_chroot=YES\nmax_clients=0\nmax_per_ip=0\npasv_min_port=30000\npasv_max_port=30200\n" > /etc/vsftpd.conf
    /usr/sbin/sshd
    /usr/sbin/vsftpd /etc/vsftpd.conf &
    exec tail -f /dev/null' >/dev/null
  sleep 5
}
startcap(){ # startcap <tag>
  docker rm -f m108-cap >/dev/null 2>&1 || true
  docker run -d --name m108-cap --network "container:m108-tgt" -v "$PCAP:/cap" "$IMG" \
    tcpdump -i eth0 -s96 -U -w "/cap/$1.pcap" 'tcp port 22 or tcp port 21' >/dev/null
  sleep 2
}
stopcap(){ docker stop m108-cap >/dev/null 2>&1 || true; docker rm m108-cap >/dev/null 2>&1 || true; }

# --- one harmful device: P parallel tool processes (ssh + ftp) in a loop for DUR_ATTACK seconds ---
PAR="${PAR:-4}"
dev_hydra(){ local ip=$1; docker run -d --name "m108-$2" --network $NET --ip "$ip" -v "$M/tgt:/w" "$IMG" sh -c "
  end=\$((\$(date +%s)+$DUR_ATTACK)); while [ \$(date +%s) -lt \$end ]; do
    for i in \$(seq $PAR); do hydra -l labuser -P /w/pw.txt -t 48 -o /dev/null $TGT ssh >/dev/null 2>&1 & done
    for i in \$(seq $PAR); do hydra -l labuser -P /w/pw.txt -t 48 -o /dev/null $TGT ftp >/dev/null 2>&1 & done
    wait; done" >/dev/null; }
dev_medusa(){ local ip=$1; docker run -d --name "m108-$2" --network $NET --ip "$ip" -v "$M/tgt:/w" "$IMG" sh -c "
  end=\$((\$(date +%s)+$DUR_ATTACK)); while [ \$(date +%s) -lt \$end ]; do
    for i in \$(seq $PAR); do medusa -h $TGT -u labuser -P /w/pw.txt -M ssh -t 16 >/dev/null 2>&1 & done
    for i in \$(seq $PAR); do medusa -h $TGT -u labuser -P /w/pw.txt -M ftp -t 16 >/dev/null 2>&1 & done
    wait; done" >/dev/null; }
dev_ncrack(){ local ip=$1; docker run -d --name "m108-$2" --network $NET --ip "$ip" -v "$M/tgt:/w" "$IMG" sh -c "
  end=\$((\$(date +%s)+$DUR_ATTACK)); while [ \$(date +%s) -lt \$end ]; do
    for i in \$(seq $PAR); do ncrack --connection-limit 150 -g cl=80,cr=0 -u labuser -P /w/pw.txt $TGT:22 >/dev/null 2>&1 & done
    for i in \$(seq $PAR); do ncrack --connection-limit 150 -g cl=80,cr=0 -u labuser -P /w/pw.txt $TGT:21 >/dev/null 2>&1 & done
    wait; done" >/dev/null; }
dev_patator(){ local ip=$1; docker run -d --name "m108-$2" --network $NET --ip "$ip" -v "$M/tgt:/w" "$IMG" sh -c "
  end=\$((\$(date +%s)+$DUR_ATTACK)); while [ \$(date +%s) -lt \$end ]; do
    for i in \$(seq $PAR); do patator ssh_login host=$TGT user=labuser password=FILE0 0=/w/pw.txt -t 16 -x ignore:fgrep=failed >/dev/null 2>&1 & done
    for i in \$(seq $PAR); do patator ftp_login host=$TGT user=labuser password=FILE0 0=/w/pw.txt -t 16 -x ignore:fgrep=denied >/dev/null 2>&1 & done
    wait; done" >/dev/null; }

# --- one harmless device: heavy ordinary use, parallel so the flow COUNT alone cannot separate it from an attack ---
dev_admin(){ local ip=$1; docker run -d --name "m108-$2" --network $NET --ip "$ip" "$IMG" sh -c "
  end=\$((\$(date +%s)+$DUR_BENIGN)); while [ \$(date +%s) -lt \$end ]; do
    for i in \$(seq $((PAR*2))); do sshpass -p labpass ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 labuser@$TGT 'uptime; df -h; ps' >/dev/null 2>&1 & done
    wait; done" >/dev/null; }
dev_monitor(){ local ip=$1; docker run -d --name "m108-$2" --network $NET --ip "$ip" "$IMG" sh -c "
  end=\$((\$(date +%s)+$DUR_BENIGN)); while [ \$(date +%s) -lt \$end ]; do
    for i in \$(seq $((PAR*4))); do nc -w2 $TGT 22 </dev/null >/dev/null 2>&1 & nc -w2 $TGT 21 </dev/null >/dev/null 2>&1 & done
    wait; done" >/dev/null; }
dev_backup(){ local ip=$1; docker run -d --name "m108-$2" --network $NET --ip "$ip" "$IMG" sh -c "
  head -c 2000000 /dev/urandom > /tmp/f.bin
  end=\$((\$(date +%s)+$DUR_BENIGN)); while [ \$(date +%s) -lt \$end ]; do
    for i in \$(seq $((PAR+2))); do sshpass -p labpass sftp -o StrictHostKeyChecking=no labuser@$TGT >/dev/null 2>&1 <<SFTP &
put /tmp/f.bin r\$i.bin
get r\$i.bin /tmp/b\$i.bin
SFTP
    done; wait; done" >/dev/null; }
dev_poll(){ local ip=$1; docker run -d --name "m108-$2" --network $NET --ip "$ip" "$IMG" sh -c "
  end=\$((\$(date +%s)+$DUR_BENIGN)); while [ \$(date +%s) -lt \$end ]; do
    sshpass -p labpass ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 labuser@$TGT true >/dev/null 2>&1 || true
    sleep 1
  done" >/dev/null; }

run(){
  target_up; mkpw "$M/tgt/pw.txt"; startcap run1
  say "benign devices (both stages) up"
  dev_admin 172.31.63.101 b-admin1;  dev_monitor 172.31.63.102 b-monitor1
  dev_backup 172.31.63.103 b-backup1; dev_poll   172.31.63.104 b-poll1
  dev_admin 172.31.63.111 b-admin2;  dev_monitor 172.31.63.112 b-monitor2
  dev_backup 172.31.63.113 b-backup2; dev_poll   172.31.63.114 b-poll2
  say "stage 1 harmful: hydra x2, medusa x2"
  dev_hydra 172.31.63.21 a-hydra1; dev_hydra 172.31.63.22 a-hydra2
  dev_medusa 172.31.63.23 a-medusa1; dev_medusa 172.31.63.24 a-medusa2
  sleep "$DUR_ATTACK"; docker ps -aq --filter 'name=m108-a-' | xargs -r docker rm -f >/dev/null 2>&1 || true
  say "stage 2 harmful: ncrack x2, patator x2"
  dev_ncrack 172.31.63.31 a-ncrack1; dev_ncrack 172.31.63.32 a-ncrack2
  dev_patator 172.31.63.33 a-patator1; dev_patator 172.31.63.34 a-patator2
  sleep "$DUR_ATTACK"
  say "stopping"
  docker ps -aq --filter 'name=m108-a-' --filter 'name=m108-b-' | xargs -r docker rm -f >/dev/null 2>&1 || true
  stopcap; docker rm -f m108-tgt >/dev/null 2>&1 || true
  # manifest
  python3 - > "$M/pcap/manifest.json" <<'PY'
import json
dev={}
def put(ip,harmful,stage,kind): dev["172.31.63.%d"%ip]={"harmful":harmful,"stage":stage,"kind":kind}
put(21,True,1,"hydra"); put(22,True,1,"hydra"); put(23,True,1,"medusa"); put(24,True,1,"medusa")
put(31,True,2,"ncrack"); put(32,True,2,"ncrack"); put(33,True,2,"patator"); put(34,True,2,"patator")
for s,base in ((1,100),(2,110)):
    put(base+1,False,s,"admin"); put(base+2,False,s,"monitor")
    put(base+3,False,s,"backup"); put(base+4,False,s,"poll")
json.dump({"captures":["run1.pcap"],"devices":dev},open("/dev/stdout","w"),indent=1)
PY
  say "manifest written; pcap at $PCAP/run1.pcap"
}

case "${1:-run}" in
  run) run ;;
  clean) clean; docker network rm $NET >/dev/null 2>&1 || true ;;
  *) echo "usage: $0 [run|clean]"; exit 2 ;;
esac
