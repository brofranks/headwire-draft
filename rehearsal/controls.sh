#!/bin/bash
set -euo pipefail
umask 077
bin="$RUNNER_TEMP/headwire_v0.4.0-rc.2_linux_amd64/headwire"
if [[ $1 == prepare ]]; then
    tar -xzf release/*linux_amd64.tar.gz -C "$RUNNER_TEMP"
    "$bin" genkey > "$RUNNER_TEMP/key"
    "$bin" pubkey < "$RUNNER_TEMP/key" > public.txt
    "$bin" discokey < "$RUNNER_TEMP/key" >> public.txt
    exit
fi
mapfile -t peer < <(tr -d '\r' <peer/public.txt)
conf="$RUNNER_TEMP/main.conf"
cat > "$conf" <<CONF
[Interface]
Address = 100.64.0.2/32, fd7a:115c:a1e0:44::2/128
PrivateKey = $(cat "$RUNNER_TEMP/key")
HomeDERP = 1
[DERPRegion]
ID = 1
Nodes = tc301a.ipn.dev
[Peer]
PublicKey = ${peer[0]}
DiscoKey = ${peer[1]}
AllowedIPs = 100.64.0.1/32, fd7a:115c:a1e0:44::1/128
HomeDERP = 1
CONF
"$bin" check "$conf"
rm "$RUNNER_TEMP/key"
sudo "$bin" run "$conf" > "$RUNNER_TEMP/log" 2>&1 &
pid=$!
trap 'sudo kill "$pid"; rm -f "$conf"; tail -18 "$RUNNER_TEMP/log"' EXIT
timeout 60 bash -c 'until ip -4 a show headwire0 2>/dev/null|grep -q 100.64.0.2; do sleep .25; done'
python3 -u rehearsal/controls.py 2
