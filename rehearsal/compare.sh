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
Address = 100.64.0.2/32
PrivateKey = $(cat "$RUNNER_TEMP/key")
HomeDERP = 1
[DERPRegion]
ID = 1
Nodes = tc301a.ipn.dev
[Peer]
PublicKey = ${peer[0]}
DiscoKey = ${peer[1]}
AllowedIPs = 100.64.0.1/32
HomeDERP = 1
CONF
"$bin" check "$conf"
rm "$RUNNER_TEMP/key"
sudo "$bin" run "$conf" > "$RUNNER_TEMP/log" 2>&1 &
pid=$!
trap 'sudo kill "$pid"; rm -f "$conf"; tail -18 "$RUNNER_TEMP/log"' EXIT
timeout 60 bash -c 'until ip -4 a show headwire0 2>/dev/null|grep -q 100.64.0.2; do sleep .25; done'
python3 -u - <<'PY'
import socket, time
from http.server import HTTPServer,BaseHTTPRequestHandler
class Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        assert self.client_address[0]=='100.64.0.1'
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'hw040-linux')
        self.server.delivered=True
with HTTPServer(('100.64.0.2',17404),Hello) as server:
    server.timeout=150
    server.handle_request()
    assert server.delivered
end=time.monotonic()+15
while time.monotonic()<end:
    try:
        with socket.create_connection(('100.64.0.1',17406),3) as client:
            client.sendall(b'compare\n')
            assert client.recv(1)==b'A'
            print('PASS pwsh')
            break
    except OSError as e:
        print('pwsh',e)
else:
    print('TIMEOUT pwsh')
deadline=time.monotonic()+60
while True:
    try:
        s=socket.create_connection(('100.64.0.1',17405),3)
        break
    except OSError as err:
        print(err)
        if time.monotonic()>deadline:raise
        time.sleep(.3)
with s:
    s.settimeout(10)
    s.sendall(b'from-linux\n')
    assert s.makefile('rb').readline()==b'from-windows\n'
    print('PASS both directions')
PY
