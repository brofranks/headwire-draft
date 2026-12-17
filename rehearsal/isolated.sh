#!/bin/bash
set -eEuo pipefail
if (( EUID )); then
    (cd release; sha256sum -c SHA256SUMS)
    tar -xzf release/*linux_amd64.tar.gz
    curl -fsSL https://github.com/brofranks/headwire/releases/download/v0.3.2/headwire_v0.3.2_linux_amd64.tar.gz -o old.tar.gz
    echo 'd07cc5f7b20bead7af481025109e5cc4ead622922586157d451097b647270e63  old.tar.gz' | sha256sum -c -
    tar -xzf old.tar.gz
    sudo apt-get update -qq
    sudo apt-get install -y socat tcpdump
    exec sudo bash "$0" "$@"
fi
umask 077
dir=$(mktemp -d)
new="$PWD/headwire_v0.4.0-rc.2_linux_amd64/headwire"
old="$PWD/headwire_v0.3.2_linux_amd64/headwire"
mkdir /run/headwire
ip link add hbr type bridge
ip addr add 192.0.2.254/24 dev hbr
ip -6 addr add 2001:db8:43::ff/64 dev hbr nodad
ip link set hbr up
within() {
    local n=$1
    shift
    ip netns exec "hw$n" "$@"
}
for n in 1 2; do
    ip netns add "hw$n"
    mkdir -p "/etc/netns/hw$n" "$dir/run$n"
    echo -e "nameserver 127.0.0.2\noptions timeout:1 attempts:1" >"/etc/netns/hw$n/resolv.conf"
    echo -e '127.0.0.1 localhost\n192.0.2.20 v4.test\n192.0.2.2 v4.test\n2001:db8:43::20 v6.test\n2001:db8:43::2 v6.test' >"/etc/netns/hw$n/hosts"
    ip link add "net$n" type veth peer name eth0 netns "hw$n"
    ip link set "net$n" master hbr up
    within "$n" ip link set lo up
    within "$n" ip link set eth0 up
    within "$n" ip addr add "192.0.2.$n/24" dev eth0
    within "$n" ip -6 addr add "2001:db8:43::$n/64" dev eth0 nodad
    within "$n" ip route add default via 192.0.2.254
    within "$n" ip -6 route add default via 2001:db8:43::ff
    if within "$n" getent ahostsv4 tc301a.ipn.dev; then exit 1; fi
    "$new" genkey > "$dir/k$n"
done
echo 'PASS relay name unavailable in both namespaces'
ip addr add 192.0.2.20/24 dev hbr
ip -6 addr add 2001:db8:43::20/64 dev hbr nodad
iptables -I INPUT -p udp -d 192.0.2.20 --dport 51822 -j DROP
ip6tables -I INPUT -p udp -d 2001:db8:43::20 --dport 51822 -j DROP
psk=$("$new" genpsk)
stop() {
    kill "$p1" "$p2"
    wait "$p1"
    wait "$p2"
}
trap 'echo "failed on $LINENO"; for l in "$dir"/log*; do tail -15 "$l"; done' ERR
trap 'for n in 1 2; do ip netns pids "hw$n" | xargs -r kill; ip netns del "hw$n"; rm -rf "/etc/netns/hw$n"; done; ip link del hbr; rm -rf "$dir"; rmdir /run/headwire' EXIT
launch() {
    local n=$1 bin=$2 mode=$3 other=$((3-$1))
    {
        echo '[Interface]'
        echo "Address = 100.81.55.$n/32,fd55::$n/128"
        echo "PrivateKey = $(cat "$dir/k$n")"
        echo "ListenPort = 5182$n"
        if [[ $mode == relay ]]; then
            echo 'HomeDERP = 1'
            echo '[DERPRegion]'
            echo 'ID = 1'
            echo 'Nodes = tc301a.ipn.dev'
            echo 'Resolve = tc301a.ipn.dev 127.0.0.2 192.0.2.254'
        fi
        echo '[Peer]'
        echo "PublicKey = $("$new" pubkey < "$dir/k$other")"
        echo "DiscoKey = $("$new" discokey < "$dir/k$other")"
        echo "AllowedIPs = 100.81.55.$other/32,fd55::$other/128"
        echo "PresharedKey = $psk"
        if [[ $mode == relay ]]; then echo 'HomeDERP = 1'
        elif [[ $n == 1 && $mode == single ]]; then echo 'Endpoint = [2001:db8:43::2]:51822'
        elif [[ $n == 1 ]]; then echo "Endpoint = $mode.test:51822"; fi
    } > "$dir/$n.conf"
    "$bin" check "$dir/$n.conf"
    ip netns exec "hw$n" bash -c 'mount --bind "$1" /run/headwire && exec "$2" run "$3"' _ "$dir/run$n" "$bin" "$dir/$n.conf" > "$dir/log$n" 2>&1 &
    pid=$!
    timeout 30 bash -c 'until ip -n "hw$1" addr show headwire0 2>/dev/null |grep -q 100.81.55; do sleep .2; done' _ "$n"
}
start() {
    launch 2 "$new" "$2"
    p2=$pid
    launch 1 "$1" "$2"
    p1=$pid
}
status() { nsenter -t "$p1" -n -m -- "$new" "$@"; }
payload() {
    local start=$SECONDS
    timeout 30 bash -c 'until ip netns exec hw1 ping -q -c1 -W1 100.81.55.2 >/dev/null; do :; done'
    echo "First IPv4 payload after $((SECONDS-start)) seconds"
    within 1 ping -c2 -W4 100.81.55.2
    within 2 ping -6 -c2 -W4 fd55::1
    within 2 timeout 25 socat TCP4-LISTEN:17555,bind=100.81.55.2,reuseaddr EXEC:/bin/cat &
    local server=$! payload
    timeout 15 bash -c 'until ip netns exec hw2 ss -ln |grep -q 17555; do sleep .1; done'
    payload=$(head -c 4096 /dev/urandom|base64 -w0)
    test "$payload" = "$(echo "$payload" | within 1 timeout 15 socat - TCP4:100.81.55.2:17555)"
    wait "$server"
}
if [[ ${1:-} == alias ]]; then
    . rehearsal/alias.sh
    exit
fi
start "$old" v4
status show endpoints |cut -f2 |grep -F '192.0.2.20:51822'
if within 1 ping -c12 -W1 100.81.55.2; then exit 1; fi
echo 'PASS old initiator selected unreachable first record'
stop
for f in 4 6; do
    start "$new" "v$f"
    status show endpoints |cut -f2
    status ping 100.81.55.2 |tee "$dir/ping"
    if [[ $f == 4 ]]; then
        grep -F '192.0.2.2:51822' "$dir/ping"
        iptables -nvxL INPUT |awk '/DROP.*192.0.2.20/ && $1>0 {print; hit=1} END {exit !hit}'
    else
        grep -F '[2001:db8:43::2]:51822' "$dir/ping"
        ip6tables -nvxL INPUT |awk '/DROP.*2001:db8:43::20/ && $1>0 {print; hit=1} END {exit !hit}'
    fi
    payload
    echo "PASS second IPv$f record to passive peer"
    stop
done
for n in 1 2; do
    within "$n" iptables -I INPUT -p udp --dport "5182$n" -j DROP
    within "$n" ip6tables -I INPUT -p udp --dport "5182$n" -j DROP
done
socat TCP4-LISTEN:443,bind=192.0.2.254,reuseaddr,fork TCP4:tc301a.ipn.dev:443 &
proxy=$!
start "$new" relay
status ping 100.81.55.2 >"$dir/ping" 2>&1 && exit 1 || code=$?
test "$code" = 1
grep 'via relay:1' "$dir/ping" |tail -1
payload
echo 'PASS no DNS, refused first pin, TLS through second pin, both overlays, fresh TCP echo'
stop
kill "$proxy"
