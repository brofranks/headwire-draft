#!/usr/bin/env bash
# Dedicated systemd host, run as root. Peer and resolver live in one namespace.
set -euo pipefail
old=$(realpath "$1")
candidate=$(realpath "$2")
unit=headwire.service
iface=hw40local
peer=hw40peer
ns=hw40wg
work=$(mktemp -d)
umask 077
case "$old" in
  *.deb) pkg_install() { apt-get install -y "$1"; }; pkg_remove() { apt-get purge -y headwire; };;
  *.rpm) pkg_install() { dnf install -y "$1"; }; pkg_remove() { dnf remove -y headwire; };;
esac
trap 'echo "failure at package rehearsal line $LINENO" >&2' ERR
test ! -e /etc/headwire/main.conf
cat /etc/resolv.conf > "$work/original"
cleanup() {
    systemctl stop "$unit" 2>/dev/null || :
    if [[ -d /run/netns/$ns ]]; then
        ip netns pids "$ns" | xargs -r kill || :
        ip netns del "$ns"
    fi
    ip link del "$iface" 2>/dev/null || :
    rm -f /etc/headwire/main.conf
    pkg_remove > /dev/null
    rm -rf "$work"
}
trap cleanup EXIT
pkg_install "$old"
test "$(headwire version)" = 'headwire v0.3.2'
! systemctl is-active --quiet "$unit" || exit 1
ip netns add "$ns"
ip link add "$iface" type veth peer name "$peer" netns "$ns"
ip addr add 192.0.2.1/30 dev "$iface"
ip link set "$iface" up
ip -n "$ns" link set lo up
ip -n "$ns" addr add 192.0.2.2/30 dev "$peer"
ip -n "$ns" link set "$peer" up
ip -n "$ns" link add wg0 type wireguard
wg genkey > "$work/peer"
wg genkey > "$work/self"
wg genpsk > "$work/psk"
ip netns exec "$ns" wg setconf wg0 /dev/stdin <<WG
[Interface]
PrivateKey = $(cat "$work/peer")
ListenPort = 51768
[Peer]
PublicKey = $(wg pubkey < "$work/self")
PresharedKey = $(cat "$work/psk")
AllowedIPs = 100.89.40.1/32, fd40::1/128
WG
ip -n "$ns" addr add 100.89.40.2/32 dev wg0
ip -n "$ns" -6 addr add fd40::2/128 dev wg0 nodad
ip -n "$ns" link set wg0 up
ip -n "$ns" route add 100.89.40.1/32 dev wg0
ip -n "$ns" -6 route add fd40::1/128 dev wg0
ip netns exec "$ns" dnsmasq --no-resolv --no-hosts --no-daemon --interface=wg0 --bind-interfaces --address=/hw040.example.test/100.89.40.2 > "$work/dns" 2>&1 &
install -d -m 0700 /etc/headwire
cat > /etc/headwire/main.conf <<CONF
[Interface]
PrivateKey = $(cat "$work/self")
Address = 100.89.40.1/32, fd40::1/128
DNS = 100.89.40.2, hw040.example.test
[Peer]
PublicKey = $(wg pubkey < "$work/peer")
PresharedKey = $(cat "$work/psk")
Endpoint = 192.0.2.2:51768
AllowedIPs = 100.89.40.2/32, fd40::2/128
CONF
probe() {
    timeout 30 bash -c 'until ping -n -q -c1 -W1 100.89.40.2 >/dev/null; do sleep 0.2; done'
    ping -6 -q -c2 -W2 fd40::2
    timeout 30 bash -c 'until getent ahostsv4 probe.hw040.example.test | grep -q "^100.89.40.2 "; do sleep 0.2; done'
}
headwire check main
systemctl start "$unit"
probe
oldpid=$(systemctl show -p MainPID --value "$unit")
# Upgrade from local files only while the isolated test resolver is active.
case "$candidate" in
  *.rpm) dnf --disablerepo='*' -y install "$candidate";;
  *.deb) apt-get --no-download install -y "$candidate";;
esac
test "$(headwire version)" = 'headwire v0.4.0-rc.2'
test "$oldpid" != "$(systemctl show -p MainPID --value "$unit")"
probe
systemctl stop "$unit"
timeout 30 bash -c 'until cmp -s /etc/resolv.conf "$1"; do sleep 0.2; done' _ "$work/original"
if command -v resolvectl >/dev/null && resolvectl status >/dev/null; then
    ! resolvectl dns | grep -Fq '100.89.40.2' || exit 1
fi
echo 'PASS live 0.3.2 to RC upgrade, changed PID, v4/v6 tunnel payload, host resolver and stop restoration'
pkg_remove >/dev/null
pkg_install "$old"
pkg_install "$candidate"
! systemctl is-active --quiet "$unit" || exit 1
echo 'PASS stopped service stayed stopped across upgrade'
