#!/usr/bin/env bash
# Rehearse installation and upgrade on a disposable systemd host.
set -euo pipefail
old=$(realpath "$1")
unit=headwire.service
iface=hw40local
peer=hw40peer
ns=hw40wg
work=$(mktemp -d)
umask 077
case "$old" in
  *.deb) pkg_install() { apt-get install -y "$1"; }; pkg_upgrade() { apt-get install -y --only-upgrade headwire; }; pkg_remove() { apt-get purge -y headwire; };;
  *.rpm) pkg_install() { dnf install -y "$1"; }; pkg_upgrade() { dnf upgrade -y headwire; }; pkg_remove() { dnf remove -y headwire; };;
esac
trap 'echo "failure at package rehearsal line $LINENO" >&2' ERR
test ! -e /etc/headwire/main.conf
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
pkg_install headwire
test "$(headwire version)" = 'headwire v0.3.9001'
! systemctl is-active --quiet "$unit" || exit 1
! systemctl is-enabled --quiet "$unit" || exit 1
echo 'PASS clean repository installation, unit stopped and disabled'
pkg_remove
pkg_install "$old"
test "$(headwire version)" = 'headwire v0.3.0'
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
install -d -m 0700 /etc/headwire
cat > /etc/headwire/main.conf <<CONF
[Interface]
PrivateKey = $(cat "$work/self")
Address = 100.89.40.1/32, fd40::1/128
[Peer]
PublicKey = $(wg pubkey < "$work/peer")
PresharedKey = $(cat "$work/psk")
Endpoint = 192.0.2.2:51768
AllowedIPs = 100.89.40.2/32, fd40::2/128
CONF
probe() {
    timeout 30 bash -c 'until ping -n -q -c1 -W1 100.89.40.2 >/dev/null; do sleep 0.2; done'
    ping -6 -q -c2 -W2 fd40::2
}
headwire check main
systemctl start "$unit"
probe
oldpid=$(systemctl show -p MainPID --value "$unit")
pkg_upgrade
test "$(headwire version)" = 'headwire v0.3.9001'
newpid=$(systemctl show -p MainPID --value "$unit")
test "$newpid" -gt 0 && test "$oldpid" != "$newpid" || exit 1
probe
systemctl stop "$unit"
echo "PASS repository upgrade of running 0.3.0, PID $oldpid -> $newpid, IPv4 and IPv6 peer reachable"
pkg_remove >/dev/null
pkg_install "$old"
test "$(headwire version)" = 'headwire v0.3.0'
! systemctl is-active --quiet "$unit" || exit 1
pkg_upgrade
test "$(headwire version)" = 'headwire v0.3.9001'
! systemctl is-active --quiet "$unit" || exit 1
echo 'PASS stopped service stayed stopped across upgrade'
