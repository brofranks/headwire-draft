#!/bin/bash
set -euo pipefail
uname -a
test "$(uname -m)" = aarch64
(cd release; sha256sum -c SHA256SUMS)
echo 'ce3ed326cd5194a0a868161075e7e29c5dd5e710e3f615beaa8065d3fe128ed4  release/draft-rpm.asc' |sha256sum -c -
curl -fsSL https://github.com/brofranks/headwire/releases/download/v0.3.2/headwire_v0.3.2_linux_arm64.rpm -o old.rpm
echo '1bdefcdbb3e478afabb09bb7a66263cc802cff1e46ef0fa41bbf32dfb53b2e78  old.rpm' |sha256sum -c -
sudo apt-get update -qq
sudo apt-get install -y systemd-container
docker build -t hw-test - <<'DOCKER'
FROM fedora:44
RUN dnf -y install systemd iproute iputils wireguard-tools dnsmasq procps-ng nftables iptables-nft diffutils && dnf clean all
DOCKER
root=$(mktemp -d)
docker export "$(docker create hw-test /sbin/init)" | sudo tar -xpf - -C "$root"
sudo chown 0:0 "$root"
sudo chmod 0755 "$root"
sudo mkdir -p "$root"/{fixture,etc/systemd/system/multi-user.target.wants}
sudo cp release/*arm64.rpm release/draft-rpm.asc old.rpm "$root/fixture"
sudo rm -f "$root/etc/resolv.conf" "$root/etc/machine-id"
sudo ln -s ../run/systemd/resolve/stub-resolv.conf "$root/etc/resolv.conf"
sudo touch "$root/etc/machine-id"
sudo rm -f "$root/etc/nsswitch.conf"
echo "hosts: files dns" |sudo tee "$root/etc/nsswitch.conf"

sed -e 's/-d \/run\/netns/-e \/run\/netns/' -e 's/^    ip link del.*/    if ip link show "$iface" >\/dev\/null 2>\&1; then ip link del "$iface"; fi/' \
    -e "s/dnf install/dnf --disablerepo='*' install/g; s/dnf remove/dnf --disablerepo='*' remove/g" \
    -e 's/dnf --disablerepo=\x27\*\x27 -y install/dnf --setopt=localpkg_gpgcheck=1 --disablerepo=\x27*\x27 -y install/' \
    rehearsal/upgrade.sh |sudo tee "$root/fixture/upgrade.sh" >/dev/null
sudo tee "$root/fixture/run" >/dev/null <<'EOF'
#!/bin/bash
set -euo pipefail
exec >/fixture/result 2>&1
test "$(systemd-detect-virt --container)" = systemd-nspawn
cat /etc/fedora-release
uname -m
trap 'ls -la /etc/resolv.conf /run/systemd/resolve || true; journalctl -b --no-pager -n110' ERR
systemctl status systemd-resolved --no-pager
resolvectl status
timeout 15 bash -c "until test -s /etc/resolv.conf; do sleep .2; done"
cat /etc/resolv.conf
rpm --import draft-rpm.asc
rpm -Kv headwire*arm64.rpm
sed -i '/^probe() {/a\    timeout 20 bash -c "until headwire ip -4 2>/dev/null|grep -q 100.89.40.1;do sleep .2;done"; ip route show table all dev headwire0; resolvectl dns' upgrade.sh
trap 'journalctl -u systemd-resolved -u headwire --no-pager -n60' ERR
bash upgrade.sh old.rpm headwire*arm64.rpm
touch /fixture/success
EOF
sudo tee "$root/etc/systemd/system/check.service" >/dev/null <<'EOF'
[Unit]
Description=Package upgrade
Wants=systemd-resolved.service
After=basic.target systemd-resolved.service
SuccessAction=poweroff
FailureAction=poweroff
[Service]
Type=oneshot
TimeoutStartSec=300
WorkingDirectory=/fixture
ExecStart=/bin/bash /fixture/run
StandardOutput=journal+console
StandardError=journal+console
EOF
sudo ln -s ../check.service "$root/etc/systemd/system/multi-user.target.wants/check.service"
sudo modprobe wireguard
sudo modprobe tun
sudo timeout 400 systemd-nspawn --machine=hwfedora --directory="$root" --register=no --resolv-conf=off --boot --private-network --bind=/dev/net/tun --capability=CAP_NET_ADMIN,CAP_SYS_ADMIN --console=pipe
sudo cat "$root/fixture/result"
sudo test -f "$root/fixture/success"
