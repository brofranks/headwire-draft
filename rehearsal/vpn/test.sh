#!/bin/bash
set -eEuo pipefail
trap 'echo "failure at vpn fixture line $LINENO"' ERR
sudo apt-get update -qq
sudo apt-get install -y dnsmasq-base wireguard-tools
(cd release; sha256sum -c SHA256SUMS)
tar -xzf release/*linux_amd64.tar.gz
bin="$PWD/headwire_v0.4.0-rc.2_linux_amd64/headwire"
umask 077
host=$("$bin" genkey)
peer=$("$bin" genkey)
psk=$("$bin" genpsk)
cat > wg.conf <<WG
[Interface]
PrivateKey = $host
ListenPort = 51820
[Peer]
PublicKey = $(echo "$peer" | "$bin" pubkey)
PresharedKey = $psk
AllowedIPs = 10.77.0.2/32,fd77::2/128
WG
echo "Setting up kernel WireGuard peer"
sudo ip link add wg0 type wireguard
sudo install -m 0600 -o root -g root wg.conf /etc/wireguard/wg0.conf
sudo wg setconf wg0 /etc/wireguard/wg0.conf
sudo rm /etc/wireguard/wg0.conf
rm wg.conf
sudo ip addr add 10.77.0.1/24 dev wg0
sudo ip -6 addr add fd77::1/64 dev wg0 nodad
sudo ip addr add 198.18.154.1/32 dev wg0
sudo ip link set wg0 mtu 1280 up
app="$PWD/rehearsal/vpn"
sdk="$ANDROID_HOME/cmdline-tools/latest/bin"
export PATH="$ANDROID_HOME/platform-tools:$PATH"
"$sdk/sdkmanager" 'platforms;android-35' 'build-tools;35.0.0'
tools="$ANDROID_HOME/build-tools/35.0.0"
api="$ANDROID_HOME/platforms/android-35/android.jar"
mkdir -p classes lib/x86_64
javac --release 8 -classpath "$api" -d classes "$app"/*.java
"$tools/d8" --min-api 26 --lib "$api" --output . classes/test/hwrc/*.class
cp android/x86_64/libheadwire.so lib/x86_64/
"$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android26-clang" -shared -fPIC -Iandroid "$app/fixture.c" -Landroid/x86_64 -lheadwire -llog -o lib/x86_64/libfixture.so
"$tools/aapt2" link -I "$api" --manifest "$app/AndroidManifest.xml" -o unsigned.apk
zip -q unsigned.apk classes.dex lib/x86_64/*.so
"$tools/zipalign" 4 unsigned.apk aligned.apk
keytool -genkeypair -keystore fixture.p12 -alias fixture -keyalg RSA -storepass fixture -dname CN=Fixture -validity 1
"$tools/apksigner" sign --ks fixture.p12 --ks-pass pass:fixture --out probe.apk aligned.apk
"$sdk/sdkmanager" 'system-images;android-35;google_apis;x86_64' platform-tools emulator
export ANDROID_AVD_HOME="$RUNNER_TEMP/hw040-avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | "$sdk/avdmanager" create avd -n hw040 -k 'system-images;android-35;google_apis;x86_64'
sudo chmod a+rw /dev/kvm
"$ANDROID_HOME/emulator/emulator" -avd hw040 -no-audio -no-window -no-boot-anim -no-snapshot -gpu swiftshader_indirect > "$RUNNER_TEMP/emulator.log" 2>&1 &
trap 'tail -25 "$RUNNER_TEMP/emulator.log"; adb emu kill >/dev/null 2>&1 || :' EXIT
timeout 180 adb wait-for-device
timeout 180 bash -c 'until adb shell getprop sys.boot_completed | grep -q 1; do sleep 2; done'
set -e
adb install --no-incremental probe.apk
adb shell wm dismiss-keyguard
client() {
  local kind=$1
  echo "Running $kind test"
  {
    printf '[Interface]\nPrivateKey = %s\n' "$peer"
    echo 'Address = 10.77.0.2/32,fd77::2/128'
    echo 'DNS = 10.77.0.1,hwrc.test'
    if [[ $kind == relay ]]; then
        echo 'HomeDERP = 1'
        echo '[DERPRegion]'
        echo 'ID = 1'
        echo 'Nodes = tc301a.ipn.dev, unrelated.invalid'
    fi
    echo '[Peer]'
    echo "PublicKey = $(echo "$host"|"$bin" pubkey)"
    echo "PresharedKey = $psk"
    if [[ $kind == full ]]; then
        echo 'AllowedIPs = 0.0.0.0/0,::/0'
    else
        echo 'AllowedIPs = 10.77.0.1/32,fd77::1/128'
    fi
    if [[ $kind == relay ]]; then
        echo "Endpoint = 10.0.2.2:51822"
        echo "DiscoKey = $(echo "$host"|"$bin" discokey)"
        echo 'HomeDERP = 1'
    else
        echo 'Endpoint = 10.0.2.2:51820'
    fi
  } >client.conf
  "$bin" check "$PWD/client.conf"
  adb logcat -c
  adb shell -T "run-as test.hwrc sh -c 'mkdir -p files && cat >files/profile'" < client.conf
  adb shell am start -W --activity-clear-top -n test.hwrc/.TestActivity
}
logs() {
  adb logcat -d -s rcprobe:I AndroidRuntime:E headwire:I |tail -55
}
wait_for() {
  local end=$((SECONDS+100)) messages consent=pending
  while ((SECONDS < end)); do
    messages=$(adb logcat -d -s rcprobe:I AndroidRuntime:E)
    if grep -qE 'FAIL|FATAL EXCEPTION' <<< "$messages"; then logs; return 1; fi
    if [[ $consent == pending ]] && grep -q "request VPN consent" <<< "$messages"; then
        python3 "$app/consent.py"
        consent=done
    fi
    if grep -q "$1" <<<"$messages"; then echo "$messages"|tail -10; return; fi
    sleep 2
  done
  logs; return 1
}
end_test() {
  adb logcat -c
  adb shell am start -W --activity-clear-top -n test.hwrc/.TestActivity --ez stop true
  wait_for 'PASS stopped'
  adb logcat -d -s rcprobe:I |grep -E 'protected sockets [1-9]'
  wait_for "PASS no tun0 after stop"
}
sudo iptables -I INPUT -p tcp --dport 17444 ! -s 10.77.0.2 -j REJECT --reject-with tcp-reset
sudo ip6tables -I INPUT -p tcp --dport 17444 ! -s fd77::2 -j REJECT --reject-with tcp-reset
python3 -u - <<'PY' &
import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        print('echo request',self.client_address[0])
        assert self.client_address[0] in ('::ffff:10.77.0.2','fd77::2')
        self.request.sendall(self.request.recv(36,socketserver.socket.MSG_WAITALL))
class Server(socketserver.ThreadingTCPServer):
    address_family=socketserver.socket.AF_INET6
Server(('::',17444),Echo).serve_forever()
PY
start_dns() {
    sudo dnsmasq --keep-in-foreground --log-queries --log-facility=- --no-resolv --no-hosts --bind-interfaces --listen-address=10.77.0.1 --address=/hwrc.test/10.77.0.99 --pid-file=/run/hwrcdns.pid >"dns-$1.log" 2>&1 &
    dns_pid=$!
    timeout 10 bash -c 'until grep -q "started, version" "$1";do sleep .1;done' _ "dns-$1.log"
}
exercise() {
    start_dns "$1"
    client "$1"
    wait_for 'PASS tunnel DNS'
    adb logcat -d -s rcprobe:I |grep "PASS active VPN tun0"
    grep -E 'query\[A\] probe-.*hwrc.test from 10.77.0.2' "dns-$1.log"
    sudo kill "$(sudo cat /run/hwrcdns.pid)"
    wait "$dns_pid"
}
for mode in direct full; do
    exercise "$mode"
    sudo wg show wg0 latest-handshakes |awk '$2>0{ok=1}END{exit !ok}'
    ping -c2 -W3 10.77.0.2
    ping -6 -c2 -W3 fd77::2
    end_test
done
sudo ip link del wg0
cat > host.conf <<CONF
[Interface]
PrivateKey = $host
ListenPort = 51822
Address = 10.77.0.1/32,fd77::1/128
HomeDERP = 1
[DERPRegion]
ID = 1
Nodes = tc301a.ipn.dev
[Peer]
PublicKey = $(echo "$peer" | "$bin" pubkey)
DiscoKey = $(echo "$peer" | "$bin" discokey)
HomeDERP = 1
PresharedKey = $psk
AllowedIPs = 10.77.0.2/32,fd77::2/128
CONF
sudo iptables -I INPUT -p udp --dport 51822 -j DROP
sudo ip6tables -I INPUT -p udp --dport 51822 -j DROP
sudo "$bin" run "$PWD/host.conf" >host.log 2>&1 &
pid=$!
timeout 35 bash -c 'until ip addr show headwire0 2>/dev/null|grep -q 10.77.0.1;do sleep .2;done'
exercise relay
rc=0
sudo "$bin" ping 10.77.0.2 >ping.log 2>&1 || rc=$?
cat ping.log
test "$rc" = 1
grep -q 'via relay:1' ping.log
sudo iptables -D INPUT -p udp --dport 51822 -j DROP
sudo ip6tables -D INPUT -p udp --dport 51822 -j DROP
timeout 80 bash -c 'until sudo "$1" ping 10.77.0.2; do :; done' _ "$bin"
ping -c2 -W3 10.77.0.2
ping -6 -c2 -W3 fd77::2
end_test
sudo kill "$pid"
adb uninstall test.hwrc
