#!/usr/bin/env bash
set -euo pipefail
sdk="$ANDROID_HOME/cmdline-tools/latest/bin"
export PATH="$ANDROID_HOME/platform-tools:$PATH"
"$sdk/sdkmanager" 'system-images;android-35;google_apis;x86_64' platform-tools emulator
export ANDROID_AVD_HOME="$RUNNER_TEMP/hw040-avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | "$sdk/avdmanager" create avd -n hw040 -k 'system-images;android-35;google_apis;x86_64'
sudo chmod a+rw /dev/kvm
"$ANDROID_HOME/emulator/emulator" -avd hw040 -no-audio -no-window -no-boot-anim -no-snapshot -gpu swiftshader_indirect > "$RUNNER_TEMP/emulator.log" 2>&1 &
trap 'tail -25 "$RUNNER_TEMP/emulator.log"; adb emu kill >/dev/null 2>&1 || :' EXIT
timeout 180 adb wait-for-device
timeout 180 bash -c 'until adb shell getprop sys.boot_completed | grep -q 1; do sleep 2; done'
"$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android26-clang" -Iandroid rehearsal/android.c -Landroid/x86_64 -lheadwire -o probe
dir=/data/local/tmp/hw040
adb shell mkdir -p "$dir"
adb push probe android/x86_64/libheadwire.so "$dir/"
private=$(openssl rand -base64 32)
public=$(openssl rand -base64 32)
printf '[Interface]\nPrivateKey = %s\nAddress = 100.64.0.1/32\n' "$private" > base
for scope in 3 wlan0; do
    cp base scope-$scope.conf
    printf '[Peer]\nPublicKey = %s\nAllowedIPs = 100.64.0.2/32\nEndpoint = [fe80::1%%%s]:51820\n' "$public" "$scope" >> scope-$scope.conf
done
cp base pinned.conf
printf 'HomeDERP = 1\n[DERPRegion]\nID = 1\nNodes = hw040.invalid\nResolve = hw040.invalid 192.0.2.72\n' >> pinned.conf
sed '/^Resolve/d;s/^Nodes.*/Nodes = hw040.invalid, localhost/' pinned.conf > partial.conf
for f in *.conf; do adb push "$f" "$dir/"; done
for f in scope-3.conf pinned.conf partial.conf; do adb shell "cd $dir && LD_LIBRARY_PATH=. ./probe $f ok"; done
adb shell "cd $dir && LD_LIBRARY_PATH=. ./probe scope-wlan0.conf 'numeric interface index'"
