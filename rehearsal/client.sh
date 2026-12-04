#!/usr/bin/env bash
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
site=https://brofranks.github.io/headwire-draft
baseline=https://github.com/brofranks/headwire/releases/download/v0.3.0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export LC_ALL=C
cat /etc/os-release
site_key() {
    curl -fsSL "$site/$1" -o "$work/$1"
    cmp "$work/$1" "$dir/../keys/$2"
}
site_key repository.asc repository.asc
site_key headwire-rpm.asc headwire-rpm.asc
if command -v apt-get >/dev/null; then
    kind=deb
    apt-get update -qq
    apt-get install -y wireguard-tools
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL "$site/repository.asc" -o /etc/apt/keyrings/headwire-packages.asc
    chmod 0644 /etc/apt/keyrings/headwire-packages.asc
    curl -fsSL "$site/headwire.sources" -o /etc/apt/sources.list.d/headwire.sources
    apt-get update -o APT::Update::Error-Mode=any
    apt-cache policy headwire
    apt-cache policy headwire | grep -F "$site/apt"
    apt-get --version
else
    kind=rpm
    dnf install -y wireguard-tools iputils
    curl -fsSL "$site/headwire.repo" -o /etc/yum.repos.d/headwire.repo
    grep -Fx "baseurl=$site/rpm/\$basearch" /etc/yum.repos.d/headwire.repo
    grep -Fx 'gpgcheck=1' /etc/yum.repos.d/headwire.repo
    grep -Fx 'repo_gpgcheck=1' /etc/yum.repos.d/headwire.repo
    dnf -y --repo=headwire makecache
    dnf -y --repo=headwire repoquery --location headwire | tee "$work/locations"
    grep -F "$site/rpm/" "$work/locations"
    dnf --version
fi
old=headwire_v0.3.0_linux_amd64.$kind
curl -fsSLO "$baseline/$old"
curl -fsSL "$baseline/SHA256SUMS" -o "$work/baseline-checksums"
awk -v file="$old" '$2==file || $2=="./"file' "$work/baseline-checksums" | sha256sum -c -
bash "$dir/lifecycle.sh" "$work/$old"
bash "$dir/metadata.sh" "$kind" "$site" "$work"
