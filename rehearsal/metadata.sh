#!/usr/bin/env bash
# Verify a clean metadata copy first, then change one signed field.
set -euo pipefail
kind=$1 site=$2 work=$3
mirror=$work/mirror
if [[ $kind == deb ]]; then
    mkdir -p "$mirror/dists/stable/main/binary-amd64"
    for path in dists/stable/InRelease dists/stable/main/binary-amd64/Packages; do
        curl -fsSL "$site/apt/$path" -o "$mirror/$path"
    done
    echo "deb [arch=amd64 signed-by=$work/repository.asc] file:$mirror stable main" > "$work/isolated.list"
    refresh() {
        mkdir -p "$work/$1/lists/partial"
        apt-get -o "Dir::Etc::sourcelist=$work/isolated.list" -o Dir::Etc::sourceparts=- \
            -o "Dir::State::lists=$work/$1/lists" -o APT::Sandbox::User=root \
            -o APT::Update::Error-Mode=any update
    }
    refresh clean
    sed -i 's/^Suite: stable$/Suite: altered/' "$mirror/dists/stable/InRelease"
    grep -qx 'Suite: altered' "$mirror/dists/stable/InRelease"
else
    mkdir -p "$mirror/repodata" "$work/repos"
    for path in repodata/repomd.xml repodata/repomd.xml.asc; do
        curl -fsSL "$site/rpm/x86_64/$path" -o "$mirror/$path"
    done
    python3 - "$site" "$mirror" <<'PY'
import sys
from pathlib import Path
from subprocess import run
from xml.etree import ElementTree
site, mirror = sys.argv[1], Path(sys.argv[2])
for item in ElementTree.parse(mirror / 'repodata/repomd.xml').iterfind('.//{*}location'):
    path = item.attrib['href']
    assert path.startswith('repodata/') and '..' not in path
    run(['curl', '-fsSL', f'{site}/rpm/x86_64/{path}', '-o', str(mirror / path)], check=True)
PY
    cat > "$work/repos/isolated.repo" <<REPO
[hw-staging-negative]
name=Headwire staging signature test
baseurl=file://$mirror
enabled=1
repo_gpgcheck=1
gpgcheck=1
skip_if_unavailable=0
gpgkey=file://$work/repository.asc
REPO
    refresh() {
        dnf -y --refresh --setopt="reposdir=$work/repos" \
            --setopt="system_cachedir=$work/$1/cache" --setopt="persistdir=$work/$1/state" \
            --repo=hw-staging-negative makecache
    }
    refresh clean
    printf '\n<!-- changed for the signature rejection test -->\n' >> "$mirror/repodata/repomd.xml"
fi
if refresh altered > "$work/rejection.log" 2>&1; then
    echo 'Client accepted altered signed metadata' >&2
    exit 1
fi
cat "$work/rejection.log"
grep -Eiq 'BADSIG|bad.*signature|invalid.*signature|signature.*(invalid|fail|bad)|metadata verification failed|OpenPGP.*verification' "$work/rejection.log"
echo 'PASS real package manager accepted original metadata and rejected the altered copy'
