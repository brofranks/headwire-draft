#!/usr/bin/env python3
"""Verify published release packages and build the signed package website."""

import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ARCHITECTURES = {"amd64": "x86_64", "arm64": "aarch64"}


def load_config(path):
    with path.open("rb") as file:
        config = tomllib.load(file)
    if config["retain"] < 1:
        raise ValueError("retain must be positive")
    if len(config["minimum"]) != 3 or any(type(part) is not int or part < 0 for part in config["minimum"]):
        raise ValueError("minimum must contain three nonnegative integers")
    return config


def asset_name(config, tag, architecture, kind):
    return f"{config['package']}_{tag}_linux_{architecture}.{kind}"


def run(*args, cwd=None, input=None):
    return subprocess.run(args, cwd=cwd, input=input, text=True, check=True, stdout=subprocess.PIPE).stdout


def fingerprint(key):
    lines = run("gpg", "--batch", "--with-colons", "--show-keys", str(key)).splitlines()
    if sum(line.startswith("pub:") for line in lines) != 1:
        raise ValueError(f"{key}: expected one public key")
    return next(line.split(":")[9] for line in lines if line.startswith("fpr:"))


def releases(records, config):
    selected = {}
    for release in records:
        match = re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", release["tag_name"])
        if not match or release["draft"] or release["prerelease"]:
            continue
        version = tuple(map(int, match.groups()))
        if version < tuple(config["minimum"]):
            continue
        selected[version] = release
    if not selected:
        raise ValueError("no eligible published stable release")
    retained = [selected[version] for version in sorted(selected, reverse=True)[: config["retain"]]]
    for release in retained:
        if not release["immutable"]:
            raise ValueError(f"release {release['tag_name']} is not immutable")
    return retained


def checksums(path):
    result = {}
    for line in path.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](?:\./)?([A-Za-z0-9][A-Za-z0-9._+-]*)", line)
        if not match or match[2] in result:
            raise ValueError(f"invalid or duplicate checksum entry: {line}")
        result[match[2]] = match[1]
    return result


def verify_hash(path, manifest):
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != manifest[path.name]:
            raise ValueError(f"checksum mismatch: {path.name}")


def verify_package(path, version, architecture, rpm_database, config):
    if path.suffix == ".deb":
        fields = run("dpkg-deb", "--field", str(path), "Package", "Version", "Architecture")
        actual = dict(line.split(": ", 1) for line in fields.splitlines())
        expected = {"Package": config["package"], "Version": version, "Architecture": architecture}
        if actual != expected:
            raise ValueError(f"unexpected DEB identity: {actual}, expected {expected}")
        return
    signatures = run("rpmkeys", "--dbpath", str(rpm_database), "--checksig", "--verbose", str(path))
    if not re.search(r"Signature[^\n]*: OK", signatures, re.IGNORECASE) or re.search(
        r"NOT OK|NOKEY|NOTTRUSTED", signatures
    ):
        raise ValueError(f"RPM signature was not verified: {signatures}")
    actual = run(
        "rpm", "--dbpath", str(rpm_database), "-qp", "--qf", "%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{ARCH}", str(path)
    )
    expected = f"{config['package']}\n0\n{version}\n{ARCHITECTURES[architecture]}"
    if actual != expected:
        raise ValueError(f"unexpected RPM identity: {actual!r}, expected {expected!r}")


def download_release(release, destination, rpm_database, config):
    tag = release["tag_name"]
    names = [asset_name(config, tag, arch, kind) for arch in ARCHITECTURES for kind in ("deb", "rpm")]
    destination.mkdir()
    arguments = ["gh", "release", "download", tag, "--repo", config["repository"], "--dir", str(destination)]
    for name in ["SHA256SUMS", *names]:
        arguments.extend(("--pattern", name))
    run(*arguments)
    manifest = checksums(destination / "SHA256SUMS")
    for architecture in ARCHITECTURES:
        for kind in ("deb", "rpm"):
            package = destination / asset_name(config, tag, architecture, kind)
            verify_hash(package, manifest)
            run(
                "gh",
                "attestation",
                "verify",
                str(package),
                "--repo",
                config["repository"],
                "--signer-workflow",
                f"{config['repository']}/{config['workflow']}",
                "--source-ref",
                f"refs/tags/{tag}",
                "--deny-self-hosted-runners",
            )
            verify_package(package, tag[1:], architecture, rpm_database, config)


def sign(source, destination, signing_key, *, clear=False):
    run(
        "gpg",
        "--batch",
        "--pinentry-mode",
        "loopback",
        "--passphrase-fd",
        "0",
        "--local-user",
        signing_key + "!",
        "--digest-algo",
        "SHA256",
        "--armor",
        "--output",
        str(destination),
        "--clearsign" if clear else "--detach-sign",
        str(source),
        input=os.environ["REPOSITORY_PASSPHRASE"] + "\n",
    )


def metadata(output, signing_key, config):
    apt = output / "apt"
    distribution = apt / "dists/stable"
    for architecture in ARCHITECTURES:
        index = distribution / f"main/binary-{architecture}"
        index.mkdir(parents=True)
        (index / "Packages").write_text(run("apt-ftparchive", "-a", architecture, "packages", "pool", cwd=apt))
    release = run(
        "apt-ftparchive",
        "-o",
        f"APT::FTPArchive::Release::Origin={config['display_name']}",
        "-o",
        f"APT::FTPArchive::Release::Label={config['display_name']}",
        "-o",
        "APT::FTPArchive::Release::Suite=stable",
        "-o",
        "APT::FTPArchive::Release::Codename=stable",
        "-o",
        "APT::FTPArchive::Release::Components=main",
        "-o",
        f"APT::FTPArchive::Release::Architectures={' '.join(ARCHITECTURES)}",
        "release",
        "dists/stable",
        cwd=apt,
    )
    (distribution / "Release").write_text(release)
    sign(distribution / "Release", distribution / "InRelease", signing_key, clear=True)
    for architecture in ARCHITECTURES.values():
        repository = output / f"rpm/{architecture}"
        run("createrepo_c", "--checksum", "sha256", "--general-compress-type", "gz", str(repository))
        sign(repository / "repodata/repomd.xml", repository / "repodata/repomd.xml.asc", signing_key)


def bootstrap(output, repository_key, rpm_key, config):
    package = config["package"]
    site = config["site"]
    shutil.copyfile(repository_key, output / "repository.asc")
    shutil.copyfile(rpm_key, output / f"{package}-rpm.asc")
    (output / f"{package}.sources").write_text(
        f"Types: deb\nURIs: {site}/apt\nSuites: stable\nComponents: main\n"
        f"Architectures: {' '.join(ARCHITECTURES)}\nSigned-By: /etc/apt/keyrings/{package}-packages.asc\n"
    )
    (output / f"{package}.repo").write_text(
        f"[{package}]\nname={config['display_name']}\nbaseurl={site}/rpm/$basearch\n"
        "enabled=1\ngpgcheck=1\nrepo_gpgcheck=1\n"
        f"gpgkey={site}/{package}-rpm.asc {site}/repository.asc\n"
    )
    instructions = f"""APT (Debian and Ubuntu):
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL {site}/repository.asc -o /etc/apt/keyrings/{package}-packages.asc
sudo chmod 0644 /etc/apt/keyrings/{package}-packages.asc
sudo curl -fsSL {site}/{package}.sources -o /etc/apt/sources.list.d/{package}.sources
sudo apt update
sudo apt install {package}

DNF (Fedora and Rocky Linux):
sudo curl -fsSL {site}/{package}.repo -o /etc/yum.repos.d/{package}.repo
sudo dnf install {package}

zypper (openSUSE, choose {" or ".join(ARCHITECTURES.values())}):
sudo rpm --import {site}/repository.asc {site}/{package}-rpm.asc
sudo zypper addrepo --refresh --gpgcheck-strict {site}/rpm/x86_64 {package}
sudo zypper refresh
sudo zypper install {package}
"""
    title = html.escape(config["display_name"])
    architecture_labels = " and ".join(f"{deb} / {rpm}" for deb, rpm in ARCHITECTURES.items())
    (output / "index.html").write_text(
        f"<!doctype html><html lang=en><meta charset=utf-8><title>{title} packages</title>"
        f"<h1>{title} packages</h1><p>Architectures: {html.escape(architecture_labels)}.</p>"
        f"<p>Repository signing key: <code>{fingerprint(repository_key)}</code><br>"
        f"RPM signing key: <code>{fingerprint(rpm_key)}</code></p><pre>{html.escape(instructions)}</pre>"
        "<p>Metadata signatures authenticate packages. Metadata has no expiry, so old signed metadata can be replayed. "
        f"{html.escape(config['installation_notice'])}</p></html>"
    )
    (output / "CNAME").write_text(urlsplit(site).hostname + "\n")
    (output / ".nojekyll").touch()


def build(output, config, root):
    records = json.loads(run("gh", "api", "--paginate", "--slurp", f"repos/{config['repository']}/releases"))
    selected = releases([release for page in records for release in page], config)
    repository_key = root / "keys/repository.asc"
    rpm_key = root / f"keys/{config['package']}-rpm.asc"
    output.mkdir()
    (output / "apt/pool/main").mkdir(parents=True)
    for architecture in ARCHITECTURES.values():
        (output / f"rpm/{architecture}/Packages").mkdir(parents=True)
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        rpm_database = work / "rpmdb"
        run("rpm", "--dbpath", str(rpm_database), "--initdb")
        run("rpm", "--dbpath", str(rpm_database), "--import", str(rpm_key))
        for release in selected:
            downloaded = work / release["tag_name"]
            download_release(release, downloaded, rpm_database, config)
            for architecture, rpm_architecture in ARCHITECTURES.items():
                deb = asset_name(config, release["tag_name"], architecture, "deb")
                rpm = asset_name(config, release["tag_name"], architecture, "rpm")
                shutil.move(downloaded / deb, output / f"apt/pool/main/{deb}")
                shutil.move(downloaded / rpm, output / f"rpm/{rpm_architecture}/Packages/{rpm}")
    metadata(output, fingerprint(repository_key), config)
    bootstrap(output, repository_key, rpm_key, config)


if __name__ == "__main__":
    build(ROOT / "site", load_config(ROOT / "config.toml"), ROOT)
