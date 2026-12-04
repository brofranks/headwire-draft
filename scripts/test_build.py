"""Exercise release selection and real package metadata/signature verification."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build

CONFIG = build.load_config(Path(__file__).with_name("fixture.toml"))


class ConfigurationTests(unittest.TestCase):
    def test_release_policy_rejects_invalid_configuration(self):
        fixture = Path(__file__).with_name("fixture.toml").read_text()
        for before, after in (
            ("retain = 2", "retain = 0"),
            ("minimum = [1, 4, 0]", "minimum = [1, 4]"),
            ("minimum = [1, 4, 0]", "minimum = [1, -4, 0]"),
        ):
            with self.subTest(value=after), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "config.toml"
                path.write_text(fixture.replace(before, after))
                with self.assertRaises(ValueError):
                    build.load_config(path)


def release(version, **fields):
    return {
        "tag_name": version,
        "draft": False,
        "prerelease": False,
        "published_at": "2026-10-01T00:00:00Z",
        "immutable": True,
        **fields,
    }


class SelectionTests(unittest.TestCase):
    def test_numeric_order_stable_floor_and_retention(self):
        records = [
            release(tag)
            for tag in (
                "v1.3.9",
                "v1.4.0",
                "v1.4.9",
                "v1.4.10",
                "v1.5.0",
                "v1.5.1-rc1",
                "other-9.0.0",
            )
        ]
        records.extend(
            (
                release("v2.0.0", draft=True, immutable=False),
                release("v3.0.0", prerelease=True, immutable=False),
            )
        )
        self.assertEqual([r["tag_name"] for r in build.releases(records, CONFIG)], ["v1.5.0", "v1.4.10"])
        self.assertEqual(
            [r["tag_name"] for r in build.releases([release("v1.3.9", immutable=False), release("v1.4.0")], CONFIG)],
            ["v1.4.0"],
        )

    def test_mutable_releases_outside_retention_are_ignored(self):
        records = [release(tag) for tag in ("v1.4.2", "v1.4.3")]
        self.assertEqual(
            [r["tag_name"] for r in build.releases([*records, release("v1.4.1", immutable=False)], CONFIG)],
            ["v1.4.3", "v1.4.2"],
        )

    def test_mutable_selected_releases_fail_without_substitution(self):
        for tag in ("v1.4.3", "v1.4.2"):
            with self.subTest(mutable=tag):
                records = [release(version, immutable=version != tag) for version in ("v1.4.1", "v1.4.2", "v1.4.3")]
                with self.assertRaisesRegex(ValueError, rf"release {re.escape(tag)} is not immutable"):
                    build.releases(records, CONFIG)

    def test_missing_and_mutable_releases_fail(self):
        for records in ([], [release("v1.4.2", immutable=False)]):
            with self.assertRaises(ValueError):
                build.releases(records, CONFIG)

    def test_invalid_selection_stops_before_build_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "site"
            for records in ([], [release("v1.4.2", immutable=False)]):
                with (
                    self.subTest(records=records),
                    patch.object(build, "run", return_value=json.dumps([records])) as run,
                    patch.object(build.tempfile, "TemporaryDirectory") as temporary,
                    self.assertRaises(ValueError),
                ):
                    build.build(output, CONFIG, root)
                run.assert_called_once_with(
                    "gh", "api", "--paginate", "--slurp", "repos/example-org/example-tool/releases"
                )
                temporary.assert_not_called()
                self.assertFalse(output.exists())

    def test_checksum_paths_duplicates_and_corruption(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            package = directory / "example-tool.deb"
            package.write_bytes(b"package")
            digest = hashlib.sha256(package.read_bytes()).hexdigest()
            manifest = directory / "SHA256SUMS"
            manifest.write_text(f"{digest}  ./example-tool.deb\n")
            build.verify_hash(package, build.checksums(manifest))
            package.write_bytes(b"corrupted")
            with self.assertRaises(ValueError):
                build.verify_hash(package, build.checksums(manifest))
            for name in (
                "../example-tool.deb",
                "/example-tool.deb",
                "example-tool.deb\n" + f"{digest}  example-tool.deb",
            ):
                manifest.write_text(f"{digest}  {name}\n")
                with self.assertRaises(ValueError):
                    build.checksums(manifest)


class PackageTests(unittest.TestCase):
    def test_rpm_signature_output(self):
        for signature in ("RSA/SHA256 Signature", "RSA/SHA256 signature"):
            with self.subTest(signature=signature):
                with patch.object(build, "run", side_effect=[f"{signature}: OK", "example-tool\n0\n1.4.2\nx86_64"]):
                    build.verify_package(Path("example-tool.rpm"), "1.4.2", "amd64", Path("rpmdb"), CONFIG)
        for output in (
            "Header SHA256 digest: OK",
            "RSA/SHA256 signature: NOT OK",
            "RSA/SHA256 signature: NOKEY",
            "RSA/SHA256 signature: NOTTRUSTED",
            "RSA/SHA256 signature: OK\nPayload SHA256 digest: NOT OK",
        ):
            with self.subTest(output=output):
                with patch.object(build, "run", return_value=output), self.assertRaises(ValueError):
                    build.verify_package(Path("example-tool.rpm"), "1.4.2", "amd64", Path("rpmdb"), CONFIG)

    def test_signed_repository_and_package_boundaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            home = work / "gnupg"
            home.mkdir(mode=0o700)
            with patch.dict(os.environ, {"GNUPGHOME": str(home), "REPOSITORY_PASSPHRASE": ""}):
                build.run(
                    "gpg",
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                    "--quick-generate-key",
                    "Package test <test@example.com>",
                    "rsa2048",
                    "sign",
                    "0",
                )
                key = work / "key.asc"
                key.write_text(build.run("gpg", "--armor", "--export"))
                signer = build.fingerprint(key)
                database = work / "rpmdb"
                build.run("rpm", "--dbpath", str(database), "--initdb")
                build.run("rpm", "--dbpath", str(database), "--import", str(key))
                fixtures = work / "example-tool"
                (fixtures / "apt/pool/main").mkdir(parents=True)
                for arch, rpm_arch in build.ARCHITECTURES.items():
                    deb_tree = work / f"deb-{arch}"
                    (deb_tree / "DEBIAN").mkdir(parents=True)
                    (deb_tree / "DEBIAN/control").write_text(
                        f"Package: example-tool\nVersion: 1.4.2\nArchitecture: {arch}\nMaintainer: Test <test@example.com>\n"
                        "Description: Package test fixture\n"
                    )
                    deb = fixtures / f"apt/pool/main/example-tool_v1.4.2_linux_{arch}.deb"
                    build.run("dpkg-deb", "--build", str(deb_tree), str(deb))
                    build.verify_package(deb, "1.4.2", arch, database, CONFIG)
                    control = deb_tree / "DEBIAN/control"
                    control.write_text(control.read_text().replace("Package: example-tool", "Package: other"))
                    other = work / f"other-{arch}.deb"
                    build.run("dpkg-deb", "--build", str(deb_tree), str(other))
                    with self.assertRaises(ValueError):
                        build.verify_package(other, "1.4.2", arch, database, CONFIG)
                    rpm_directory = fixtures / f"rpm/{rpm_arch}/Packages"
                    rpm_directory.mkdir(parents=True)
                    for epoch in (None, 0, 1):
                        top = work / f"rpm-{arch}-{epoch}"
                        spec = work / f"{arch}-{epoch}.spec"
                        spec.write_text(
                            "Name: example-tool\nVersion: 1.4.2\nRelease: 1\nSummary: Fixture\nLicense: BSD\n"
                            + (f"Epoch: {epoch}\n" if epoch is not None else "")
                            + "%description\nFixture\n%install\nmkdir -p %{buildroot}/usr/share/example-tool\n"
                            "echo fixture > %{buildroot}/usr/share/example-tool/test\n%files\n/usr/share/example-tool/test\n"
                        )
                        build.run(
                            "rpmbuild",
                            "--nodeps",
                            "--define",
                            f"_topdir {top}",
                            "--dbpath",
                            str(database),
                            "--target",
                            rpm_arch,
                            "-bb",
                            str(spec),
                        )
                        rpm = (
                            rpm_directory / f"example-tool_v1.4.2_linux_{arch}.rpm"
                            if epoch is None
                            else work / f"example-tool-{arch}-epoch-{epoch}.rpm"
                        )
                        shutil.copyfile(next((top / "RPMS").rglob("*.rpm")), rpm)
                        with self.assertRaises(ValueError):
                            build.verify_package(rpm, "1.4.2", arch, database, CONFIG)
                        build.run(
                            "rpmsign",
                            "--define",
                            f"_gpg_name {signer}",
                            "--define",
                            "__gpg /usr/bin/gpg",
                            "--define",
                            "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase ''",
                            "--addsign",
                            str(rpm),
                        )
                        if epoch == 1:
                            with self.assertRaisesRegex(ValueError, "unexpected RPM identity"):
                                build.verify_package(rpm, "1.4.2", arch, database, CONFIG)
                            continue
                        build.verify_package(rpm, "1.4.2", arch, database, CONFIG)
                        with self.assertRaises(ValueError):
                            build.verify_package(rpm, "1.4.3", arch, database, CONFIG)
                        empty_database = work / f"empty-{arch}"
                        build.run("rpm", "--dbpath", str(empty_database), "--initdb")
                        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                            build.verify_package(rpm, "1.4.2", arch, empty_database, CONFIG)
                public = work / "public"
                public.mkdir(mode=0o700)
                build.run("gpg", "--homedir", str(public), "--batch", "--import", str(key))
                build.run(
                    "gpg",
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                    "--quick-add-key",
                    signer,
                    "rsa2048",
                    "sign",
                    "0",
                )
                source = work / "source"
                (source / "keys").mkdir(parents=True)
                for name in ("repository.asc", "example-tool-rpm.asc"):
                    shutil.copyfile(key, source / "keys" / name)
                packages = [*fixtures.rglob("*.deb"), *fixtures.rglob("*.rpm")]
                records = release("v1.4.2")
                real_run = build.run
                provenance = []

                def fake_github(*arguments, **kwargs):
                    if arguments[:2] == ("gh", "api"):
                        self.assertEqual(
                            arguments, ("gh", "api", "--paginate", "--slurp", "repos/example-org/example-tool/releases")
                        )
                        return json.dumps([[records]])
                    if arguments[:3] == ("gh", "release", "download"):
                        self.assertEqual(arguments[arguments.index("--repo") + 1], "example-org/example-tool")
                        patterns = [arguments[i + 1] for i, argument in enumerate(arguments) if argument == "--pattern"]
                        self.assertEqual(
                            patterns,
                            [
                                "SHA256SUMS",
                                "example-tool_v1.4.2_linux_amd64.deb",
                                "example-tool_v1.4.2_linux_amd64.rpm",
                                "example-tool_v1.4.2_linux_arm64.deb",
                                "example-tool_v1.4.2_linux_arm64.rpm",
                            ],
                        )
                        downloaded = Path(arguments[arguments.index("--dir") + 1])
                        for package in packages:
                            shutil.copyfile(package, downloaded / package.name)
                        (downloaded / "SHA256SUMS").write_text(
                            "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  ./{p.name}\n" for p in packages)
                        )
                        return ""
                    if arguments[:3] == ("gh", "attestation", "verify"):
                        provenance.append(arguments)
                        return "verified fixture"
                    return real_run(*arguments, **kwargs)

                with patch.object(build, "run", side_effect=fake_github):
                    build.build(work / "site", CONFIG, source)
                self.assertEqual(len(provenance), 4)
                self.assertTrue(all("refs/tags/v1.4.2" in arguments for arguments in provenance))
                for arguments in provenance:
                    self.assertEqual(arguments[arguments.index("--repo") + 1], "example-org/example-tool")
                    self.assertEqual(
                        arguments[arguments.index("--signer-workflow") + 1],
                        "example-org/example-tool/.github/workflows/publish.yml",
                    )
                    self.assertIn("--deny-self-hosted-runners", arguments)
                site = work / "site"
                self.assertEqual((site / "CNAME").read_text(), "packages.example.com\n")
                self.assertIn(
                    "baseurl=https://packages.example.com/rpm/$basearch\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1",
                    (site / "example-tool.repo").read_text(),
                )
                self.assertIn(
                    "Signed-By: /etc/apt/keyrings/example-tool-packages.asc",
                    (site / "example-tool.sources").read_text(),
                )
                distribution = site / "apt/dists/stable"
                build.run("gpg", "--homedir", str(public), "--verify", str(distribution / "InRelease"))
                self.assertNotIn("Valid-Until:", (distribution / "Release").read_text())
                self.assertIn("Origin: Example Tool\n", (distribution / "Release").read_text())
                self.assertIn("Label: Example Tool\n", (distribution / "Release").read_text())
                self.assertIn("Architectures: amd64 arm64\n", (distribution / "Release").read_text())
                page = (site / "index.html").read_text()
                for expected in (
                    "<h1>Example Tool packages</h1>",
                    "sudo apt install example-tool",
                    "sudo dnf install example-tool",
                    "sudo zypper install example-tool",
                    "Configure the example tool after installation.",
                    "https://packages.example.com/rpm/x86_64",
                ):
                    self.assertIn(expected, page)
                self.assertEqual((site / "example-tool-rpm.asc").read_bytes(), key.read_bytes())
                self.assertEqual((site / "repository.asc").read_bytes(), key.read_bytes())
                for arch, rpm_arch in build.ARCHITECTURES.items():
                    index = (distribution / f"main/binary-{arch}/Packages").read_text()
                    self.assertIn(f"Architecture: {arch}\n", index)
                    self.assertEqual(index.count("Package: example-tool\n"), 1)
                    metadata = site / f"rpm/{rpm_arch}/repodata/repomd.xml"
                    build.run("gpg", "--homedir", str(public), "--verify", str(metadata) + ".asc", str(metadata))
                signed = distribution / "InRelease"
                signed.write_text(signed.read_text().replace("Suite: stable", "Suite: tampered"))
                with self.assertRaises(subprocess.CalledProcessError):
                    build.run("gpg", "--homedir", str(public), "--verify", str(signed))

                for failure, exception in (
                    ("missing-asset", subprocess.CalledProcessError),
                    ("corrupt-package", ValueError),
                    ("rejected-provenance", subprocess.CalledProcessError),
                ):
                    with self.subTest(failure=failure):

                        def fail_github(*arguments, failure=failure, **kwargs):
                            if arguments[:3] == ("gh", "release", "download") and failure == "missing-asset":
                                raise subprocess.CalledProcessError(1, arguments, stderr="missing release asset")
                            if arguments[:3] == ("gh", "attestation", "verify") and failure == "rejected-provenance":
                                raise subprocess.CalledProcessError(1, arguments, stderr="provenance rejected")
                            result = fake_github(*arguments, **kwargs)
                            if arguments[:3] == ("gh", "release", "download") and failure == "corrupt-package":
                                downloaded = Path(arguments[arguments.index("--dir") + 1])
                                (downloaded / "example-tool_v1.4.2_linux_arm64.rpm").write_bytes(b"corrupted")
                            return result

                        with (
                            patch.object(build, "run", side_effect=fail_github),
                            patch.object(build, "metadata") as generate_metadata,
                            patch.object(build, "bootstrap") as generate_bootstrap,
                            self.assertRaises(exception) as raised,
                        ):
                            build.build(work / failure, CONFIG, source)
                        generate_metadata.assert_not_called()
                        generate_bootstrap.assert_not_called()
                        if failure == "corrupt-package":
                            self.assertEqual(
                                str(raised.exception), "checksum mismatch: example-tool_v1.4.2_linux_arm64.rpm"
                            )
                        else:
                            self.assertEqual(raised.exception.returncode, 1)
                            self.assertEqual(
                                raised.exception.cmd[:3],
                                ("gh", "release", "download")
                                if failure == "missing-asset"
                                else ("gh", "attestation", "verify"),
                            )


if __name__ == "__main__":
    unittest.main()
