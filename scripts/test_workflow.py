"""Check publication gates without accessing signing credentials or GitHub."""

import os
import subprocess
import tempfile
import unittest
from itertools import product
from pathlib import Path

import yaml


class PublicationTests(unittest.TestCase):
    def test_package_publication_is_manual(self):
        path = Path(__file__).resolve().parents[1] / ".github/workflows/publish.yml"
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(set(workflow["on"]), {"pull_request", "push", "workflow_dispatch"})
        self.assertEqual(workflow["on"]["push"]["branches"], ["main"])
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertNotIn("concurrency", workflow)
        check = workflow["jobs"]["check"]
        self.assertNotIn("concurrency", check)
        self.assertNotIn("if", check)
        self.assertNotIn("environment", check)
        self.assertNotIn("secrets.", str(check))
        publisher = workflow["jobs"]["publish"]
        self.assertEqual(publisher["if"], "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'")
        self.assertEqual(publisher["needs"], "check")
        self.assertEqual(publisher["environment"], "repository")
        self.assertEqual(
            publisher["permissions"],
            {"contents": "read", "pages": "write", "id-token": "write", "attestations": "read"},
        )
        self.assertEqual(
            publisher["concurrency"],
            {"group": "package-repositories", "cancel-in-progress": "false"},
        )

    def test_signing_cleanup_preserves_failures_and_removes_private_home(self):
        path = Path(__file__).resolve().parents[1] / ".github/workflows/publish.yml"
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        script = next(
            step["run"]
            for step in workflow["jobs"]["publish"]["steps"]
            if step.get("name") == "Build verified, signed package repositories"
        )
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            stub = work / "stub"
            stub.write_text("""#!/bin/bash
case "${0##*/}" in
  mktemp) mkdir "$SIGNING_HOME"; printf '%s\n' "$SIGNING_HOME" ;;
  gpg) cat >/dev/null ;;
  python3) exit "$BUILD_STATUS" ;;
  gpgconf) exit "$AGENT_STATUS" ;;
  rm)
    printf 'removal attempted\n' > "$MARKER"
    if (( REMOVE_STATUS != 0 )); then exit "$REMOVE_STATUS"; fi
    exec /bin/rm "$@"
    ;;
esac
""")
            stub.chmod(0o755)
            for command in ("mktemp", "gpg", "python3", "gpgconf", "rm"):
                (work / command).symlink_to(stub)
            for build_status, agent_status, removal_status in product((0, 23), (0, 7), (0, 9)):
                with self.subTest(build=build_status, agent=agent_status, removal=removal_status):
                    home = work / f"private-{build_status}-{agent_status}-{removal_status}"
                    marker = work / f"marker-{build_status}-{agent_status}-{removal_status}"
                    result = subprocess.run(
                        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
                        env={
                            **os.environ,
                            "PATH": f"{work}:{os.environ['PATH']}",
                            "SIGNING_HOME": str(home),
                            "MARKER": str(marker),
                            "BUILD_STATUS": str(build_status),
                            "AGENT_STATUS": str(agent_status),
                            "REMOVE_STATUS": str(removal_status),
                            "REPOSITORY_PRIVATE_KEY": "fixture",
                        },
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(
                        result.returncode, build_status or int(bool(agent_status or removal_status)), result.stderr
                    )
                    self.assertTrue(marker.exists(), result.stderr)
                    self.assertEqual(home.exists(), removal_status != 0)
