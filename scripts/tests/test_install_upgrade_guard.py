#!/usr/bin/env python3
"""Exercise installer refusal without running privileged commands or touching host state."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]

class UpgradeGuardTests(unittest.TestCase):
    def test_existing_installation_and_runtime_state_are_rejected_before_changes(self):
        if os.geteuid() == 0:
            self.fail("run this test unprivileged")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mock = root / "bin"
            mock.mkdir()
            sudo = mock / "sudo"
            sudo.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$TEST_CALLS"
if [ "$1" = test ]; then
  [ "$3" = "$TEST_EXISTING" ] && [ "$2" = -e ] && exit 0
  exit 1
fi
exit 97
''')
            sudo.chmod(0o755)
            repo = root / "repo"
            (repo / "scripts").mkdir(parents=True)
            (repo / "crates").mkdir()
            (repo / "Cargo.toml").touch()
            release = repo / "target/release"
            release.mkdir(parents=True)
            for name in ("niralisd", "niralisctl", "niralis-session-worker", "niralis-session-child", "niralis-session-probe"):
                artifact = release / name
                artifact.touch()
                artifact.chmod(0o755)
            shutil.copy(ROOT / "scripts/install-local.sh", repo / "scripts/install-local.sh")
            cases = ("/usr/sbin/niralisd", "/etc/systemd/system/niralisd.service", "/run/niralis", "/run/niralis-admission", "/var/lib/niralis/recovery")
            for script in ("install-local.sh", "install-vm.sh"):
                for existing in cases:
                    with self.subTest(script=script, existing=existing):
                        calls = root / "calls"
                        calls.write_text("")
                        env = os.environ.copy()
                        env.update(PATH=f"{mock}:/usr/bin:/bin", TEST_EXISTING=existing, TEST_CALLS=str(calls))
                        if script == "install-local.sh":
                            args = [str(repo / "scripts" / script), "--skip-tests", "--skip-format-check", "--skip-build"]
                        else:
                            args = [str(ROOT / "scripts" / script), "--root", str(repo)]
                        result = subprocess.run(["bash", *args], env=env, capture_output=True, text=True, timeout=5)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("upgrade is not supported", result.stderr)
                        self.assertTrue(all(line.startswith("test ") for line in calls.read_text().splitlines()))

if __name__ == "__main__":
    unittest.main()
