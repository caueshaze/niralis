#!/usr/bin/env python3
"""Exercise the package gate against real compiled policy packages."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts/check-selinux-package.py"
PACKAGE = ROOT / "selinux/niralis.pp"


@unittest.skipUnless(
    shutil.which("semodule_unpackage") and shutil.which("semodule_package"),
    "SELinux packaging tools are required",
)
class PackageCheckTests(unittest.TestCase):
    def test_compiled_contexts_and_missing_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            module, contexts = work / "niralis.mod", work / "niralis.fc"
            subprocess.run(["semodule_unpackage", str(PACKAGE), str(module), str(contexts)], check=True)
            good = subprocess.run(["python3", str(CHECKER), str(PACKAGE)], capture_output=True, text=True)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertIn("/run/niralis-admission(/.*)?", good.stdout)

            stripped = work / "without-admission.fc"
            stripped.write_text("\n".join(
                line for line in contexts.read_text().splitlines()
                if not line.startswith("/run/niralis-admission(")
            ) + "\n")
            bad_package = work / "without-admission.pp"
            subprocess.run(["semodule_package", "-m", str(module), "-f", str(stripped),
                            "-o", str(bad_package)], check=True)
            bad = subprocess.run(["python3", str(CHECKER), str(bad_package)], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1)
            self.assertIn("/run/niralis-admission(/.*)?", bad.stderr)


if __name__ == "__main__":
    unittest.main()
