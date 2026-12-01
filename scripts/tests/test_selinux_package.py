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

    def test_capture_fstatfs_grant_is_narrow_and_lab_context_is_complete(self):
        policy = (ROOT / "selinux/niralis.te").read_text()
        self.assertIn("allow niralis_t fs_t:filesystem getattr;", policy)
        self.assertNotIn("allow niralis_t fs_t:filesystem *;", policy)
        self.assertNotIn("allow niralis_t filesystem_type:filesystem *;", policy)
        runner = (ROOT / "scripts/lab/i1a-rootowned.sh").read_text()
        self.assertIn("[[ $(getenforce) == Enforcing ]]", runner)
        self.assertIn('runner=(runcon system_u:system_r:niralis_t:s0 "$probe")', runner)
        self.assertNotIn('runner=(runcon system_u:system_r:niralis_t:s0 --', runner)
        self.assertNotIn("runcon -t niralis_t", runner)
        self.assertIn('setfacl -m u:65534:rw,m::r "$profile"', runner)
        self.assertIn('acl-and-group-mode-both-writable-under-posix-acl', runner)
        self.assertIn('probe_context=$expected_probe_context', runner)

    def test_idmap_lab_runs_the_probe_confined_under_enforcing(self):
        runner = (ROOT / "scripts/lab/i1a-idmap.sh").read_text()
        self.assertIn('[[ $(getenforce) == Enforcing ]]', runner)
        self.assertIn('runner=(runcon system_u:system_r:niralis_t:s0 "$probe")', runner)
        self.assertIn('expect_reject idmapped-mount-in-confined-domain', runner)
        self.assertIn('positive=$(capture "$baseline_dir/profile.json")', runner)
        self.assertIn("probe_context=system_u:system_r:niralis_t:s0", runner)
        self.assertIn('NIRALIS_I1A_DIAGNOSTICS=1 timeout 15s', runner)
        self.assertIn('niralis_i1a_mount_diagnostic=decision=reject reason=MNT_IDMAP', runner)


if __name__ == "__main__":
    unittest.main()
