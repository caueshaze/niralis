#!/usr/bin/env python3
"""Nonprivileged installer contract tests using a logging sudo shim."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = (
    "niralisd", "niralisctl", "niralis-session-worker",
    "niralis-session-child", "niralis-session-probe",
)


class InstallerContractTests(unittest.TestCase):
    def setUp(self):
        if os.geteuid() == 0:
            self.fail("run these tests as an unprivileged user")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.calls = self.root / "calls"
        self._write_mock("sudo", r'''#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
cmd=$1; shift
case "$cmd" in
  test)
    if [ "$1" = -f ] && [ "$2" = /etc/niralis/niralis.toml ]; then
      [ "$TEST_CONFIG" = yes ]; exit $?
    fi
    if [ "$1" = -e ] || [ "$1" = -L ]; then
      [ "$2" = "$TEST_EXISTING" ] && [ -n "$TEST_EXISTING" ] && exit 0
      exit 1
    fi
    if [ "$1" = -S ]; then exit 0; fi
    exit 1 ;;
  getent)
    if [ "$TEST_ACCOUNT" = incompatible ] && [ "$1" = passwd ]; then
      echo 'niralis:x:991:991::/var/lib/niralis:/bin/sh'; exit 0
    fi
    if [ "$TEST_ACCOUNT" = valid ] && [ "$1" = passwd ]; then
      echo 'niralis:x:991:991::/nonexistent:/usr/sbin/nologin'; exit 0
    fi
    if [ "$TEST_ACCOUNT" = valid ] && [ "$1" = group ]; then
      echo 'niralis:x:991:'; exit 0
    fi
    if { [ "$TEST_ACCOUNT" = created ] || [ -f "$TEST_ACCOUNT_MARKER" ]; } && [ "$1" = passwd ]; then
      echo 'niralis:x:991:991::/nonexistent:/usr/sbin/nologin'; exit 0
    fi
    if { [ "$TEST_ACCOUNT" = created ] || [ -f "$TEST_ACCOUNT_MARKER" ]; } && [ "$1" = group ]; then
      echo 'niralis:x:991:'; exit 0
    fi
    exit 2 ;;
  getenforce) echo "${TEST_SELINUX:-Disabled}" ;;
  stat)
    if [ "$TEST_UNSAFE_ANCESTOR" = /var/lib ] && [ "$*" = "-c %F %u:%g %a /var/lib" ]; then
      echo 'directory 501:501 755'; exit 0
    fi
    case "$*" in
      *%U:%G*) echo 'root:root 700' ;;
      */niralis|*/recovery|*/records|*/run/niralis-admission) echo 'directory 0:0 700' ;;
      /|/var|/var/lib|/run) echo 'directory 0:0 755' ;;
      *) echo 'directory 0:0 755' ;;
    esac ;;
  systemctl)
    case "$1" in
      show)
        case "$*" in
          *LoadState*) [ -f "$TEST_RELOADED" ] && echo loaded || echo not-found ;;
          *ExecStart*) echo 'path=/usr/bin/setpriv --inh-caps=-all -- /usr/sbin/niralisd --config /etc/niralis/niralis.toml' ;;
        esac ;;
      is-active) [ -f "$TEST_STARTED" ] ;;
      start) touch "$TEST_STARTED" ;;
      daemon-reload) touch "$TEST_RELOADED" ;;
      *) exit 0 ;;
    esac ;;
  useradd) printf 'created\n' > "$TEST_ACCOUNT_MARKER"; exit 0 ;;
  runuser) echo 'invalid status response' >&2; exit 1 ;;
  journalctl|status) echo 'administrative diagnostics' >&2; exit 0 ;;
  *) exit 0 ;;
esac
''')
        self._write_mock("sleep", "#!/bin/sh\nexit 0\n")
        for tool in ("semodule", "restorecon", "matchpathcon", "python3", "make", "getenforce", "useradd"):
            self._write_mock(tool, "#!/bin/sh\nexit 0\n")
        self.env = os.environ.copy()
        self.env.update({
            "PATH": f"{self.bin}:/usr/bin:/usr/sbin:/bin",
            "TEST_CALLS": str(self.calls),
            "TEST_EXISTING": "",
            "TEST_CONFIG": "no",
            "TEST_ACCOUNT": "absent",
            "TEST_ACCOUNT_MARKER": str(self.root / "account-created"),
            "TEST_RELOADED": str(self.root / "reloaded"),
            "TEST_STARTED": str(self.root / "started"),
            "TEST_UNSAFE_ANCESTOR": "",
        })
        self.local_repo = self.root / "repo"
        self.make_release(self.local_repo)
        (self.local_repo / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "scripts/install-local.sh", self.local_repo / "scripts/install-local.sh")
        shutil.copy(ROOT / "scripts/installer-common.sh", self.local_repo / "scripts/installer-common.sh")

    def _write_mock(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o755)

    @staticmethod
    def make_release(root):
        for relative in (
            "systemd", "systemd/tmpfiles.d", "systemd/user/niri.service.d",
            "config/pam", "target/release", "crates",
        ):
            (root / relative).mkdir(parents=True, exist_ok=True)
        (root / "Cargo.toml").touch()
        for name in ARTIFACTS:
            artifact = root / "target/release" / name
            artifact.touch()
            artifact.chmod(0o755)
        (root / "systemd/niralisd.service").write_text("unit")
        (root / "systemd/tmpfiles.d/niralis.conf").write_text("tmpfiles")
        (root / "config/pam/niralis").write_text("pam")
        (root / "systemd/user/niri.service.d/90-niralis-session-environment.conf").write_text("dropin")

    def invoke(self, script, *args, repo=None):
        self.calls.write_text("")
        Path(self.env["TEST_RELOADED"]).unlink(missing_ok=True)
        Path(self.env["TEST_STARTED"]).unlink(missing_ok=True)
        Path(self.env["TEST_ACCOUNT_MARKER"]).unlink(missing_ok=True)
        if script == "install-local.sh":
            command = [str((repo or self.local_repo) / "scripts" / script),
                       "--skip-tests", "--skip-format-check", "--skip-build", *args]
        else:
            command = [str(ROOT / "scripts" / script), "--root", str(repo or self.local_repo), *args]
        result = subprocess.run(["bash", *command], cwd=repo or self.local_repo,
                                env=self.env, capture_output=True, text=True, timeout=20)
        return result, self.calls.read_text().splitlines()

    def assert_no_mutations(self, calls):
        mutators = ("useradd ", "install ", "systemd-tmpfiles ", "semodule ",
                    "restorecon ", "systemctl daemon-reload", "systemctl enable",
                    "systemctl start")
        self.assertFalse([call for call in calls if call.startswith(mutators)], calls)

    def test_existing_and_broken_symlink_guards_include_var_lib_parent(self):
        for path in ("/var/lib/niralis", "/var/lib/niralis/recovery"):
            for script, args in (("install-local.sh", ()), ("install-vm.sh", ("--no-restart",))):
                with self.subTest(path=path, script=script):
                    self.env["TEST_EXISTING"] = path
                    result, calls = self.invoke(script, *args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("upgrade is not supported", result.stderr)
                    self.assert_no_mutations(calls)
        self.env["TEST_EXISTING"] = ""

    def test_existing_niri_dropin_is_not_overwritten_by_local_installer(self):
        self.env["TEST_EXISTING"] = "/etc/systemd/user/niri.service.d/90-niralis-session-environment.conf"
        result, calls = self.invoke("install-local.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to overwrite it", result.stderr)
        self.assert_no_mutations(calls)
        self.env["TEST_EXISTING"] = ""

    def test_incompatible_account_is_rejected_before_any_mutation(self):
        self.env["TEST_ACCOUNT"] = "incompatible"
        for script, args in (("install-local.sh", ()), ("install-vm.sh", ("--no-restart",))):
            with self.subTest(script=script):
                result, calls = self.invoke(script, *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("account is incompatible", result.stderr)
                self.assert_no_mutations(calls)

    def test_startup_without_existing_config_fails_before_mutation(self):
        for script, args in (("install-local.sh", ("--restart",)), ("install-vm.sh", ())):
            with self.subTest(script=script):
                result, calls = self.invoke(script, *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("niralis.toml is absent", result.stderr)
                self.assert_no_mutations(calls)

    def test_missing_release_artifact_fails_before_privileged_calls(self):
        missing = self.local_repo / "target/release/niralisctl"
        missing.unlink()
        for script, args in (("install-local.sh", ()), ("install-vm.sh", ("--no-restart",))):
            with self.subTest(script=script):
                result, calls = self.invoke(script, *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])

    def test_missing_compiled_policy_fails_preflight_without_privileged_mutations(self):
        policy = self.local_repo / "selinux"
        policy.mkdir()
        (policy / "Makefile").write_text("all:\n")
        (policy / "manage_default_contexts.py").write_text("pass\n")
        self._write_mock("make", "#!/bin/sh\nexit 0\n")
        self.env["TEST_SELINUX"] = "Enforcing"
        result, calls = self.invoke("install-vm.sh", "--no-restart")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing compiled selinux/niralis.pp", result.stderr)
        self.assert_no_mutations(calls)
        self.env.pop("TEST_SELINUX")
        result, calls = self.invoke("install-local.sh", "--selinux")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("compiled SELinux policy", result.stderr)
        self.assert_no_mutations(calls)

    def test_fresh_install_provisions_root_only_paths_and_pam_before_tmpfiles(self):
        self.env["TEST_ACCOUNT"] = "created"
        for script, args in (("install-local.sh", ()), ("install-vm.sh", ("--no-restart",))):
            with self.subTest(script=script):
                self.calls.write_text("")
                self.env["TEST_ACCOUNT"] = "absent"
                result, calls = self.invoke(script, *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                joined = "\n".join(calls)
                self.assertIn("useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin niralis", joined)
                self.assertIn("install -d -o root -g root -m 0700 /var/lib/niralis /var/lib/niralis/recovery", joined)
                self.assertTrue("install -Dm0644 config/pam/niralis /etc/pam.d/niralis" in joined or
                                "/config/pam/niralis /etc/pam.d/niralis" in joined)
                self.assertIn("systemd-tmpfiles --create /usr/lib/tmpfiles.d/niralis.conf", joined)
                self.assertLess(joined.index("stat -c %F %u:%g %a /var/lib"),
                                joined.index("useradd --system"))
                self.assertLess(joined.index("systemd-tmpfiles --create"),
                                joined.index("stat -c %F %u:%g %a /run/niralis-admission/records"))
                self.assertNotIn("--create-home", joined)
                self.assertNotIn("--home-dir /var/lib/niralis", joined)

    def test_insecure_storage_ancestor_fails_preflight_before_mutations(self):
        self.env["TEST_UNSAFE_ANCESTOR"] = "/var/lib"
        for script, args in (("install-local.sh", ()), ("install-vm.sh", ("--no-restart",))):
            with self.subTest(script=script):
                result, calls = self.invoke(script, *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unsafe storage ancestor /var/lib", result.stderr)
                self.assert_no_mutations(calls)
        self.env["TEST_UNSAFE_ANCESTOR"] = ""

    def test_startup_failure_before_valid_ipc_preserves_diagnostics(self):
        self.env["TEST_CONFIG"] = "yes"
        self.env["TEST_ACCOUNT"] = "valid"
        self.env["TEST_EXISTING"] = ""
        for script, args in (("install-local.sh", ("--restart",)), ("install-vm.sh", ())):
            with self.subTest(script=script):
                result, calls = self.invoke(script, *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("bounded IPC readiness check failed", result.stderr)
                self.assertIn("administrative diagnostics", result.stderr)
                self.assertTrue(any("systemctl start niralisd.service" in line for line in calls))


if __name__ == "__main__":
    unittest.main()
