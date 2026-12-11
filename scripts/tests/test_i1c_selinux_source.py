#!/usr/bin/env python3
"""Static checks only; they do not establish a compiled or active policy."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]

class I1CPolicySourceTests(unittest.TestCase):
    def test_experimental_domain_is_inert_and_separate_from_default_install(self):
        policy = (ROOT / "selinux/niralis_i1c_probe.te").read_text()
        contexts = (ROOT / "selinux/niralis_i1c_probe.fc").read_text()
        make = (ROOT / "selinux/Makefile").read_text()
        default_contexts = (ROOT / "selinux/niralis.fc").read_text()
        for role in ("supervisor", "probe"):
            self.assertIn(f"type niralis_i1c_{role}_t;", policy)
        for unused in ("daemon", "launcher", "worker"):
            self.assertNotIn(f"niralis_i1c_{unused}_t", policy)
        self.assertNotIn("domain_type(", policy)
        self.assertFalse(re.search(r"^\s*(type_transition|domain_auto_trans)\b", policy, re.M))
        transitions = re.findall(r"^\s*domain_auto_transition_pattern\([^\n]+", policy, re.M)
        self.assertEqual(len(transitions), 1)
        self.assertIn("niralis_i1c_supervisor_exec_t", transitions[0])
        self.assertIn("spec_domtrans_pattern(niralis_t, niralis_exec_t, niralis_i1c_probe_t)", policy)
        self.assertIn("corecmd_bin_spec_domtrans(niralis_i1c_probe_t, unconfined_t)", policy)
        self.assertNotIn("userdom_transition_login_userdomain(niralis_i1c_probe_t)", policy)
        context_lines = [line for line in contexts.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(len(context_lines), 1)
        self.assertIn("/usr/libexec/niralis-profile-supervisor", context_lines[0])
        self.assertNotIn("niralis_i1c_probe_t", default_contexts)
        self.assertRegex(make, r"(?m)^all: \$\(POLICY\)\.pp$")
        self.assertIn("niralis_i1c_probe.pp:", make)

    def test_actual_policy_queries_do_not_open_the_transfer_gate(self):
        source = (ROOT / "crates/niralis-session/src/worker_attempt/process/selinux_preconditions.rs").read_text()
        process_dir = ROOT / "crates/niralis-session/src/worker_attempt/process"
        gate = "\n".join(path.read_text() for path in sorted(
            list(process_dir.glob("types*.rs"))
            + [process_dir / "worker_attempt_impl.rs", process_dir / "worker_attempt_probe_gate.rs"]))
        self.assertIn("security_getenforce", source)
        self.assertIn("getpidcon", source)
        self.assertIn("selinux_check_access", source)
        self.assertIn("niralis_i1c_probe_t", source)
        self.assertIn("Some(\"niralis_t\")", source)
        self.assertNotIn("niralis_i1c_launcher_t", source)
        for permission in ("ptrace", "fork", "dyntransition"):
            self.assertIn(f'c"{permission}"', source)
        self.assertIn("LiveProbePidfd::open(session_pid)", gate)
        self.assertLess(gate.index("verify_effective_selinux_probe_preconditions(session_pid)"), gate.index("gate_direct_probe_transfer(peer,"))
        direct = (ROOT / "crates/niralis-session/src/worker_attempt/process/direct_probe.rs").read_text()
        self.assertIn("fn require_live_scope_transfer_authorization()", direct)
        self.assertIn("Err(SessionError::WorkerRecoveryIncomplete)", direct)

    @unittest.skipUnless(
        Path("/usr/share/selinux/devel/Makefile").exists()
        and Path("/usr/libexec/selinux/hll/pp").exists(),
        "SELinux devel toolchain unavailable",
    )
    def test_compiled_module_does_not_inherit_base_domain_attribute(self):
        """Compile only; nothing is installed or loaded."""
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("te", "fc", "if"):
                src = ROOT / f"selinux/niralis_i1c_probe.{name}"
                if src.exists():
                    shutil.copy(src, tmp)
            build = subprocess.run(
                ["make", "-f", "/usr/share/selinux/devel/Makefile", "niralis_i1c_probe.pp"],
                cwd=tmp, text=True, capture_output=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            cil = subprocess.run(
                ["/usr/libexec/selinux/hll/pp", f"{tmp}/niralis_i1c_probe.pp"],
                text=True, capture_output=True, check=True).stdout
        for line in cil.splitlines():
            if line.startswith("(typeattributeset domain "):
                self.assertNotIn("niralis_i1c_probe_t", line)
                self.assertNotIn("niralis_i1c_supervisor_t", line)
            if "niralis_i1c_probe_t" in line and line.startswith("(allow niralis_i1c_probe_t niralis_i1c_probe_t (process"):
                for perm in ("fork", "dyntransition", "ptrace"):
                    self.assertNotIn(perm, line)

if __name__ == "__main__":
    unittest.main()
