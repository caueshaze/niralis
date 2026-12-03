#!/usr/bin/env python3
"""Static checks only; they do not establish a compiled or active policy."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]

class I1CPolicySourceTests(unittest.TestCase):
    def test_experimental_domain_is_inert_and_separate_from_default_install(self):
        policy = (ROOT / "selinux/niralis_i1c_probe.te").read_text()
        contexts = (ROOT / "selinux/niralis_i1c_probe.fc").read_text()
        make = (ROOT / "selinux/Makefile").read_text()
        default_contexts = (ROOT / "selinux/niralis.fc").read_text()
        for role in ("daemon", "supervisor", "launcher", "worker", "probe"):
            self.assertIn(f"type niralis_i1c_{role}_t;", policy)
        self.assertFalse(re.search(r"^\s*(type_transition|domain_auto_trans|domain_auto_transition_pattern)\b", policy, re.M))
        self.assertIn("spec_domtrans_pattern(niralis_t, niralis_exec_t, niralis_i1c_probe_t)", policy)
        self.assertIn("corecmd_bin_spec_domtrans(niralis_i1c_probe_t, unconfined_t)", policy)
        self.assertNotIn("userdom_transition_login_userdomain(niralis_i1c_probe_t)", policy)
        self.assertFalse(any(line.strip() and not line.lstrip().startswith("#") for line in contexts.splitlines()))
        self.assertNotIn("niralis_i1c_probe_t", default_contexts)
        self.assertRegex(make, r"(?m)^all: \$\(POLICY\)\.pp$")
        self.assertIn("niralis_i1c_probe.pp:", make)

    def test_actual_policy_queries_do_not_open_the_transfer_gate(self):
        source = (ROOT / "crates/niralis-session/src/worker_attempt/process/selinux_preconditions.rs").read_text()
        gate = (ROOT / "crates/niralis-session/src/worker_attempt/process/types.rs").read_text()
        self.assertIn("security_getenforce", source)
        self.assertIn("getpidcon", source)
        self.assertIn("selinux_check_access", source)
        self.assertIn("niralis_i1c_probe_t", source)
        self.assertIn("niralis_i1c_launcher_t", source)
        for permission in ("ptrace", "fork", "dyntransition"):
            self.assertIn(f'c"{permission}"', source)
        self.assertIn("LiveProbePidfd::open(session_pid)", gate)
        self.assertLess(gate.index("verify_effective_selinux_probe_preconditions(session_pid)"), gate.index("require_live_scope_transfer_authorization()?"))
        direct = (ROOT / "crates/niralis-session/src/worker_attempt/process/direct_probe.rs").read_text()
        self.assertIn("fn require_live_scope_transfer_authorization()", direct)
        self.assertIn("Err(SessionError::WorkerRecoveryIncomplete)", direct)

if __name__ == "__main__":
    unittest.main()
