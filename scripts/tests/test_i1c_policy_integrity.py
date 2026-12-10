#!/usr/bin/env python3
"""Guard: versioned sources, linked artifact and candidate hash must agree.

Regression for the 796fe11 incident, where runtime.cil changed (F2-F4) but
candidate.sha256 still described the previously linked policy. The artifact
directory is gitignored build output, so artifact-dependent tests skip when
it is absent; scripts/i1c_policy_verify.py --require-artifact fails then.
Full from-RPM reproduction requires the pinned devel toolchain and remains
the linker procedure in scripts/i1c_policy_link.py.
"""
import hashlib
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = ROOT / 'target/i1c-offline/artifact'
VERIFY = ROOT / 'scripts/i1c_policy_verify.py'
ARTIFACT_FILES = ('candidate.policy', 'candidate.cil', 'candidate.sha256',
                  'runtime.cil', 'sources.json')


def artifact_complete():
    return all((ARTIFACT / n).is_file() for n in ARTIFACT_FILES)


class I1CPolicyIntegrityTests(unittest.TestCase):
    def test_versioned_candidate_hash_format(self):
        text = (ROOT / 'selinux/i1c-offline/candidate.sha256').read_text()
        self.assertTrue(re.fullmatch(r'[0-9a-f]{64}\n', text), repr(text))
        policy = (ARTIFACT / 'candidate.policy')
        if policy.is_file():
            self.assertEqual(hashlib.sha256(policy.read_bytes()).hexdigest(),
                             text.strip())

    @unittest.skipUnless(artifact_complete(),
                         'linked artifact absent; run scripts/i1c_policy_link.py '
                         'in the pinned toolchain environment')
    def test_artifact_agrees_with_versioned_sources_and_hash(self):
        p = subprocess.run([sys.executable, str(VERIFY), '--no-compile'],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('PASS:', p.stdout)

    @unittest.skipUnless(artifact_complete(),
                         'linked artifact absent; run scripts/i1c_policy_link.py '
                         'in the pinned toolchain environment')
    def test_recompiled_candidate_reproduces_versioned_hash(self):
        p = subprocess.run([sys.executable, str(VERIFY)],
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('reproduces versioned hash', p.stdout)


if __name__ == '__main__':
    unittest.main()
