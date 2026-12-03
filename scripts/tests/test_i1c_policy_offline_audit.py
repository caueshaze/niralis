import contextlib
import io
import unittest
from unittest.mock import patch
from scripts import i1c_policy_offline_audit as audit


class OfflineAuditTests(unittest.TestCase):
    def test_independent_queries_never_authorize_empty_fixture(self):
        calls = []
        def fake(binary, policy, *args):
            calls.append(args)
            return []
        with patch.object(audit, 'search', fake), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.audit('search', 'policy', 'observed_cgroup_t'), 1)
        self.assertEqual(len(calls), 7)
        self.assertTrue(any('ptrace' in q for q in calls))
        self.assertTrue(any('fork' in q and '-s' in q and '-t' in q for q in calls))
        self.assertTrue(any('dyntransition' in q for q in calls))
        self.assertTrue(any('fd' in q for q in calls))
        self.assertEqual(sum('observed_cgroup_t' in q for q in calls), 2)

    def test_missing_cgroup_type_and_query_failure_are_indeterminate(self):
        output = io.StringIO()
        with patch.object(audit, 'search', return_value=[]), contextlib.redirect_stdout(output):
            self.assertEqual(audit.audit('search', 'policy', None), 1)
        self.assertIn('cgroup file type not supplied', output.getvalue())
        with patch.object(audit.subprocess, 'run', side_effect=OSError('unavailable')):
            with self.assertRaises(OSError):
                audit.search('search', 'policy', '-t', 'probe')

if __name__ == '__main__':
    unittest.main()
