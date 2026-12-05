import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('classification', ROOT/'scripts/i1c_policy_classification.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
OVERLAY = (ROOT/'selinux/i1c-offline/boundary.cil').read_text()
BASE = '''(typeattribute generated_a)
(typeattributeset generated_a (not (domain)))
(neverallow domain generated_a (process (transition dyntransition)))
(typeattribute generated_b)
(typeattributeset generated_b (not (domain unlabeled_t)))
(neverallow domain generated_b (process (fork transition)))
(neverallow unlabeled_t generated_b (process (fork transition)))
(neverallow generated_b all_types (process (fork transition)))
'''


class ClassificationTests(unittest.TestCase):
    def test_renumbering_preserves_all_assertions(self):
        for base in [BASE, BASE.replace('generated_a', 'opaque_42').replace('generated_b', 'opaque_91')]:
            result = m.apply_classification_exception(base, OVERLAY)
            self.assertEqual([s for s in base.splitlines() if s.startswith('(neverallow')],
                             [s for s in result.splitlines() if s.startswith('(neverallow')])
            self.assertEqual(result.count(m.TRANSIENT_ATTRIBUTE), 2)

    def test_allow_reuse_is_not_silently_rewritten(self):
        with self.assertRaises(ValueError):
            m.apply_classification_exception(BASE+'(allow generated_a self (process (fork)))\n', OVERLAY)

    def test_missing_duplicate_and_changed_shape_rejected(self):
        for base in [BASE.replace('(domain)))', '(other)))'), BASE+BASE,
                     BASE.replace('transition dyntransition', 'transition')]:
            with self.assertRaises(ValueError):
                m.apply_classification_exception(base, OVERLAY)

    def test_membership_cannot_expand_or_duplicate(self):
        for overlay in [OVERLAY.replace('niralis_i1c_owner_t))', 'niralis_i1c_owner_t evil_t))'),
                        OVERLAY+'\n(typeattributeset niralis_i1c_transient_domain (evil_t))']:
            with self.assertRaises(ValueError):
                m.apply_classification_exception(BASE, overlay)


if __name__ == '__main__':
    unittest.main()
