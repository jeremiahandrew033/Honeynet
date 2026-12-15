import unittest
from unittest.mock import patch

from src.auth import enrollment_required


class OperationalMfaPolicyTests(unittest.TestCase):
    def test_all_operational_roles_require_enrollment(self):
        with patch('src.auth.DEMO_MODE', False):
            for role in ('viewer', 'analyst', 'admin'):
                with self.subTest(role=role):
                    self.assertTrue(enrollment_required(role, False))
                    self.assertFalse(enrollment_required(role, True))
                    self.assertTrue(enrollment_required(role, True, True))

    def test_demo_exemption_preserves_explicit_recovery_requirement(self):
        with patch('src.auth.DEMO_MODE', True):
            for role in ('viewer', 'analyst', 'admin'):
                with self.subTest(role=role):
                    self.assertFalse(enrollment_required(role, False))
                    self.assertTrue(enrollment_required(role, False, True))

    def test_enrollment_policy_matrix(self):
        for demo in (False, True):
            with patch('src.auth.DEMO_MODE', demo):
                for role in ('viewer', 'analyst', 'admin'):
                    for enrolled in (False, True):
                        for recovery_required in (False, True):
                            with self.subTest(demo=demo, role=role, enrolled=enrolled,
                                              recovery_required=recovery_required):
                                if recovery_required:
                                    expected = True
                                elif demo:
                                    expected = False
                                else:
                                    expected = not enrolled
                                self.assertIs(enrollment_required(role, enrolled, recovery_required), expected)
