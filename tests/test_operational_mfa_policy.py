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
