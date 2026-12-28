import unittest


class BranchProtectionCheck(unittest.TestCase):
    def test_required_python_check(self):
        self.fail("Intentional Python-only branch protection failure")
