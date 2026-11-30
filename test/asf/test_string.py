#!/usr/bin/env python3

import re
import unittest

from asfframework import VppAsfTestCase, VppTestRunner

QUOTA_RE = re.compile(r"FIB Walk Quota = (-?[0-9.]+)usec:")


class TestString(VppAsfTestCase):
    """String Test Cases"""

    @classmethod
    def setUpClass(cls):
        super(TestString, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestString, cls).tearDownClass()

    def setUp(self):
        super(TestString, self).setUp()

    def tearDown(self):
        super(TestString, self).tearDown()

    def test_string_unittest(self):
        """String unit tests"""
        names = [
            "memcpy_s",
            "clib_memcmp",
            "clib_memcpy",
            "clib_memset",
            "clib_strcmp",
            "clib_strncmp",
            "clib_strncpy",
            "clib_strnlen",
            "clib_strtok",
            "memcmp_s",
            "memcpy_s",
            "memset_s ",
            "strcat_s",
            "strcmp_s",
            "strcpy_s",
            "strncat_s",
            "strncmp_s",
            "strncpy_s",
            "strnlen_s",
            "strstr_s",
            "strtok_s",
        ]

        for name in names:
            error = self.vapi.cli("test string " + name)
            if error.find("failed") != -1:
                self.logger.critical("FAILURE in the " + name + " test")
                self.assertNotIn("failed", error)

    def get_fib_walk_quota_usec(self):
        match = QUOTA_RE.search(self.vapi.cli("show fib walk"))
        self.assertIsNotNone(match, "show fib walk did not report a quota")
        return match.group(1)

    def test_unformat_float_sign(self):
        """Signed unformat of a float covers the fraction and the exponent"""
        original_usec = self.get_fib_walk_quota_usec()

        cases = [
            ("-0.5", "-500000.00"),
            ("-.5", "-500000.00"),
            ("-1.5e-1", "-150000.00"),
            ("-2", "-2000000.00"),
            ("0.5", "500000.00"),
            ("1e-3", "1000.00"),
        ]

        try:
            for spelling, expected in cases:
                self.vapi.cli("set fib walk quota " + spelling)
                self.assertEqual(
                    self.get_fib_walk_quota_usec(),
                    expected,
                    "quota parsed from %r" % spelling,
                )
        finally:
            self.vapi.cli("set fib walk quota %.9f" % (float(original_usec) / 1e6))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
