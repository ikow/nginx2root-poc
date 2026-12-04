import contextlib
import io
import json
import unittest
from unittest.mock import patch

from scanner import scan


class InventoryTests(unittest.TestCase):
    def test_version_parser(self):
        self.assertEqual(scan.parse_version("nginx/1.31.8"), (1, 31, 8))
        self.assertEqual(scan.parse_version("7.2"), (7, 2, 0))
        self.assertIsNone(scan.parse_version("unknown"))

    def test_nginx_boundaries(self):
        expected = {
            "1.9.4": "outside-upstream-affected-range",
            "1.9.5": "upstream-affected-range",
            "1.30.6": "upstream-affected-range",
            "1.30.7": "upstream-fixed-range",
            "1.30.8": "upstream-fixed-range",
            "1.31.8": "upstream-affected-range",
            "1.31.9": "upstream-fixed-range",
            "1.32.0": "upstream-fixed-range",
            "unknown": "unknown",
        }
        for version, assessment in expected.items():
            with self.subTest(version=version):
                self.assertEqual(scan.classify_nginx(version)["assessment"], assessment)

    def test_kernel_cna_boundaries(self):
        for branch, fixed in scan.KERNEL_FIRST_FIXED.items():
            prefix = ".".join(str(part) for part in branch)
            with self.subTest(branch=branch):
                self.assertEqual(scan.classify_kernel(f"{prefix}.{fixed - 1}")["assessment"],
                                 "upstream-affected-range")
                self.assertEqual(scan.classify_kernel(f"{prefix}.{fixed}")["assessment"],
                                 "upstream-fixed-range")
        self.assertEqual(scan.KERNEL_FIRST_FIXED[(5, 10)], 265)
        self.assertEqual(scan.KERNEL_FIRST_FIXED[(5, 15)], 216)
        self.assertEqual(scan.KERNEL_FIRST_FIXED[(6, 1)], 183)
        self.assertEqual(scan.classify_kernel("6.12.95+deb13-amd64")["assessment"],
                         "upstream-affected-range")
        self.assertEqual(scan.classify_kernel("7.2")["assessment"], "upstream-fixed-range")
        self.assertEqual(scan.classify_kernel("7.2.0-rc1")["assessment"], "unknown-prerelease")
        self.assertEqual(scan.classify_kernel("2.6.24")["assessment"],
                         "outside-upstream-affected-range")

    def test_macos_is_not_classified_as_a_linux_kernel(self):
        output = io.StringIO()
        with patch.object(scan.platform, "system", return_value="Darwin"), \
                patch.object(scan.platform, "release", return_value="25.1.0"), \
                patch.object(scan, "local_nginx_version", return_value=None), \
                contextlib.redirect_stdout(output):
            self.assertEqual(scan.main(["--local"]), 0)
        self.assertEqual(json.loads(output.getvalue())["kernel"]["assessment"], "not-linux")

    def test_remote_probe_requires_an_origin(self):
        for target in ("http://localhost", "https://user@localhost", "https://localhost/path"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                scan.probe_alpn(target)
