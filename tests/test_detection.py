from pathlib import Path
import re
import unittest
import uuid

import yaml


ROOT = Path(__file__).resolve().parents[1]


class DetectionTests(unittest.TestCase):
    def test_sigma_shape_and_unique_ids(self):
        identifiers = set()
        files = sorted((ROOT / "detection/sigma").glob("*.yml"))
        self.assertEqual(len(files), 3)
        for path in files:
            with self.subTest(path=path.name):
                rule = yaml.safe_load(path.read_text())
                self.assertTrue({"title", "id", "status", "description", "references",
                                 "author", "date", "logsource", "detection",
                                 "falsepositives", "level"}.issubset(rule))
                identifier = uuid.UUID(rule["id"])
                self.assertNotIn(identifier, identifiers)
                identifiers.add(identifier)
                self.assertEqual(rule["status"], "experimental")
                self.assertEqual(rule["logsource"]["product"], "linux")
                self.assertIn(rule["level"], ("medium", "high"))
                condition = rule["detection"]["condition"]
                selections = set(re.findall(r"\b[a-z_]+\b", condition)) - {"and", "or", "not"}
                self.assertTrue(selections.issubset(rule["detection"]))

    def test_network_rule_is_explicitly_http2_and_rate_limited(self):
        rule = (ROOT / "detection/suricata.rules").read_text()
        self.assertTrue(rule.startswith("alert http2 "))
        for keyword in ("http2.frametype:8;", "http2.window:2147483647;",
                        "detection_filter:", "reference:cve,2026-123007;"):
            self.assertIn(keyword, rule)
