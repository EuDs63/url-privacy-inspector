import io
import json
import unittest
from contextlib import redirect_stdout

from url_privacy_inspector import analyze_url, main


class UrlPrivacyInspectorTest(unittest.TestCase):
    def test_detects_tracking_params_and_cleans_url(self):
        report = analyze_url("https://example.com/post?id=42&utm_source=newsletter&fbclid=abc#top")

        self.assertEqual(report.risk, "medium")
        self.assertEqual(report.clean_url, "https://example.com/post?id=42#top")
        self.assertEqual([finding.name for finding in report.findings if finding.removable], ["utm_source", "fbclid"])

    def test_detects_email_value_as_high_risk(self):
        report = analyze_url("https://example.com/?invite=me@example.com")

        self.assertEqual(report.risk, "high")
        self.assertEqual(report.findings[0].reason, "参数值看起来像邮箱地址")
        self.assertEqual(report.clean_url, "https://example.com/?invite=me%40example.com")

    def test_cli_json_output(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["--json", "https://example.com/?gclid=abc"])

        self.assertEqual(code, 0)
        data = json.loads(stdout.getvalue())
        self.assertEqual(data[0]["risk"], "medium")
        self.assertEqual(data[0]["clean_url"], "https://example.com/")


if __name__ == "__main__":
    unittest.main()
