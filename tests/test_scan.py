# Copyright © 2026 Devin B. Royal. All Rights Reserved.
# Synthetic secret-like strings are assembled programmatically so this file
# contains no realistic credential that would trip secret scanners.
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import scan  # noqa: E402

FAKE_AWS = "AKIA" + "Z9Y8X7W6V5U4T3S2"
FAKE_GH = "ghp" + "_" + "aB3dF6hJ9kL2mN5pQ8rS1tV4wX7yZ0cE"
FAKE_KEY_HEADER = "-----BEGIN " + "PRIVATE" + " KEY-----"
FAKE_GENERIC = "Xk9$mP2#qR7&vL4w"


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "src").mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, rel, content):
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def run_scan(self, *extra, paths="src/**"):
        return scan.main(["--workspace", str(self.tmp), "--paths", paths, *extra])

    def report(self):
        return json.loads((self.tmp / "scan-report.json").read_text(encoding="utf-8"))

    def test_clean_file_passes(self):
        self.write("src/app.py", "print('hello')\n")
        self.assertEqual(self.run_scan(), 0)
        self.assertEqual(self.report()["counts"]["secret"], 0)

    def test_aws_key_detected_and_never_printed(self):
        self.write("src/config.py", f"KEY_ID = '{FAKE_AWS}'\n")
        self.assertEqual(self.run_scan(), 1)
        raw = (self.tmp / "scan-report.json").read_text(encoding="utf-8")
        self.assertNotIn(FAKE_AWS, raw)
        finding = self.report()["findings"][0]
        self.assertEqual(finding["rule"], "aws-access-key-id")
        self.assertEqual(finding["line"], 1)
        self.assertEqual(len(finding["fingerprint"]), 12)

    def test_github_token_detected(self):
        self.write("src/deploy.sh", f"export TOKEN={FAKE_GH}\n")
        self.assertEqual(self.run_scan(), 1)
        rules = [f["rule"] for f in self.report()["findings"]]
        self.assertIn("github-token", rules)

    def test_private_key_block_detected(self):
        self.write("src/key.pem", FAKE_KEY_HEADER + "\nnot-a-real-key\n")
        self.assertEqual(self.run_scan(), 1)
        self.assertIn("private-key-block", [f["rule"] for f in self.report()["findings"]])

    def test_generic_secret_assignment_detected(self):
        self.write("src/settings.py", f"api_key = '{FAKE_GENERIC}'\n")
        self.assertEqual(self.run_scan(), 1)
        self.assertIn("generic-secret-assignment",
                      [f["rule"] for f in self.report()["findings"]])

    def test_placeholder_value_not_flagged_as_secret(self):
        self.write("src/settings.py", "api_key = 'your-api-key-here'\n")
        code = self.run_scan("--fail-on", "secret")
        self.assertEqual(code, 0)
        self.assertEqual(self.report()["counts"]["secret"], 0)
        self.assertGreaterEqual(self.report()["counts"]["placeholder"], 1)

    def test_placeholders_and_fail_on_any(self):
        self.write("src/page.html", "<p>Lorem ipsum dolor</p>\n<!-- TODO finish -->\n")
        self.assertEqual(self.run_scan("--fail-on", "secret"), 0)
        self.assertEqual(self.run_scan("--fail-on", "any"), 1)
        self.assertGreaterEqual(self.report()["counts"]["placeholder"], 2)

    def test_config_risks(self):
        self.write("src/app.json", '{"debug": true, "verify": false}\n')
        self.write("src/client.py", "requests.get(url, verify=False)\n")
        self.assertEqual(self.run_scan("--fail-on", "any"), 1)
        self.assertGreaterEqual(self.report()["counts"]["config-risk"], 2)

    def test_fail_on_never_reports_but_passes(self):
        self.write("src/config.py", f"KEY_ID = '{FAKE_AWS}'\n")
        self.assertEqual(self.run_scan("--fail-on", "never"), 0)
        self.assertEqual(self.report()["counts"]["secret"], 1)

    def test_allowlist_path_and_rule(self):
        self.write("src/fixture.py", f"KEY_ID = '{FAKE_AWS}'\n")
        self.assertEqual(self.run_scan("--allowlist", "src/fixture.py"), 0)
        self.assertEqual(self.run_scan("--allowlist", "aws-access-key-id"), 0)

    def test_ignore_file_suppression(self):
        self.write("src/fixture.py", f"KEY_ID = '{FAKE_AWS}'\n")
        self.write(".java1kind-scan-ignore", "# test fixtures\naws-access-key-id:src/*\n")
        self.assertEqual(self.run_scan(), 0)

    def test_binary_and_oversize_skipped(self):
        self.write("src/blob.bin", b"\x00\x01" + FAKE_AWS.encode())
        self.write("src/big.txt", "x" * 5000 + FAKE_AWS)
        self.assertEqual(self.run_scan("--max-file-size-kb", "1"), 0)
        self.assertEqual(self.report()["files_skipped"], 2)

    def test_path_escape_refused(self):
        outside = self.tmp.parent / "outside-scan-fixture.txt"
        outside.write_text("x", encoding="utf-8")
        try:
            code = scan.main(["--workspace", str(self.tmp),
                              "--paths", "../outside-scan-fixture.txt"])
            self.assertEqual(code, 1)
            self.assertTrue(any("escapes workspace" in v
                                for v in self.report()["violations"]))
        finally:
            outside.unlink()

    def test_unmatched_pattern_fails(self):
        self.assertEqual(self.run_scan(paths="nope/**"), 1)

    def test_github_outputs_written(self):
        self.write("src/app.py", "print('ok')\n")
        output = self.tmp / "out.txt"
        summary = self.tmp / "summary.md"
        os.environ["GITHUB_OUTPUT"] = str(output)
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        try:
            self.assertEqual(self.run_scan(), 0)
        finally:
            del os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"]
        self.assertIn("result=pass", output.read_text(encoding="utf-8"))
        self.assertIn("secret-count=0", output.read_text(encoding="utf-8"))
        self.assertIn("Scan Gate", summary.read_text(encoding="utf-8"))

    def test_action_yml_structure(self):
        action = (Path(__file__).resolve().parents[1] / "action.yml").read_text(encoding="utf-8")
        for needle in ("name: JAVA1KIND Secret & Placeholder Scan Gate",
                       "using: composite", "src/scan.py", "fail-on"):
            self.assertIn(needle, action)


if __name__ == "__main__":
    unittest.main()

# Copyright © 2026 Devin B. Royal. All Rights Reserved.
