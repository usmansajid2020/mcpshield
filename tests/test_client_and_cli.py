import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from mcpshield.cli import main
from mcpshield.client import MCPClientError, fetch_tools
from mcpshield.scanner import scan_tools

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def server_command(name):
    return f"{sys.executable} {EXAMPLES / name}"


class ClientTests(unittest.TestCase):
    def test_fetch_tools_from_clean_server(self):
        tools = fetch_tools(server_command("clean_server.py"))
        self.assertEqual([t["name"] for t in tools],
                         ["convert_temperature", "count_words"])
        self.assertEqual(scan_tools(tools).score, 0)

    def test_fetch_tools_from_risky_server(self):
        tools = fetch_tools(server_command("risky_server.py"))
        result = scan_tools(tools)
        self.assertEqual(result.grade, "F")
        self.assertGreater(result.counts()["critical"], 0)

    def test_missing_server_command_errors(self):
        with self.assertRaises(MCPClientError):
            fetch_tools("/nonexistent/mcp-server-binary", timeout=2)


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_scan_clean_file_exits_zero(self):
        code, out, _ = self.run_cli(
            ["scan", "--file", str(EXAMPLES / "clean_tools.json")])
        self.assertEqual(code, 0)
        self.assertIn("Grade: A", out)

    def test_scan_risky_file_exits_one(self):
        code, out, _ = self.run_cli(
            ["scan", "--file", str(EXAMPLES / "risky_tools.json")])
        self.assertEqual(code, 1)
        self.assertIn("Grade: F", out)

    def test_scan_json_format(self):
        code, out, _ = self.run_cli(
            ["scan", "--file", str(EXAMPLES / "risky_tools.json"),
             "--format", "json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["tool_count"], 5)
        self.assertTrue(data["findings"])

    def test_scan_over_stdio(self):
        code, out, _ = self.run_cli(
            ["scan", "--command", server_command("clean_server.py")])
        self.assertEqual(code, 0)
        self.assertIn("Tools scanned: 2", out)

    def test_lock_then_diff_round_trip_and_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = os.path.join(tmp, "mcpshield.lock.json")
            code, _, _ = self.run_cli(
                ["lock", "--file", str(EXAMPLES / "clean_tools.json"),
                 "--out", lock_path])
            self.assertEqual(code, 0)

            code, out, _ = self.run_cli(
                ["diff", "--file", str(EXAMPLES / "clean_tools.json"),
                 "--lock", lock_path])
            self.assertEqual(code, 0)
            self.assertIn("passed", out)

            code, out, _ = self.run_cli(
                ["diff", "--file", str(EXAMPLES / "risky_tools.json"),
                 "--lock", lock_path])
            self.assertEqual(code, 1)
            self.assertIn("added", out)
            self.assertIn("removed", out)

    def test_policy_check_denies_risky_tools(self):
        code, out, _ = self.run_cli(
            ["policy", "check", "--file", str(EXAMPLES / "risky_tools.json"),
             "--policy", str(EXAMPLES / "policy.json")])
        self.assertEqual(code, 1)
        self.assertIn("run_shell_command", out)

    def test_policy_check_allows_clean_tools(self):
        code, _, _ = self.run_cli(
            ["policy", "check", "--file", str(EXAMPLES / "clean_tools.json"),
             "--policy", str(EXAMPLES / "policy.json")])
        self.assertEqual(code, 0)

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["scan", "--file", "/nonexistent/tools.json"])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


if __name__ == "__main__":
    unittest.main()
