import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from mcpshield import PRESET_NAMES, get_preset, list_presets, preset_to_dict
from mcpshield.cli import main
from mcpshield.policy import Policy, check_policy
from mcpshield.scanner import extract_tools

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def example_tools(name):
    return extract_tools(json.loads((EXAMPLES / name).read_text()))


def decisions(preset, tools):
    result = check_policy(tools, get_preset(preset))
    return {d["tool"]: d["decision"] for d in result.decisions}


class PresetTests(unittest.TestCase):
    def test_preset_names_and_summaries(self):
        self.assertEqual(PRESET_NAMES, ("strict", "balanced", "permissive"))
        summaries = list_presets()
        self.assertEqual([s["name"] for s in summaries], list(PRESET_NAMES))
        self.assertEqual([s["default"] for s in summaries],
                         ["deny", "approve", "allow"])
        for summary in summaries:
            self.assertTrue(summary["description"])
            self.assertGreater(summary["rules"], 0)

    def test_unknown_preset_rejected_with_choices(self):
        with self.assertRaisesRegex(ValueError, "strict, balanced, permissive"):
            get_preset("yolo")

    def test_strict_denies_unknown_and_risky_tools(self):
        strict = get_preset("strict")
        self.assertEqual(strict.decide("mystery_tool")[0], "deny")
        self.assertEqual(decisions("strict", example_tools("risky_tools.json")), {
            "read_any_file": "deny",
            "run_shell_command": "deny",
            "send_email": "deny",
            "make_payment": "deny",
            "fetch_url": "approve",
        })

    def test_strict_allows_clean_example(self):
        self.assertEqual(decisions("strict", example_tools("clean_tools.json")), {
            "convert_temperature": "allow",
            "count_words": "allow",
        })

    def test_balanced_approves_unknown_and_writes(self):
        balanced = get_preset("balanced")
        self.assertEqual(balanced.decide("mystery_tool")[0], "approve")
        self.assertEqual(balanced.decide("get_weather")[0], "allow")
        self.assertEqual(balanced.decide("send_email")[0], "approve")
        self.assertEqual(balanced.decide("delete_record")[0], "deny")

    def test_permissive_still_denies_the_dangerous_core(self):
        permissive = get_preset("permissive")
        self.assertEqual(permissive.decide("mystery_tool")[0], "allow")
        for tool in ("run_shell_command", "make_payment", "read_any_file",
                     "get_api_secret", "list_credentials"):
            self.assertEqual(permissive.decide(tool)[0], "deny", tool)
        self.assertEqual(permissive.decide("send_email")[0], "approve")

    def test_deny_rules_beat_broader_read_only_rules(self):
        # get_* / list_* would approve or allow these if order were wrong.
        for preset in PRESET_NAMES:
            policy = get_preset(preset)
            self.assertEqual(policy.decide("get_secret")[0], "deny", preset)
            self.assertEqual(policy.decide("list_passwords")[0], "deny", preset)

    def test_preset_is_a_fresh_copy_each_time(self):
        get_preset("strict").tools["get_*"] = "allow"
        self.assertEqual(get_preset("strict").decide("get_weather")[0],
                         "approve")

    def test_preset_round_trips_through_policy_file_format(self):
        for name in PRESET_NAMES:
            policy = Policy.from_dict(preset_to_dict(name))
            self.assertEqual(policy.name, name)
            self.assertEqual(policy.to_dict(), preset_to_dict(name))

    def test_example_policy_files_match_presets(self):
        for name in ("strict", "balanced"):
            on_disk = json.loads(
                (EXAMPLES / f"policy-{name}.json").read_text())
            self.assertEqual(on_disk, preset_to_dict(name))


class ExtendsTests(unittest.TestCase):
    def test_extends_inherits_and_overrides(self):
        policy = Policy.from_dict({
            "extends": "balanced",
            "tools": {"send_email": "deny", "get_weather": "allow"},
        })
        self.assertEqual(policy.decide("send_email")[0], "deny")
        self.assertEqual(policy.decide("get_weather")[0], "allow")
        self.assertEqual(policy.decide("run_shell_command")[0], "deny")
        self.assertEqual(policy.default, "approve")

    def test_extends_default_can_be_overridden(self):
        policy = Policy.from_dict({"extends": "permissive",
                                   "default": "approve"})
        self.assertEqual(policy.decide("mystery_tool")[0], "approve")

    def test_extends_unknown_preset_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown policy preset"):
            Policy.from_dict({"extends": "nope"})

    def test_unknown_top_level_key_rejected(self):
        # A typo must not silently drop the preset.
        with self.assertRaisesRegex(ValueError, "unknown policy key"):
            Policy.from_dict({"extend": "strict"})

    def test_example_custom_policy(self):
        policy = Policy.from_dict(
            json.loads((EXAMPLES / "policy-custom.json").read_text()))
        self.assertEqual(policy.name, "team-policy")
        self.assertEqual(policy.decide("send_email")[0], "deny")
        self.assertEqual(policy.decide("get_weather")[0], "allow")


class PresetCliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_presets_command_text_and_json(self):
        code, out, _ = self.run_cli(["policy", "presets"])
        self.assertEqual(code, 0)
        for name in PRESET_NAMES:
            self.assertIn(name, out)
        code, out, _ = self.run_cli(["policy", "presets", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["presets"]), 3)

    def test_show_prints_loadable_policy(self):
        code, out, _ = self.run_cli(["policy", "show", "--preset", "strict"])
        self.assertEqual(code, 0)
        self.assertEqual(Policy.from_dict(json.loads(out)).default, "deny")

    def test_check_with_preset_exit_codes(self):
        code, out, _ = self.run_cli(
            ["policy", "check", "--file", str(EXAMPLES / "risky_tools.json"),
             "--preset", "balanced"])
        self.assertEqual(code, 1)
        self.assertIn("preset balanced", out)
        code, _, _ = self.run_cli(
            ["policy", "check", "--file", str(EXAMPLES / "clean_tools.json"),
             "--preset", "strict"])
        self.assertEqual(code, 0)

    def test_check_json_names_the_policy_source(self):
        code, out, _ = self.run_cli(
            ["policy", "check", "--file", str(EXAMPLES / "clean_tools.json"),
             "--preset", "strict", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["policy"], "preset strict")

    def test_check_requires_exactly_one_policy_source(self):
        with self.assertRaises(SystemExit):
            self.run_cli(["policy", "check", "--file",
                          str(EXAMPLES / "clean_tools.json")])
        with self.assertRaises(SystemExit):
            self.run_cli(["policy", "check", "--file",
                          str(EXAMPLES / "clean_tools.json"),
                          "--preset", "strict",
                          "--policy", str(EXAMPLES / "policy.json")])

    def test_init_writes_and_refuses_to_clobber(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = str(Path(tmp) / "policy.json")
            code, _, _ = self.run_cli(
                ["policy", "init", "--preset", "balanced",
                 "--out", out_path])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(Path(out_path).read_text()),
                             preset_to_dict("balanced"))
            code, _, err = self.run_cli(
                ["policy", "init", "--preset", "strict",
                 "--out", out_path])
            self.assertEqual(code, 2)
            self.assertIn("--force", err)
            code, _, _ = self.run_cli(
                ["policy", "init", "--preset", "strict",
                 "--out", out_path, "--force"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(Path(out_path).read_text())["name"],
                             "strict")


if __name__ == "__main__":
    unittest.main()
