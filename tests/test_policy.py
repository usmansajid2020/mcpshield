import unittest

from mcpshield.policy import Policy, check_policy

TOOLS = [{"name": name} for name in
         ("convert_temperature", "run_shell_command", "send_email", "mystery")]


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.from_dict({
            "default": "approve",
            "tools": {
                "convert_temperature": "allow",
                "run_shell_command": "deny",
                "send_*": "approve",
            },
        })

    def test_exact_match(self):
        self.assertEqual(self.policy.decide("convert_temperature"),
                         ("allow", "convert_temperature"))

    def test_pattern_match(self):
        self.assertEqual(self.policy.decide("send_email"), ("approve", "send_*"))

    def test_default_applies_to_unknown_tools(self):
        self.assertEqual(self.policy.decide("mystery"), ("approve", "default"))

    def test_exact_match_beats_pattern(self):
        policy = Policy.from_dict({"tools": {"send_*": "deny",
                                             "send_email": "allow"}})
        self.assertEqual(policy.decide("send_email")[0], "allow")

    def test_check_policy_reports_denied(self):
        result = check_policy(TOOLS, self.policy)
        self.assertFalse(result.ok)
        self.assertEqual(result.denied, ["run_shell_command"])
        self.assertEqual(result.by_decision("allow"), ["convert_temperature"])

    def test_invalid_decision_rejected(self):
        with self.assertRaises(ValueError):
            Policy.from_dict({"tools": {"x": "maybe"}})
        with self.assertRaises(ValueError):
            Policy.from_dict({"default": "allow-everything"})


if __name__ == "__main__":
    unittest.main()
