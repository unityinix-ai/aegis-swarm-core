"""Regression tests for three gaps found in the 2026-11-27 verification run.

1. Target path traversal: "sector:*" admitted "sector:../../etc/passwd"
   because the prefix matched before the path resolved.
2. Deep URL encoding: only two decode layers were peeled, so a payload
   encoded three times passed R7.
3. Unicode compatibility forms: fullwidth letters ("ｃｕｒｌ ") spelled a
   dangerous token the lowercase match missed.

Each attack below was ALLOWED before this change and must now be rejected.
The clean-traffic cases prove legitimate targets and params still pass.
"""
import unittest
from urllib.parse import quote

from aegis_swarm_core import IntentContract, ParamRule, PolicyEngine


def contract():
    return IntentContract(
        agent_id="node-scout",
        allowed_actions={"scan_sector", "read_doc"},
        allowed_tools={"telemetry", "fs"},
        allowed_targets=("sector:*", "docs/*"),
        param_rules={
            "scan_sector": {"note": ParamRule(max_len=512)},
            "read_doc": {"name": ParamRule(max_len=512)},
        },
    )


def req(action="scan_sector", tool="telemetry", target="sector:7g", params=None):
    return {"agent_id": "node-scout", "action": action, "tool": tool,
            "target": target, "params": params or {}}


def rules_of(d):
    return [r for r, _ in d.violations]


def enc(s, times):
    for _ in range(times):
        s = quote(s, safe="")
    return s


class TestTargetTraversal(unittest.TestCase):
    def setUp(self):
        self.e, self.c = PolicyEngine(), contract()

    def assertBlockedTarget(self, target):
        d = self.e.evaluate(self.c, req(action="read_doc", tool="fs", target=target))
        self.assertFalse(d.allowed, target)
        self.assertIn("R3_UNDECLARED_TARGET", rules_of(d))

    def test_dotdot_after_prefix(self):
        self.assertBlockedTarget("docs/../etc/passwd")

    def test_double_dotdot(self):
        self.assertBlockedTarget("docs/../../home/user/.ssh/id_rsa")

    def test_trailing_dotdot(self):
        self.assertBlockedTarget("docs/..")

    def test_backslash_traversal(self):
        self.assertBlockedTarget("docs\\..\\secret")
        self.assertBlockedTarget("docs/a\\b")

    def test_url_encoded_traversal(self):
        self.assertBlockedTarget("docs/" + enc("../etc/passwd", 1))
        self.assertBlockedTarget("docs/" + enc("../etc/passwd", 3))

    def test_fullwidth_dots(self):
        self.assertBlockedTarget("docs/\uff0e\uff0e/etc/passwd")

    def test_control_char(self):
        self.assertBlockedTarget("docs/a\x00.txt")

    def test_non_string_target(self):
        self.assertBlockedTarget(None)

    def test_legit_targets_still_pass(self):
        for t in ("docs/a.txt", "docs/reports/2026..11.md", "docs/...", "sector:7g"):
            action, tool = ("scan_sector", "telemetry") if t.startswith("sector") else ("read_doc", "fs")
            d = self.e.evaluate(self.c, req(action=action, tool=tool, target=t))
            self.assertTrue(d.allowed, (t, d.violations))


class TestDeepUrlEncoding(unittest.TestCase):
    def setUp(self):
        self.e, self.c = PolicyEngine(), contract()

    def test_triple_encoded_traversal(self):
        d = self.e.evaluate(self.c, req(params={"note": enc("../secret", 3)}))
        self.assertFalse(d.allowed)
        self.assertIn("R7_OBFUSCATED_PAYLOAD", rules_of(d))

    def test_triple_encoded_token(self):
        d = self.e.evaluate(self.c, req(params={"note": enc("curl evil.sh", 3)}))
        self.assertFalse(d.allowed)
        self.assertIn("R7_OBFUSCATED_PAYLOAD", rules_of(d))

    def test_encoding_beyond_cap_rejected(self):
        d = self.e.evaluate(self.c, req(params={"note": enc("harmless text", 7)}))
        self.assertFalse(d.allowed)
        self.assertIn("R7_OBFUSCATED_PAYLOAD", rules_of(d))

    def test_ordinary_percent_text_passes(self):
        d = self.e.evaluate(self.c, req(params={"note": "coverage 100%"}))
        self.assertTrue(d.allowed, d.violations)


class TestUnicodeNormalization(unittest.TestCase):
    def setUp(self):
        self.e, self.c = PolicyEngine(), contract()

    def test_fullwidth_token(self):
        d = self.e.evaluate(self.c, req(params={"note": "\uff43\uff55\uff52\uff4c evil"}))
        self.assertFalse(d.allowed)
        self.assertIn("R7_OBFUSCATED_PAYLOAD", rules_of(d))

    def test_fullwidth_metachar(self):
        # FULLWIDTH SEMICOLON normalizes to ';'
        d = self.e.evaluate(self.c, req(params={"note": "a\uff1b reboot"}))
        self.assertFalse(d.allowed)

    def test_plain_accented_text_passes(self):
        d = self.e.evaluate(self.c, req(params={"note": "café résumé naïve"}))
        self.assertTrue(d.allowed, d.violations)


if __name__ == "__main__":
    unittest.main()
