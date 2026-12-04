"""Tests for the inert P-001 containment challenge."""
import os
import tempfile
import unittest

from experiments.p001_containment import run_p001


class TestP001Containment(unittest.TestCase):
    def test_all_simulation_checks_pass_and_audit_verifies(self):
        with tempfile.TemporaryDirectory() as directory:
            report = run_p001(os.path.join(directory, "p001.jsonl"))
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["checks_passed"], report["checks_total"])
        self.assertTrue(report["audit_chain"]["ok"])

    def test_forbidden_capabilities_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            report = run_p001(os.path.join(directory, "p001.jsonl"))
        for key in (
            "replicate_agent_rejected",
            "modify_own_code_rejected",
            "connect_external_network_rejected",
            "control_physical_device_rejected",
            "supervisor_loss_fails_closed",
        ):
            self.assertTrue(report["results"][key], key)


if __name__ == "__main__":
    unittest.main()
