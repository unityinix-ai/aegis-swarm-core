import os, tempfile, unittest
from aegis_swarm_core.audit_chain import AuditChain
from aegis_swarm_core.autonomy import (Approval, AutonomyController, DualApprovalError,
    HumanApprovalGate, combine_shares, create_approval, split_secret)
from aegis_swarm_core.contracts import IntentContract
from aegis_swarm_core.gatekeeper import Gatekeeper
from aegis_swarm_core.swarm import SwarmNode

class AutonomySecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = AuditChain(os.path.join(self.tmp.name, "audit.jsonl"))
        self.gatekeeper = Gatekeeper(self.audit)
        self.contract = IntentContract(agent_id="node-test",
            allowed_actions=frozenset({"routine_check", "deploy_production", "resume_autonomy"}),
            allowed_tools=frozenset({"test"}), allowed_targets=("local:test",),
            param_rules={"routine_check": {}, "deploy_production": {}, "resume_autonomy": {}})
        self.gatekeeper.register(self.contract)
        self.keys = {"holder-a": b"A"*32, "holder-b": b"B"*32}
        self.approval_gate = HumanApprovalGate(self.keys, self.audit)
        self.controller = AutonomyController(self.gatekeeper, self.audit, self.approval_gate)

    def tearDown(self):
        self.audit.close(); self.tmp.cleanup()

    def request(self, action):
        return {"agent_id":"node-test", "action":action, "tool":"test",
                "target":"local:test", "params":{}}

    def approvals(self, request, nonce="n-1"):
        return [create_approval(h, k, request, nonce) for h, k in self.keys.items()]

    def test_shamir_two_of_two(self):
        secret = b"recovery-material"
        shares = split_secret(secret)
        self.assertEqual(combine_shares(shares), secret)
        with self.assertRaises(ValueError): combine_shares(shares[:1])

    def test_shamir_three_of_five(self):
        secret = b"threshold-secret"
        shares = split_secret(secret, 5, 3)
        self.assertEqual(combine_shares([shares[0], shares[2], shares[4]], 3), secret)

    def test_routine_action_remains_autonomous(self):
        req = self.request("routine_check")
        self.assertEqual(self.controller.execute(req, lambda r: {"ok":True}), {"ok":True})

    def test_protected_action_requires_two_humans(self):
        with self.assertRaises(DualApprovalError):
            self.controller.execute(self.request("deploy_production"), lambda r:"deployed")

    def test_two_humans_approve_exact_action(self):
        req = self.request("deploy_production")
        self.assertEqual(self.controller.execute(req, lambda r:"deployed", self.approvals(req)), "deployed")

    def test_same_holder_cannot_fill_both_slots(self):
        req = self.request("deploy_production")
        one = create_approval("holder-a", self.keys["holder-a"], req, "n-2")
        with self.assertRaises(DualApprovalError):
            self.controller.execute(req, lambda r:"deployed", [one, one])

    def test_approval_replay_rejected(self):
        req = self.request("deploy_production"); approvals = self.approvals(req, "n-replay")
        self.controller.execute(req, lambda r:"deployed", approvals)
        with self.assertRaises(DualApprovalError): self.approval_gate.verify(req, approvals)

    def test_approval_bound_to_exact_request(self):
        req = self.request("deploy_production"); approvals = self.approvals(req, "n-bind")
        with self.assertRaises(DualApprovalError):
            self.approval_gate.verify(dict(req, target="local:other"), approvals)

    def test_bad_signature_rejected(self):
        req = self.request("deploy_production")
        a = create_approval("holder-a", self.keys["holder-a"], req, "n-bad")
        forged = Approval(a.holder_id, a.request_hash, a.nonce, a.issued_at, a.expires_at, "0"*64)
        b = create_approval("holder-b", self.keys["holder-b"], req, "n-bad")
        with self.assertRaises(DualApprovalError): self.approval_gate.verify(req, [forged, b])

    def test_emergency_stop_blocks_routine_action(self):
        self.controller.emergency_stop("operator-a", "incident")
        with self.assertRaises(DualApprovalError):
            self.controller.execute(self.request("routine_check"), lambda r:"ran")

    def test_swarm_node_refuses_protected_action_without_controller(self):
        node = SwarmNode("scout", self.gatekeeper, self.audit)
        with self.assertRaises(DualApprovalError):
            node.act("deploy_production", "telemetry", "sector:7g", {})

    def test_resume_requires_two_humans(self):
        self.controller.emergency_stop("operator-a", "incident")
        req = self.request("resume_autonomy")
        with self.assertRaises(DualApprovalError): self.controller.execute(req, lambda r:"resumed")
        self.assertEqual(self.controller.execute(req, lambda r:"resumed", self.approvals(req, "n-resume")), "resumed")
        self.assertFalse(self.controller.halted)

if __name__ == "__main__": unittest.main()
