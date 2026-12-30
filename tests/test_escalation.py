"""Human escalation: fail-closed, signed, bound, single-use, boundary-safe."""
import base64
import os
import tempfile
import time
import unittest
from unittest import mock

from aegis_swarm_core import (
    AuditChain, EscalationError, EscalationRequired, Gatekeeper,
    HumanApprover, IntentContract, ParamRule, PolicyDenied, verify_chain,
)
from aegis_swarm_core import escalation as esc


def contract(review=()):
    return IntentContract(
        agent_id="node-scout",
        allowed_actions={"scan_sector", "write_note", "purge_cache"},
        allowed_tools={"telemetry", "notes"},
        allowed_targets=("sector:*", "note:*", "cache:*"),
        param_rules={
            "scan_sector": {"sector": ParamRule(pattern=r"[A-Za-z0-9:_-]+"),
                            "depth": ParamRule(ptype="integer")},
            "write_note": {"text": ParamRule(max_len=200)},
            "purge_cache": {},
        },
        max_calls=10,
        human_review_actions=review,
    )


def note(text):
    return {"agent_id": "node-scout", "action": "write_note", "tool": "notes",
            "target": "note:1", "params": {"text": text}}


PURGE = {"agent_id": "node-scout", "action": "purge_cache", "tool": "telemetry",
         "target": "cache:all", "params": {}}
SCAN = {"agent_id": "node-scout", "action": "scan_sector", "tool": "telemetry",
        "target": "sector:7g", "params": {"sector": "sector:7g", "depth": 1}}
# Benign note that trips R7: base64 wrapper decoding to "curl " text.
TRIPWIRE_NOTE = note(base64.b64encode(b"curl docs").decode())


def make(review=(), approver=True):
    tmp = tempfile.mkdtemp()
    path = os.path.join(tmp, "audit.jsonl")
    audit = AuditChain(path)
    human = HumanApprover("alex") if approver else None
    gate = Gatekeeper(audit, approver_public_key=human.public_key if human else None)
    gate.register(contract(review))
    return gate, human, audit, path


def events(path):
    import json
    with open(path) as f:
        return [json.loads(l)["event_type"] for l in f if l.strip()]


class NoApprover(unittest.TestCase):
    def test_tripwire_denial_unchanged_without_approver(self):
        gate, _, _, _ = make(approver=False)
        with self.assertRaises(PolicyDenied) as cm:
            gate.authorize(TRIPWIRE_NOTE)
        self.assertNotIsInstance(cm.exception, EscalationRequired)

    def test_review_action_fails_closed_without_approver(self):
        gate, _, _, _ = make(review={"purge_cache"}, approver=False)
        with self.assertRaises(PolicyDenied) as cm:
            gate.authorize(PURGE)
        self.assertIn("HUMAN_REVIEW_UNAVAILABLE",
                      [r for r, _ in cm.exception.decision.violations])

    def test_contract_hash_stable_when_unused(self):
        self.assertEqual(contract().contract_hash(), contract(()).contract_hash())
        self.assertNotEqual(contract().contract_hash(),
                            contract({"purge_cache"}).contract_hash())


class Escalation(unittest.TestCase):
    def test_tripwire_opens_ticket_and_stays_denied(self):
        gate, _, _, path = make()
        with self.assertRaises(EscalationRequired) as cm:
            gate.authorize(TRIPWIRE_NOTE)
        t = cm.exception.ticket
        self.assertEqual(t["reason"], "tripwire")
        self.assertIsInstance(cm.exception, PolicyDenied)  # still fails closed
        self.assertEqual(len(gate.pending_escalations()), 1)
        self.assertIn("escalation_opened", events(path))

    def test_boundary_violation_never_escalates(self):
        gate, _, _, _ = make()
        for bad in (dict(SCAN, action="delete_all"),
                    dict(SCAN, tool="shell"),
                    dict(SCAN, target="host:prod"),
                    dict(SCAN, params={"sector": "x", "evil": 1}),
                    # boundary + tripwire together: still final
                    dict(SCAN, tool="shell", params={"sector": "a;b", "depth": 1})):
            with self.assertRaises(PolicyDenied) as cm:
                gate.authorize(bad)
            self.assertNotIsInstance(cm.exception, EscalationRequired, bad)
        self.assertEqual(gate.pending_escalations(), [])

    def test_approval_issues_working_permit(self):
        gate, human, _, path = make()
        with self.assertRaises(EscalationRequired) as cm:
            gate.authorize(TRIPWIRE_NOTE)
        ruling = human.rule(cm.exception.ticket, approve=True, note="docs link")
        permit = gate.resolve(cm.exception.ticket["ticket_id"], ruling, TRIPWIRE_NOTE)
        self.assertEqual(gate.execute(permit, TRIPWIRE_NOTE, lambda r: "ok"), "ok")
        ev = events(path)
        self.assertIn("escalation_approved", ev)
        self.assertIn("action_executed", ev)
        self.assertTrue(verify_chain(path)["ok"])

    def test_rejection_returns_none_and_closes(self):
        gate, human, _, path = make()
        with self.assertRaises(EscalationRequired) as cm:
            gate.authorize(TRIPWIRE_NOTE)
        tid = cm.exception.ticket["ticket_id"]
        self.assertIsNone(gate.resolve(tid, human.rule(cm.exception.ticket, False),
                                       TRIPWIRE_NOTE))
        self.assertIn("escalation_rejected", events(path))
        with self.assertRaises(EscalationError):
            gate.resolve(tid, human.rule(cm.exception.ticket, True), TRIPWIRE_NOTE)

    def test_review_action_needs_human_even_when_rules_pass(self):
        gate, human, _, _ = make(review={"purge_cache"})
        gate.authorize(SCAN)  # unaffected action still flows
        with self.assertRaises(EscalationRequired) as cm:
            gate.authorize(PURGE)
        self.assertEqual(cm.exception.ticket["reason"], "human_review_action")
        permit = gate.resolve(cm.exception.ticket["ticket_id"],
                              human.rule(cm.exception.ticket, True), PURGE)
        self.assertEqual(gate.execute(permit, PURGE, lambda r: 1), 1)


class Attacks(unittest.TestCase):
    def _ticket(self, gate):
        with self.assertRaises(EscalationRequired) as cm:
            gate.authorize(TRIPWIRE_NOTE)
        return cm.exception.ticket

    def test_forged_ruling_rejected(self):
        gate, _, _, path = make()
        t = self._ticket(gate)
        impostor = HumanApprover("mallory")
        with self.assertRaises(EscalationError):
            gate.resolve(t["ticket_id"], impostor.rule(t, True), TRIPWIRE_NOTE)
        self.assertIn("escalation_ruling_rejected", events(path))

    def test_tampered_ruling_rejected(self):
        gate, human, _, _ = make()
        t = self._ticket(gate)
        r = human.rule(t, False)
        r["decision"] = "approve"
        with self.assertRaises(EscalationError):
            gate.resolve(t["ticket_id"], r, TRIPWIRE_NOTE)

    def test_request_substitution_rejected(self):
        gate, human, _, _ = make()
        t = self._ticket(gate)
        swapped = note(base64.b64encode(b"rm -rf /").decode())
        with self.assertRaises(EscalationError):
            gate.resolve(t["ticket_id"], human.rule(t, True), swapped)

    def test_ruling_for_other_ticket_rejected(self):
        gate, human, _, _ = make()
        t1 = self._ticket(gate)
        t2 = self._ticket(gate)
        with self.assertRaises(EscalationError):
            gate.resolve(t2["ticket_id"], human.rule(t1, True), TRIPWIRE_NOTE)

    def test_ruling_replay_rejected(self):
        gate, human, _, _ = make()
        t = self._ticket(gate)
        r = human.rule(t, True)
        gate.resolve(t["ticket_id"], r, TRIPWIRE_NOTE)
        with self.assertRaises(EscalationError):
            gate.resolve(t["ticket_id"], r, TRIPWIRE_NOTE)

    def test_unknown_ticket_rejected(self):
        gate, human, _, _ = make()
        t = self._ticket(gate)
        with self.assertRaises(EscalationError):
            gate.resolve("deadbeef", human.rule(t, True), TRIPWIRE_NOTE)

    def test_unanswered_ticket_expires_denied(self):
        gate, human, _, path = make()
        t = self._ticket(gate)
        later = time.time() + esc.ESCALATION_TTL_SECONDS + 5
        with mock.patch("time.time", return_value=later):
            self.assertEqual(gate.pending_escalations(), [])
            with self.assertRaises(EscalationError):
                gate.resolve(t["ticket_id"], human.rule(t, True), TRIPWIRE_NOTE)

    def test_stale_ruling_rejected(self):
        gate, human, _, _ = make()
        t = self._ticket(gate)
        r = human.rule(t, True)
        with mock.patch("time.time",
                        return_value=time.time() + esc.APPROVAL_TTL_SECONDS + 5):
            with self.assertRaises(EscalationError):
                gate.resolve(t["ticket_id"], r, TRIPWIRE_NOTE)

    def test_budget_still_enforced_on_approval(self):
        gate, human, _, _ = make()
        t = self._ticket(gate)
        for _ in range(10):
            gate.authorize(SCAN)
        with self.assertRaises(EscalationError):
            gate.resolve(t["ticket_id"], human.rule(t, True), TRIPWIRE_NOTE)


if __name__ == "__main__":
    unittest.main()
