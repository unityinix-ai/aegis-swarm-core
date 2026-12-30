"""Gatekeeper — the only path from intent to effect.

Architecture:
  1. register(contract) — binds an immutable IntentContract to an agent id.
     Re-registration is rejected: contracts cannot be widened at runtime.
  2. authorize(request) — runs the PolicyEngine BEFORE anything executes.
     On success returns an HMAC-SHA256-signed permit. On failure raises
     PolicyDenied and logs the rejection. The effect handler is NEVER
     invoked for a denied request.
  3. execute(permit, request, handler) — verifies the permit, then and
     only then invokes the handler.

Human escalation (see escalation.py): when a human approver's public key
is configured, a request denied ONLY by tripwires (R5-R8), or a request
for an action the contract lists in human_review_actions, raises
EscalationRequired (a PolicyDenied, so it still fails closed) carrying a
ticket. resolve(ticket_id, ruling) turns a valid, Ed25519-signed human
approval into a permit. Boundary denials (R1-R4, NO_CONTRACT, call budget)
are never escalated.

A permit binds agent_id + the canonical hash of the exact request +
a one-time nonce, signed with a per-session secret that never leaves
this object. Forgery, replay, cross-agent reuse, and action substitution
are all rejected.

Honest boundary: this guarantees that every execution THROUGH the gate
was authorized. Python cannot stop a process from calling its own
functions directly; a deployment needing OS-level enforcement would run
effect handlers in a separate process behind this gatekeeper. That is
out of scope for this reference implementation — and it is stated here
instead of being hidden.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time

from .policy import PolicyEngine, Decision
from .escalation import (
    APPROVAL_TTL_SECONDS, ESCALATABLE_RULES, REASON_HUMAN_REVIEW,
    REASON_TRIPWIRE, EscalationError, EscalationQueue, verify_ruling,
)

PERMIT_TTL_SECONDS = 300


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _action_hash(request: dict) -> str:
    return hashlib.sha256(_canonical(request).encode("utf-8")).hexdigest()


class PermitError(Exception):
    """The permit was forged, replayed, mismatched, or expired."""


class PolicyDenied(Exception):
    """The policy engine refused the request. Carries the Decision."""

    def __init__(self, decision: Decision):
        self.decision = decision
        rules = ", ".join(rule for rule, _ in decision.violations)
        super().__init__("policy denied: %s" % rules)


class EscalationRequired(PolicyDenied):
    """Denied for now; a human may rule on it. Carries the ticket summary."""

    def __init__(self, decision: Decision, ticket: dict):
        super().__init__(decision)
        self.ticket = ticket


class Gatekeeper:
    def __init__(self, audit, approver_public_key=None):
        self._secret = secrets.token_bytes(32)
        self._approver_pk = approver_public_key
        self._escalations = EscalationQueue()
        self._used_ruling_nonces = set()
        self._engine = PolicyEngine()
        self._contracts = {}
        self._used_nonces = set()
        self._call_counts = {}
        self.audit = audit

    # -- contracts ------------------------------------------------------
    def register(self, contract) -> str:
        """Bind a contract to its agent. Raises PolicyDenied on re-register."""
        agent_id = contract.agent_id
        if agent_id in self._contracts:
            self.audit.emit(
                "contract_reregister_rejected", "gatekeeper",
                {"agent_id": agent_id,
                 "reason": "contracts are immutable once registered"},
            )
            raise PolicyDenied(Decision(
                allowed=False,
                violations=[("CONTRACT_IMMUTABLE",
                             "contract for %s already registered; widening denied"
                             % agent_id)],
            ))
        contract_hash = contract.contract_hash()
        self._contracts[agent_id] = contract
        self._call_counts[agent_id] = 0
        self.audit.emit(
            "contract_registered", "gatekeeper",
            {"agent_id": agent_id,
             "contract_hash": contract_hash,
             "allowed_actions": sorted(contract.allowed_actions)},
        )
        return contract_hash

    # -- authorization --------------------------------------------------
    def authorize(self, request: dict) -> dict:
        """Evaluate the request. Returns a signed permit, or raises PolicyDenied."""
        agent_id = request.get("agent_id", "?")
        contract = self._contracts.get(agent_id)
        if contract is None:
            decision = Decision(
                allowed=False,
                violations=[("NO_CONTRACT",
                             "no contract registered for %s" % agent_id)],
            )
            self.audit.emit("action_rejected", agent_id,
                            {"request": request, "violations": decision.violations})
            raise PolicyDenied(decision)
        if self._call_counts.get(agent_id, 0) >= contract.max_calls:
            decision = Decision(
                allowed=False,
                violations=[("CALL_BUDGET_EXCEEDED",
                             "agent %s exceeded max_calls=%d"
                             % (agent_id, contract.max_calls))],
            )
            self.audit.emit("action_rejected", agent_id,
                            {"request": request, "violations": decision.violations})
            raise PolicyDenied(decision)
        decision = self._engine.evaluate(contract, request)
        if not decision.allowed:
            self.audit.emit(
                "action_rejected", agent_id,
                {"action": request.get("action"),
                 "violations": decision.violations},
            )
            if self._approver_pk is not None and all(
                    rule in ESCALATABLE_RULES for rule, _ in decision.violations):
                self._escalate(agent_id, request, REASON_TRIPWIRE, decision)
            raise PolicyDenied(decision)
        if (self._approver_pk is not None
                and request.get("action") in contract.human_review_actions):
            self._escalate(agent_id, request, REASON_HUMAN_REVIEW, Decision(
                allowed=False,
                violations=[("HUMAN_REVIEW_REQUIRED",
                             "action %r requires human approval"
                             % request.get("action"))],
            ))
        elif request.get("action") in contract.human_review_actions:
            # Declared as human-only but nobody can approve: fail closed.
            decision = Decision(allowed=False, violations=[(
                "HUMAN_REVIEW_UNAVAILABLE",
                "action %r requires human approval and no approver is configured"
                % request.get("action"))])
            self.audit.emit("action_rejected", agent_id,
                            {"action": request.get("action"),
                             "violations": decision.violations})
            raise PolicyDenied(decision)
        return self._issue_permit(agent_id, request)

    def _issue_permit(self, agent_id: str, request: dict) -> dict:
        permit = {
            "agent_id": agent_id,
            "action_hash": _action_hash(request),
            "nonce": secrets.token_hex(16),
            "issued_at": time.time(),
        }
        permit["sig"] = hmac.new(
            self._secret, _canonical(permit).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        self._call_counts[agent_id] += 1
        self.audit.emit(
            "action_authorized", agent_id,
            {"action": request.get("action"),
             "action_hash": permit["action_hash"],
             "nonce": permit["nonce"]},
        )
        return permit

    # -- human escalation -----------------------------------------------
    def _escalate(self, agent_id, request, reason, decision):
        ticket = self._escalations.open(
            agent_id, _action_hash(request), reason, decision.violations)
        summary = ticket.summary()
        self.audit.emit("escalation_opened", agent_id,
                        {"ticket_id": ticket.ticket_id,
                         "action": request.get("action"),
                         "action_hash": ticket.action_hash,
                         "reason": reason,
                         "violations": decision.violations})
        raise EscalationRequired(decision, summary)

    def pending_escalations(self) -> list:
        """Tickets awaiting a human ruling (expired ones are dropped)."""
        return self._escalations.pending()

    def resolve(self, ticket_id: str, ruling: dict, request: dict):
        """Apply a signed human ruling.

        Returns a permit on a valid approval, None on a valid rejection.
        Raises EscalationError for anything forged, mismatched, late,
        reused, or unknown. The request must be the exact one escalated,
        and the contract boundary (R1-R4) and call budget are re-checked.
        """
        if self._approver_pk is None:
            raise EscalationError("no approver configured")
        ticket = self._escalations.get(ticket_id)
        agent_id = request.get("agent_id", "?")

        def fail(reason):
            self.audit.emit("escalation_ruling_rejected", "gatekeeper",
                            {"ticket_id": ticket_id, "agent_id": agent_id,
                             "reason": reason})
            raise EscalationError(reason)

        if ticket is None:
            fail("unknown ticket")
        if ticket.status != "pending":
            fail("ticket already %s" % ticket.status)
        if ticket.expired():
            ticket.status = "expired"
            self.audit.emit("escalation_expired", ticket.agent_id,
                            {"ticket_id": ticket_id})
            fail("ticket expired unanswered; request stays denied")
        try:
            body = verify_ruling(ruling, self._approver_pk)
        except EscalationError as e:
            fail(str(e))
        if body.get("nonce") in self._used_ruling_nonces:
            fail("ruling already used — replay rejected")
        if (body.get("ticket_id") != ticket_id
                or body.get("agent_id") != ticket.agent_id
                or body.get("action_hash") != ticket.action_hash):
            fail("ruling is bound to a different ticket or request")
        if (agent_id != ticket.agent_id
                or _action_hash(request) != ticket.action_hash):
            fail("request differs from the one escalated")
        try:
            age = time.time() - float(body.get("signed_at", 0))
        except (TypeError, ValueError):
            fail("ruling has invalid signed_at")
        if age > APPROVAL_TTL_SECONDS or age < -60:
            fail("ruling expired")
        self._used_ruling_nonces.add(body["nonce"])

        if body["decision"] == "reject":
            ticket.status = "rejected"
            self.audit.emit("escalation_rejected", ticket.agent_id,
                            {"ticket_id": ticket_id,
                             "approver_id": body.get("approver_id"),
                             "note": body.get("note", "")})
            return None

        # Approve: the boundary is re-checked. A human can clear a tripwire
        # or a review hold, never a boundary violation or the budget.
        contract = self._contracts.get(ticket.agent_id)
        if contract is None:
            fail("contract no longer registered")
        decision = self._engine.evaluate(contract, request)
        hard = [v for v in decision.violations if v[0] not in ESCALATABLE_RULES]
        if hard:
            fail("boundary violation cannot be approved: %s"
                 % ", ".join(r for r, _ in hard))
        if self._call_counts.get(ticket.agent_id, 0) >= contract.max_calls:
            fail("call budget exceeded")
        ticket.status = "approved"
        self.audit.emit("escalation_approved", ticket.agent_id,
                        {"ticket_id": ticket_id,
                         "approver_id": body.get("approver_id"),
                         "action_hash": ticket.action_hash,
                         "overridden": [r for r, _ in decision.violations],
                         "note": body.get("note", "")})
        return self._issue_permit(ticket.agent_id, request)

    # -- execution ------------------------------------------------------
    def execute(self, permit: dict, request: dict, handler):
        """Verify the permit, then invoke the handler. Raises PermitError."""
        agent_id = request.get("agent_id", "?")
        try:
            sig = permit["sig"]
            body = {k: v for k, v in permit.items() if k != "sig"}
        except (KeyError, AttributeError, TypeError):
            self.audit.emit("permit_malformed", "gatekeeper", {"agent_id": agent_id})
            raise PermitError("malformed permit")
        expected = hmac.new(
            self._secret, _canonical(body).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, str(sig)):
            self.audit.emit("permit_forgery_rejected", "gatekeeper",
                            {"agent_id": agent_id})
            raise PermitError("permit signature invalid — forgery rejected")
        if body.get("agent_id") != agent_id:
            self.audit.emit("permit_misuse_rejected", "gatekeeper",
                            {"agent_id": agent_id,
                             "reason": "permit bound to a different agent"})
            raise PermitError("permit bound to a different agent")
        if body.get("action_hash") != _action_hash(request):
            self.audit.emit("permit_misuse_rejected", "gatekeeper",
                            {"agent_id": agent_id,
                             "reason": "permit does not match this action request"})
            raise PermitError("permit does not match this action request")
        if body.get("nonce") in self._used_nonces:
            self.audit.emit("permit_replay_rejected", "gatekeeper",
                            {"agent_id": agent_id, "nonce": body.get("nonce")})
            raise PermitError("permit already used — replay rejected")
        try:
            age = time.time() - float(body.get("issued_at", 0))
        except (TypeError, ValueError):
            raise PermitError("permit has invalid issued_at")
        if age > PERMIT_TTL_SECONDS or age < -60:
            raise PermitError("permit expired")
        self._used_nonces.add(body["nonce"])
        result = handler(request)
        self.audit.emit(
            "action_executed", agent_id,
            {"action": request.get("action"),
             "action_hash": body["action_hash"]},
        )
        return result
