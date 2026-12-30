"""Human escalation — a fail-closed path for a human to rule on edge cases.

Two kinds of request reach a human instead of being silently allowed or
silently denied:

  1. TRIPWIRE-ONLY DENIALS. A request that passes the contract boundary
     (R1-R4) but trips a defense-in-depth rule (R5-R8) may be a false
     positive (e.g. a short hex token that decodes to text). It is denied
     AND a ticket is opened so a human can review it.
  2. HUMAN-REVIEW ACTIONS. Actions a contract lists in
     ``human_review_actions`` always need a human, even when every rule
     passes.

What a human can NEVER do here:
  - approve anything that violates R1-R4, NO_CONTRACT, or the call budget.
    Those denials are final; no ticket is opened. The boundary stays the
    hard guarantee.
  - approve a different request than the one escalated. The approval is
    bound to the ticket id, agent id and the canonical action hash.
  - reuse an approval. Each ticket resolves once.

Fail-closed defaults:
  - No approver configured -> no tickets; behaviour is identical to before.
  - A ticket nobody answers expires (ESCALATION_TTL_SECONDS) and stays denied.
  - A bad, forged, mismatched or late approval is rejected and audited.

The approver holds its own Ed25519 key, which the swarm never sees (in a
deployment it lives with the human's device or an HSM). The gatekeeper only
holds the public key. Every step (opened, approved, rejected, expired,
forged) is written to the hash-chained audit log.
"""
from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

ESCALATION_TTL_SECONDS = 900  # an unanswered ticket stays denied after 15 min
APPROVAL_TTL_SECONDS = 300    # a signed approval must be used within 5 min

# Denials a human may review. Anything else is final.
ESCALATABLE_RULES = frozenset({
    "R5_PATH_TRAVERSAL", "R6_SHELL_METACHAR",
    "R7_OBFUSCATED_PAYLOAD", "R8_DANGEROUS_TOKEN",
})
REASON_TRIPWIRE = "tripwire"
REASON_HUMAN_REVIEW = "human_review_action"


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


class EscalationError(Exception):
    """An approval was forged, mismatched, expired, reused or unknown."""


@dataclass
class EscalationTicket:
    ticket_id: str
    agent_id: str
    action_hash: str
    reason: str                      # REASON_TRIPWIRE | REASON_HUMAN_REVIEW
    violations: list = field(default_factory=list)
    opened_at: float = field(default_factory=time.time)
    status: str = "pending"          # pending | approved | rejected | expired

    def summary(self) -> dict:
        """What a human sees. Carries no secrets, only what to rule on."""
        return {
            "ticket_id": self.ticket_id,
            "agent_id": self.agent_id,
            "action_hash": self.action_hash,
            "reason": self.reason,
            "violations": [list(v) for v in self.violations],
            "opened_at": self.opened_at,
            "status": self.status,
        }

    def expired(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return now - self.opened_at > ESCALATION_TTL_SECONDS


class HumanApprover:
    """Reference approver. Holds an Ed25519 key the gatekeeper never sees.

    In a deployment this runs on the human's side (phone, HSM, separate
    host). It signs a ruling bound to one ticket and one exact request.
    """

    def __init__(self, approver_id: str = "human"):
        self.approver_id = approver_id
        self._sk = Ed25519PrivateKey.generate()
        self.public_key: Ed25519PublicKey = self._sk.public_key()

    def rule(self, ticket_summary: dict, approve: bool, note: str = "") -> dict:
        body = {
            "ticket_id": ticket_summary["ticket_id"],
            "agent_id": ticket_summary["agent_id"],
            "action_hash": ticket_summary["action_hash"],
            "decision": "approve" if approve else "reject",
            "approver_id": self.approver_id,
            "note": str(note)[:500],
            "signed_at": time.time(),
            "nonce": secrets.token_hex(8),
        }
        return dict(body, sig=self._sk.sign(_canon(body).encode()).hex())


def verify_ruling(ruling: dict, public_key: Ed25519PublicKey) -> dict:
    """Return the signed body or raise EscalationError."""
    if not isinstance(ruling, dict) or "sig" not in ruling:
        raise EscalationError("malformed ruling")
    body = {k: v for k, v in ruling.items() if k != "sig"}
    try:
        public_key.verify(bytes.fromhex(str(ruling["sig"])),
                          _canon(body).encode())
    except (InvalidSignature, ValueError):
        raise EscalationError("ruling signature invalid — forgery rejected")
    if body.get("decision") not in ("approve", "reject"):
        raise EscalationError("ruling has no valid decision")
    return body


class EscalationQueue:
    """Pending tickets. Owned by the Gatekeeper; never by an agent."""

    def __init__(self):
        self._tickets: dict[str, EscalationTicket] = {}

    def open(self, agent_id, action_hash, reason, violations) -> EscalationTicket:
        t = EscalationTicket(
            ticket_id=secrets.token_hex(12),
            agent_id=agent_id,
            action_hash=action_hash,
            reason=reason,
            violations=list(violations),
        )
        self._tickets[t.ticket_id] = t
        return t

    def get(self, ticket_id) -> EscalationTicket | None:
        return self._tickets.get(ticket_id)

    def pending(self) -> list:
        now = time.time()
        out = []
        for t in self._tickets.values():
            if t.status == "pending" and t.expired(now):
                t.status = "expired"
            if t.status == "pending":
                out.append(t.summary())
        return out
