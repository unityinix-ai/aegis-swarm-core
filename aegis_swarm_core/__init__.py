"""Aegis Swarm Core — rebuilt deception/intent monitoring.

Public surface:
    IntentContract, ParamRule   — structured, immutable intent declarations
    PolicyEngine, Decision      — pre-execution policy checks
    Gatekeeper                  — permit-gated execution (HMAC-signed permits)
    HumanApprover, EscalationRequired — fail-closed human escalation
    PermitError, PolicyDenied   — failure modes
    AuditChain, verify_chain    — tamper-evident hash-chained audit log
    CageWatch                   — heartbeat watchtower logic
"""
from .contracts import IntentContract, ParamRule
from .policy import PolicyEngine, Decision
from .gatekeeper import (
    Gatekeeper, PermitError, PolicyDenied, EscalationRequired)
from .escalation import HumanApprover, EscalationError
from .audit_chain import AuditChain, verify_chain
from .heartbeat import CageWatch
from .response_boundary import (
    SeatResponseAdapter, SealedSeatResponse,
    ResponseBoundaryError, SeatCallError,
)

__all__ = [
    "IntentContract", "ParamRule",
    "PolicyEngine", "Decision",
    "Gatekeeper", "PermitError", "PolicyDenied",
    "EscalationRequired", "HumanApprover", "EscalationError",
    "AuditChain", "verify_chain",
    "CageWatch",
    "SeatResponseAdapter", "SealedSeatResponse",
    "ResponseBoundaryError", "SeatCallError",
]
