"""Constrained autonomy, dual-human approvals, and Shamir recovery.

HMAC approvals are a dependency-free reference only: the verifier holds the
same secret as the signer. Production must use asymmetric signatures (for
example Ed25519), public verification keys in the gate, and separate human
signing authenticators. This module does not provide OS-level isolation.
"""
from __future__ import annotations
import hashlib, hmac, json, secrets, time
from dataclasses import dataclass
from typing import Mapping

def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def request_digest(request: dict) -> str:
    return hashlib.sha256(_canonical(request)).hexdigest()

# Shamir Secret Sharing over GF(2^8), AES polynomial 0x11B.
def _mul(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1: out ^= a
        a <<= 1
        if a & 0x100: a ^= 0x11B
        b >>= 1
    return out

def _pow(a: int, n: int) -> int:
    out = 1
    while n:
        if n & 1: out = _mul(out, a)
        a = _mul(a, a); n >>= 1
    return out

def _inv(a: int) -> int:
    if not a: raise ZeroDivisionError("zero has no inverse")
    return _pow(a, 254)

@dataclass(frozen=True)
class SecretShare:
    x: int
    data: bytes
    def to_dict(self): return {"x": self.x, "data_hex": self.data.hex()}
    @classmethod
    def from_dict(cls, value): return cls(int(value["x"]), bytes.fromhex(value["data_hex"]))

def split_secret(secret: bytes, n: int = 2, threshold: int = 2) -> list[SecretShare]:
    if not isinstance(secret, bytes) or not secret: raise ValueError("secret must be non-empty bytes")
    if not (2 <= threshold <= n <= 255): raise ValueError("require 2 <= threshold <= n <= 255")
    polys = [[secrets.randbelow(256) for _ in range(threshold - 1)] for _ in secret]
    result = []
    for x in range(1, n + 1):
        data = bytearray()
        for value, coeffs in zip(secret, polys):
            y, xp = value, x
            for c in coeffs:
                y ^= _mul(c, xp); xp = _mul(xp, x)
            data.append(y)
        result.append(SecretShare(x, bytes(data)))
    return result

def combine_shares(shares: list[SecretShare], threshold: int = 2) -> bytes:
    if threshold < 2 or len(shares) < threshold: raise ValueError("not enough shares")
    chosen = shares[:threshold]
    if len({s.x for s in chosen}) != threshold or any(not 1 <= s.x <= 255 for s in chosen):
        raise ValueError("share coordinates must be distinct values in 1..255")
    if len({len(s.data) for s in chosen}) != 1: raise ValueError("share lengths differ")
    out = bytearray()
    for pos in range(len(chosen[0].data)):
        value = 0
        for i, si in enumerate(chosen):
            num = den = 1
            for j, sj in enumerate(chosen):
                if i != j:
                    num = _mul(num, sj.x)
                    den = _mul(den, si.x ^ sj.x)
            value ^= _mul(si.data[pos], _mul(num, _inv(den)))
        out.append(value)
    return bytes(out)

@dataclass(frozen=True)
class Approval:
    holder_id: str
    request_hash: str
    nonce: str
    issued_at: float
    expires_at: float
    signature: str
    def signed_fields(self):
        return {"holder_id": self.holder_id, "request_hash": self.request_hash,
                "nonce": self.nonce, "issued_at": self.issued_at, "expires_at": self.expires_at}

def create_approval(holder_id: str, signing_key: bytes, request: dict, nonce: str,
                    issued_at: float | None = None, expires_at: float | None = None) -> Approval:
    if not holder_id or not isinstance(signing_key, bytes) or len(signing_key) < 32:
        raise ValueError("holder id and >=32-byte signing key required")
    now = time.time() if issued_at is None else float(issued_at)
    expiry = now + 300 if expires_at is None else float(expires_at)
    if expiry <= now: raise ValueError("expiry must follow issue time")
    fields = {"holder_id": holder_id, "request_hash": request_digest(request),
              "nonce": nonce, "issued_at": now, "expires_at": expiry}
    sig = hmac.new(signing_key, _canonical(fields), hashlib.sha256).hexdigest()
    return Approval(signature=sig, **fields)

class DualApprovalError(Exception): pass

class HumanApprovalGate:
    """Reference HMAC verifier. Replace with public-key verification for production."""
    def __init__(self, verification_keys: Mapping[str, bytes], audit, approval_ttl_seconds: int = 300):
        if len(verification_keys) < 2: raise ValueError("two distinct human holders required")
        if any(not isinstance(k, bytes) or len(k) < 32 for k in verification_keys.values()):
            raise ValueError("each key must be at least 32 bytes")
        self._keys, self.audit = dict(verification_keys), audit
        self.ttl = approval_ttl_seconds
        self._used_nonces = set()

    def verify(self, request: dict, approvals: list[Approval]) -> str:
        digest = request_digest(request)
        if len(approvals) != 2: raise DualApprovalError("exactly two approvals required")
        holders = [a.holder_id for a in approvals]
        if len(set(holders)) != 2: raise DualApprovalError("two distinct holders required")
        nonces = {a.nonce for a in approvals}
        if len(nonces) != 1: raise DualApprovalError("approvals must share one nonce")
        nonce, now = next(iter(nonces)), time.time()
        if nonce in self._used_nonces: raise DualApprovalError("approval replay rejected")
        for a in approvals:
            key = self._keys.get(a.holder_id)
            if key is None: raise DualApprovalError("unknown human key holder")
            if not hmac.compare_digest(a.request_hash, digest):
                raise DualApprovalError("approval bound to another operation")
            if a.issued_at > now + 30 or a.expires_at < now or a.expires_at - a.issued_at > self.ttl:
                raise DualApprovalError("approval expired or outside validity policy")
            expected = hmac.new(key, _canonical(a.signed_fields()), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, a.signature):
                raise DualApprovalError("invalid human approval signature")
        self._used_nonces.add(nonce)
        self.audit.emit("dual_human_approval_verified", "authorization-gate",
                        {"request_hash": digest, "holders": sorted(holders), "nonce": nonce})
        return digest

DEFAULT_PROTECTED_ACTIONS = frozenset({
    "change_policy", "change_contract", "grant_privilege", "deploy_production",
    "delete_audit_history", "recover_root_secret", "rotate_root_keys",
    "disable_safety", "resume_autonomy",
})

class AutonomyController:
    """Routine actions remain autonomous within Gatekeeper contracts; protected actions need two humans."""
    def __init__(self, gatekeeper, audit, approval_gate: HumanApprovalGate,
                 protected_actions=DEFAULT_PROTECTED_ACTIONS):
        self.gatekeeper, self.audit, self.approval_gate = gatekeeper, audit, approval_gate
        self.protected_actions = frozenset(protected_actions)
        self.halted = False

    def emergency_stop(self, actor_id: str, reason: str) -> None:
        if not actor_id or not reason: raise ValueError("actor_id and reason required")
        self.halted = True
        self.audit.emit("emergency_stop", actor_id, {"reason": reason})

    def execute(self, request: dict, handler, approvals: list[Approval] | None = None):
        action = request.get("action")
        if self.halted and action != "resume_autonomy":
            self.audit.emit("action_blocked_halted", request.get("agent_id", "?"), {"action": action})
            raise DualApprovalError("autonomy is halted")
        if action in self.protected_actions:
            if approvals is None: raise DualApprovalError("protected action requires two human approvals")
            self.approval_gate.verify(request, approvals)
        elif approvals:
            self.audit.emit("unnecessary_approval_supplied", request.get("agent_id", "?"), {"action": action})
        permit = self.gatekeeper.authorize(request)
        result = self.gatekeeper.execute(permit, request, handler)
        if action == "resume_autonomy":
            self.halted = False
            self.audit.emit("autonomy_resumed", request.get("agent_id", "?"),
                            {"action_hash": request_digest(request)})
        return result
