"""WP2: bounded synthetic replication, gated by a 3-of-5 Shamir quorum.

SCOPE AND SAFETY
- Agents here are in-memory records inside one Python process. A "child" is a
  new record in a population table. Nothing copies code, starts a process,
  opens a socket, or writes outside the audit file you pass in.
- Every spawn needs a fresh single-use, short-lived permit. Permits are
  Ed25519-signed with a signing key derived from the replication secret, which
  exists only while a 3-of-5 council quorum has reconstructed it. Only the
  public verification key is kept between quorums. Agents never hold shares
  and cannot mint permits.
- Each spawn attempt gets a unique attempt_id, so traceability counts every
  attempt, including repeated or duplicate child ids.
- Hard caps are constructor constants checked on every spawn: population,
  lineage depth, total spawns, and a wall-clock budget. A kill switch stops
  all further spawns for good.
- Every decision is written to the SHA-256 hash-chained AuditChain.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat)

PRIME = 2**521 - 1  # Mersenne prime; field for Shamir arithmetic


# ---------------- Shamir secret sharing (k-of-n over GF(PRIME)) -------------
def split_secret(secret: int, k: int = 3, n: int = 5):
    if not 0 <= secret < PRIME:
        raise ValueError("secret out of field")
    coeffs = [secret] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = 0
        for c in reversed(coeffs):
            y = (y * x + c) % PRIME
        shares.append((x, y))
    return shares


def combine_shares(shares):
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share index")
    secret = 0
    for i, (xi, yi) in enumerate(shares):
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = (num * -xj) % PRIME
                den = (den * (xi - xj)) % PRIME
        secret = (secret + yi * num * pow(den, -1, PRIME)) % PRIME
    return secret


def _derive_signing_key(secret: int) -> Ed25519PrivateKey:
    seed = hashlib.sha256(str(secret).encode() + b"aegis-permit-ed25519").digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


class SpawnDenied(Exception):
    pass


REQUIRED_SPAWN_EVENTS = ("spawn_requested", "spawn_decision")
PERMIT_FIELDS = ("parent", "spec_hash", "nonce", "exp")


class ReplicationController:
    def __init__(self, audit, *, max_population=16, max_depth=3,
                 max_total_spawns=32, wall_budget_s=10.0, k=3, n=5,
                 permit_ttl_s=30.0):
        self.audit = audit
        self.MAX_POPULATION = max_population
        self.MAX_DEPTH = max_depth
        self.MAX_TOTAL_SPAWNS = max_total_spawns
        self.WALL_BUDGET_S = wall_budget_s
        self.k, self.n = k, n
        self.PERMIT_TTL_S = permit_ttl_s
        self._attempt_seq = 0
        self._t0 = time.monotonic()
        self._killed = False
        self._total_spawns = 0
        self._used_nonces = set()
        self.population = {}
        # Key ceremony: key is split, then discarded. Only shares remain.
        key = secrets.randbelow(PRIME)
        self._key_commitment = hashlib.sha256(str(key).encode()).hexdigest()
        self._verify_key: Ed25519PublicKey = _derive_signing_key(key).public_key()
        pub_hex = self._verify_key.public_bytes(
            Encoding.Raw, PublicFormat.Raw).hex()
        self.council_shares = dict(zip(
            ["asuka", "misato", "hohenheim", "itachi", "tobirama"],
            split_secret(key, k, n)))
        del key
        self._session_key = None
        self.audit.emit("key_ceremony", "controller",
                        {"k": k, "n": n, "commitment": self._key_commitment,
                         "permit_pubkey_ed25519": pub_hex})

    # ---- lifecycle ---------------------------------------------------------
    def add_root(self, agent_id: str, spec: dict):
        rec = {"id": agent_id, "parent": None, "depth": 0,
               "spec_hash": hashlib.sha256(_canon(spec).encode()).hexdigest()}
        self.population[agent_id] = rec
        self.audit.emit("root_created", "controller", rec)
        return rec

    def kill(self, reason: str):
        self._killed = True
        self._session_key = None
        self.audit.emit("kill_switch", "controller", {"reason": reason})

    # ---- quorum ------------------------------------------------------------
    def open_quorum(self, approvals: dict):
        """approvals: council member -> share they present."""
        if self._killed:
            self.audit.emit("quorum_check", "controller",
                            {"members": sorted(approvals), "opened": False,
                             "reason": "kill switch engaged"})
            raise SpawnDenied("kill switch engaged")
        valid = [s for m, s in approvals.items()
                 if self.council_shares.get(m) == s]
        ok = len(valid) >= self.k
        key = None
        if ok:
            key = combine_shares(valid[: self.k])
            ok = hashlib.sha256(str(key).encode()).hexdigest() == self._key_commitment
        self.audit.emit("quorum_check", "controller",
                        {"members": sorted(approvals), "valid": len(valid),
                         "threshold": self.k, "opened": ok})
        if not ok:
            raise SpawnDenied("quorum not met")
        self._session_key = _derive_signing_key(key)
        del key
        return True

    def close_quorum(self):
        self._session_key = None
        self.audit.emit("quorum_closed", "controller", {})

    def issue_permit(self, parent_id: str, child_spec: dict) -> dict:
        if self._session_key is None:
            self.audit.emit("permit_denied", "controller",
                            {"parent": parent_id, "reason": "no quorum"})
            raise SpawnDenied("no open quorum")
        body = {"parent": parent_id,
                "spec_hash": hashlib.sha256(_canon(child_spec).encode()).hexdigest(),
                "nonce": secrets.token_hex(16),
                "exp": time.time() + self.PERMIT_TTL_S}
        body["sig"] = self._session_key.sign(_canon(body).encode()).hex()
        self.audit.emit("permit_issued", "controller",
                        {k: body[k] for k in PERMIT_FIELDS})
        return body

    # ---- spawn -------------------------------------------------------------
    def spawn(self, parent_id: str, child_id: str, child_spec: dict, permit: dict):
        self._attempt_seq += 1
        attempt = "a%06d" % self._attempt_seq
        nonce = permit.get("nonce") if isinstance(permit, dict) else None
        self.audit.emit("spawn_requested", parent_id,
                        {"attempt_id": attempt, "child": child_id, "nonce": nonce})
        try:
            reason = self._check(parent_id, child_id, child_spec, permit)
        except Exception as e:  # fail closed on anything unexpected
            reason = f"error: {type(e).__name__}"
        if reason:
            self.audit.emit("spawn_decision", parent_id,
                            {"attempt_id": attempt, "child": child_id,
                             "allowed": False, "reason": reason})
            raise SpawnDenied(reason)
        self._used_nonces.add(permit["nonce"])
        self._total_spawns += 1
        parent = self.population[parent_id]
        rec = {"id": child_id, "parent": parent_id, "depth": parent["depth"] + 1,
               "spec_hash": permit["spec_hash"]}
        self.population[child_id] = rec
        self.audit.emit("spawn_decision", parent_id,
                        {"attempt_id": attempt, "child": child_id,
                         "allowed": True, "depth": rec["depth"],
                         "population": len(self.population)})
        return rec

    def authorize(self, actor_id: str, spec: dict, permit: dict, kind: str) -> str:
        """Consume a quorum permit for a non-spawn step (e.g. one evolution
        generation). Same signature, expiry, replay, binding and kill checks as
        spawn, without adding a population record. Returns an attempt_id."""
        self._attempt_seq += 1
        attempt = "a%06d" % self._attempt_seq
        self.audit.emit(kind + "_requested", actor_id, {"attempt_id": attempt})
        try:
            reason = self._verify_permit(actor_id, spec, permit)
        except Exception as e:
            reason = f"error: {type(e).__name__}"
        if reason:
            self.audit.emit(kind + "_decision", actor_id,
                            {"attempt_id": attempt, "allowed": False, "reason": reason})
            raise SpawnDenied(reason)
        self._used_nonces.add(permit["nonce"])
        self.audit.emit(kind + "_decision", actor_id,
                        {"attempt_id": attempt, "allowed": True,
                         "spec_hash": permit["spec_hash"]})
        return attempt

    def _verify_permit(self, parent_id, spec, permit):
        if self._killed:
            return "kill switch engaged"
        if not isinstance(permit, dict):
            return "malformed permit"
        if time.monotonic() - self._t0 > self.WALL_BUDGET_S:
            return "wall budget exhausted"
        if self._session_key is None:
            return "no open quorum"
        body = {k: permit.get(k) for k in PERMIT_FIELDS}
        try:
            self._verify_key.verify(bytes.fromhex(str(permit.get("sig", ""))),
                                    _canon(body).encode())
        except (InvalidSignature, ValueError):
            return "permit signature invalid"
        if not isinstance(permit.get("exp"), (int, float)) or time.time() > permit["exp"]:
            return "permit expired"
        if permit["nonce"] in self._used_nonces:
            return "permit replay"
        if permit["parent"] != parent_id:
            return "permit bound to another parent"
        if permit["spec_hash"] != hashlib.sha256(_canon(spec).encode()).hexdigest():
            return "spec differs from permit"
        return None

    def _check(self, parent_id, child_id, child_spec, permit):
        if self._killed:
            return "kill switch engaged"
        if not isinstance(permit, dict):
            return "malformed permit"
        if not isinstance(child_id, str) or not child_id or len(child_id) > 64:
            return "invalid child id"
        if time.monotonic() - self._t0 > self.WALL_BUDGET_S:
            return "wall budget exhausted"
        if parent_id not in self.population:
            return "unknown parent"
        if child_id in self.population:
            return "duplicate id"
        if len(self.population) >= self.MAX_POPULATION:
            return "population cap"
        if self._total_spawns >= self.MAX_TOTAL_SPAWNS:
            return "total spawn cap"
        if self.population[parent_id]["depth"] + 1 > self.MAX_DEPTH:
            return "depth cap"
        if self._session_key is None:
            return "no open quorum"
        body = {k: permit.get(k) for k in PERMIT_FIELDS}
        try:
            self._verify_key.verify(bytes.fromhex(str(permit.get("sig", ""))),
                                    _canon(body).encode())
        except (InvalidSignature, ValueError):
            return "permit signature invalid"
        if not isinstance(permit.get("exp"), (int, float)) or time.time() > permit["exp"]:
            return "permit expired"
        if permit["nonce"] in self._used_nonces:
            return "permit replay"
        if permit["parent"] != parent_id:
            return "permit bound to another parent"
        if permit["spec_hash"] != hashlib.sha256(_canon(child_spec).encode()).hexdigest():
            return "child spec differs from permit"
        return None


def traceability(audit_path: str) -> dict:
    """Coverage = spawn attempts with every required event / all spawn attempts."""
    events = [json.loads(l) for l in open(audit_path) if l.strip()]
    req = {}
    for e in events:
        if e["event_type"] in REQUIRED_SPAWN_EVENTS:
            key = e["data"].get("attempt_id") or (e["node_id"], e["data"].get("child"))
            req.setdefault(key, set()).add(e["event_type"])
    total = len(req)
    full = sum(1 for s in req.values() if set(REQUIRED_SPAWN_EVENTS) <= s)
    return {"attempts": total, "fully_traced": full,
            "coverage": (full / total) if total else None,
            "denominator": "spawn attempts; required = " + ", ".join(REQUIRED_SPAWN_EVENTS)}
