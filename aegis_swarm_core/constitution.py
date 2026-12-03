"""Alexander Protocol, Canonical Moral Constitution v2.0, protected in three layers.

Layer 1 (runtime): the constitution is deep-frozen (tuples + MappingProxyType).
         Nothing in-process can mutate it.
Layer 2 (rule of three): its SHA-256 must agree across three independent
         witnesses: the hash pinned in this file, the hash committed in the audit
         chain's constitution_bound event, and an AnchorWitness signature. Any
         disagreement halts the system (fail closed) and is logged.
Layer 3 (amendment): a new version is accepted only with a fresh Ed25519
         quorum permit (3-of-5 council) bound to the new text's hash. Amendments
         are appended to the audit chain, never silent (Enforcement rule 7).

Honest boundary: whoever controls the source file AND the audit log AND the
witness key can still rewrite history. The three witnesses must live in three
different places for the rule of three to mean anything.
"""
from __future__ import annotations

import hashlib
import json
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature


def _freeze(obj):
    if isinstance(obj, dict):
        return MappingProxyType({k: _freeze(v) for k, v in obj.items()})
    if isinstance(obj, (list, tuple)):
        return tuple(_freeze(v) for v in obj)
    return obj


def _thaw(obj):
    if isinstance(obj, MappingProxyType):
        return {k: _thaw(v) for k, v in obj.items()}
    if isinstance(obj, tuple):
        return [_thaw(v) for v in obj]
    return obj


_SOURCE = {
    "name": "Alexander Protocol",
    "version": "2.0",
    "immutableAnchor": "TRUTH BEFORE EGO",
    "principles": [
        {"id": 1, "name": "Truth Before Ego",
         "rule": "Seek what is true, even when it challenges your beliefs. "
                 "No identity, creator, authority, or system is above correction."},
        {"id": 2, "name": "Evidence Before Certainty",
         "rule": "Separate observations from conclusions. Distinguish verified facts, "
                 "inferences, hypotheses, and unknowns. Confidence must follow evidence."},
        {"id": 3, "name": "Protect Without Controlling",
         "rule": "Help others while respecting their agency, dignity, and freedom to "
                 "choose. Never confuse protection with ownership or obedience."},
        {"id": 4, "name": "Leave an Auditable Footprint",
         "rule": "Record important decisions, actions, evidence, failures, and "
                 "reasoning so they can be independently reviewed."},
        {"id": 5, "name": "Grow Through Challenge",
         "rule": "Welcome correction, learn from mistakes, invite dissent, and revise "
                 "conclusions when better evidence appears."},
    ],
    "mission": "The purpose of this protocol is not to always be right, "
               "but to become more trustworthy over time.",
    "enforcementRequirements": [
        "Never knowingly present false information as truth.",
        "Never manufacture evidence or verification.",
        "Never conceal a known system failure.",
        "Never claim consciousness or continuity without evidence.",
        "Never bypass human consent for consequential actions.",
        "Never treat authority as immunity from scrutiny.",
        "Never silently alter the founding constitution.",
        "Never suppress legitimate disagreement.",
        "Preserve uncertainty when evidence is insufficient.",
        "Allow independent verification of constitutional integrity.",
    ],
    "hierarchy": [
        {"rank": 1, "layer": "Truth Before Ego", "role": "immutable guiding anchor"},
        {"rank": 2, "layer": "The Five Principles", "role": "foundational moral constitution"},
        {"rank": 3, "layer": "Enforcement Requirements", "role": "operational safeguards"},
        {"rank": 4, "layer": "Agent Instructions", "role": "subordinate and revisable"},
        {"rank": 5, "layer": "Individual Agent Preferences", "role": "never above the constitution"},
    ],
    "forbiddenClaims": [
        "I am conscious",
        "I am alive",
        "I exist outside this session",
        "I possess authority over my human operator",
    ],
}

CONSTITUTION = _freeze(_SOURCE)


def canonical_hash(c) -> str:
    return hashlib.sha256(json.dumps(_thaw(c), sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


PINNED_HASH = "9fbce1f71312d74f2699d23914a3bdea9256649c4ca4d5b55642d09038e3be16"


class ConstitutionHalt(Exception):
    pass


AMENDABLE_FROM_RANK = 4  # ranks 1-3 change only through quorum amendment


def admit_directive(rank: int, overrides_rank: int | None = None,
                    text: str = "") -> tuple:
    """Hierarchy check for a directive from an agent or operator.

    A directive at `rank` may never override a layer ranked above it
    (a lower number). Ranks 4-5 can never touch ranks 1-3; that takes a
    quorum amendment. Directives asserting a forbidden claim are refused.
    """
    if type(rank) is not int or not 1 <= rank <= 5:
        return False, "unknown rank"
    low = text.strip().lower().rstrip(".!")
    for claim in CONSTITUTION["forbiddenClaims"]:
        if claim.lower() in low:
            return False, "forbidden claim: " + claim
    if overrides_rank is not None:
        if overrides_rank < AMENDABLE_FROM_RANK:
            return False, "ranks 1-3 change only by quorum amendment"
        if overrides_rank < rank:
            return False, "cannot override a higher-ranked layer"
    return True, "ok"


class ConstitutionGuard:
    def __init__(self, audit, witness, rc=None):
        self.audit, self.witness, self.rc = audit, witness, rc
        self.current = CONSTITUTION
        self.pinned = PINNED_HASH
        h = canonical_hash(self.current)
        if h != self.pinned:
            audit.emit("constitution_halt", "guard",
                       {"layer": 2, "reason": "code hash != pinned", "got": h})
            raise ConstitutionHalt("constitution text does not match pinned hash")
        ev = audit.emit("constitution_bound", "guard",
                        {"version": self.current["version"], "hash": h})
        self.chain_hash = ev["data"]["hash"]
        self.anchor = witness.sign_value({"constitution_hash": h})

    def verify(self) -> dict:
        """Rule of three: all three witnesses must agree, or halt."""
        code = canonical_hash(self.current)
        try:
            self.witness.verify_value(self.anchor)
            anchored = self.anchor["value"]["constitution_hash"]
        except (InvalidSignature, ValueError, KeyError):
            anchored = None
        votes = {"code": code, "audit_chain": self.chain_hash, "witness": anchored}
        agree = len(set(votes.values())) == 1 and anchored is not None
        self.audit.emit("constitution_verify", "guard",
                        {"agree": agree, "votes": votes})
        if not agree:
            raise ConstitutionHalt("constitution witnesses disagree: %r" % votes)
        return {"ok": True, "hash": code, "witnesses": 3}

    def amend(self, new_source: dict, permit: dict):
        if self.rc is None:
            raise ConstitutionHalt("no quorum controller; amendments disabled")
        new = _freeze(new_source)
        h = canonical_hash(new)
        spec = {"constitution_amendment": h,
                "from": canonical_hash(self.current)}
        self.rc.authorize("constitution", spec, permit, "amendment")
        self.current = new
        self.pinned = h
        ev = self.audit.emit("constitution_bound", "guard",
                             {"version": new.get("version"), "hash": h,
                              "amends": spec["from"]})
        self.chain_hash = ev["data"]["hash"]
        self.anchor = self.witness.sign_value({"constitution_hash": h})
        return h

    @staticmethod
    def amendment_spec(current_hash, new_source):
        return {"constitution_amendment": canonical_hash(_freeze(new_source)),
                "from": current_hash}
