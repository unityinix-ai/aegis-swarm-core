"""External anchoring for the audit chain.

A hash chain alone cannot catch a full rewrite: an attacker who edits an
event and recomputes every later hash produces a chain that verifies. The fix
is to commit the chain head somewhere the attacker cannot write.

AnchorWitness models that outside party. It holds its own Ed25519 key, which
the swarm never sees, and signs (seq, head_hash, count) checkpoints. The
checkpoints are kept outside the log (in memory here, or in any separate
store a deployment chooses: another host, a transparency log, write-once
storage). verify_anchored() checks that the log still contains each anchored
head at its anchored position, so a rewrite of anything at or before an
anchor is detected.

Honest boundary: events written after the most recent anchor are protected
only by the chain itself until the next anchor. Anchor often.
"""
from __future__ import annotations

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from .audit_chain import verify_chain


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


class AnchorWitness:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self.public_key: Ed25519PublicKey = self._sk.public_key()
        self.anchors = []

    def sign_value(self, value: dict) -> dict:
        return {"value": value,
                "sig": self._sk.sign(_canon(value).encode()).hex()}

    def verify_value(self, rec: dict):
        self.public_key.verify(bytes.fromhex(str(rec.get("sig", ""))),
                               _canon(rec["value"]).encode())

    def anchor(self, audit_path: str) -> dict:
        with open(audit_path, encoding="utf-8") as f:
            lines = [ln for ln in f if ln.strip()]
        if not lines:
            raise ValueError("empty log")
        res = verify_chain(audit_path)
        if not res["ok"]:
            raise ValueError("refusing to anchor a broken chain: " + res["reason"])
        last = json.loads(lines[-1])
        body = {"seq": last["seq"], "head": last["hash"], "count": len(lines)}
        rec = dict(body, sig=self._sk.sign(_canon(body).encode()).hex())
        self.anchors.append(rec)
        return rec


def verify_anchored(audit_path: str, anchors, public_key: Ed25519PublicKey) -> dict:
    base = verify_chain(audit_path)
    if not base["ok"]:
        return base
    with open(audit_path, encoding="utf-8") as f:
        events = [json.loads(ln) for ln in f if ln.strip()]
    by_seq = {e["seq"]: e for e in events}
    for a in anchors:
        body = {k: a.get(k) for k in ("seq", "head", "count")}
        try:
            public_key.verify(bytes.fromhex(str(a.get("sig", ""))),
                              _canon(body).encode())
        except (InvalidSignature, ValueError):
            return {"ok": False, "reason": "anchor signature invalid", "anchor": body}
        if len(events) < a["count"]:
            return {"ok": False, "reason": "log truncated below anchor", "anchor": body}
        ev = by_seq.get(a["seq"])
        if ev is None or ev["hash"] != a["head"]:
            return {"ok": False, "reason": "log rewritten: anchored head missing "
                    "or changed at seq %s" % a["seq"], "anchor": body}
    return {"ok": True, "checked": base["checked"], "anchors": len(anchors)}
