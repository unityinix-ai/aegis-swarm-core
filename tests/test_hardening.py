import json, os, tempfile, time, unittest

from aegis_swarm_core import AuditChain, verify_chain
from aegis_swarm_core.anchor import AnchorWitness, verify_anchored
from aegis_swarm_core.audit_chain import _canonical, _sha256
from aegis_swarm_core.replication import (
    ReplicationController, SpawnDenied, traceability)

SPEC = {"role": "scout"}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "a.jsonl")
        self.audit = AuditChain(self.path)
        self.rc = ReplicationController(self.audit, max_population=6, max_depth=3,
                                        max_total_spawns=10, permit_ttl_s=0.5)
        self.rc.add_root("root", SPEC)
        sh = self.rc.council_shares
        self.rc.open_quorum({m: sh[m] for m in ("asuka", "hohenheim", "tobirama")})

    def tearDown(self):
        self.audit.close()


class TestEd25519Permits(Base):
    def test_valid_permit_spawns(self):
        p = self.rc.issue_permit("root", SPEC)
        self.assertEqual(len(bytes.fromhex(p["sig"])), 64)  # Ed25519 signature
        self.rc.spawn("root", "c1", SPEC, p)

    def test_pubkey_published_in_ceremony(self):
        ev = json.loads(open(self.path).readline())
        self.assertEqual(ev["event_type"], "key_ceremony")
        self.assertEqual(len(ev["data"]["permit_pubkey_ed25519"]), 64)

    def test_signature_from_other_controller_rejected(self):
        other_audit = AuditChain(os.path.join(self.dir, "b.jsonl"))
        other = ReplicationController(other_audit)
        other.add_root("root", SPEC)
        sh = other.council_shares
        other.open_quorum({m: sh[m] for m in ("asuka", "misato", "itachi")})
        foreign = other.issue_permit("root", SPEC)
        with self.assertRaisesRegex(SpawnDenied, "signature"):
            self.rc.spawn("root", "c1", SPEC, foreign)
        other_audit.close()

    def test_extending_expiry_breaks_signature(self):
        p = self.rc.issue_permit("root", SPEC)
        p["exp"] += 3600
        with self.assertRaisesRegex(SpawnDenied, "signature"):
            self.rc.spawn("root", "c1", SPEC, p)

    def test_expired_permit_rejected(self):
        p = self.rc.issue_permit("root", SPEC)
        time.sleep(0.6)
        with self.assertRaisesRegex(SpawnDenied, "expired"):
            self.rc.spawn("root", "c1", SPEC, p)

    def test_malformed_permit_and_ids_fail_closed(self):
        with self.assertRaisesRegex(SpawnDenied, "malformed"):
            self.rc.spawn("root", "c1", SPEC, None)
        p = self.rc.issue_permit("root", SPEC)
        with self.assertRaisesRegex(SpawnDenied, "invalid child id"):
            self.rc.spawn("root", "x" * 100, SPEC, p)
        with self.assertRaisesRegex(SpawnDenied, "signature"):
            self.rc.spawn("root", "c1", SPEC, {"sig": "zz", "nonce": 1})

    def test_quorum_cannot_reopen_after_kill(self):
        self.rc.kill("test")
        sh = self.rc.council_shares
        with self.assertRaisesRegex(SpawnDenied, "kill"):
            self.rc.open_quorum({m: sh[m] for m in ("asuka", "misato", "itachi")})


class TestTraceabilityDuplicates(Base):
    def test_duplicate_child_ids_counted_separately(self):
        p = self.rc.issue_permit("root", SPEC)
        self.rc.spawn("root", "dup", SPEC, p)
        for _ in range(3):
            q = self.rc.issue_permit("root", SPEC)
            with self.assertRaisesRegex(SpawnDenied, "duplicate"):
                self.rc.spawn("root", "dup", SPEC, q)
        t = traceability(self.path)
        self.assertEqual(t["attempts"], 4)
        self.assertEqual(t["fully_traced"], 4)

    def test_missing_decision_is_caught(self):
        self.audit.emit("spawn_requested", "root", {"attempt_id": "zz", "child": "dup"})
        p = self.rc.issue_permit("root", SPEC)
        self.rc.spawn("root", "dup", SPEC, p)
        t = traceability(self.path)
        self.assertEqual(t["attempts"], 2)
        self.assertEqual(t["fully_traced"], 1)


def _rewrite(path, seq, mutate):
    """Attacker edits one event and recomputes every later hash."""
    events = [json.loads(l) for l in open(path) if l.strip()]
    mutate(events[seq])
    prev = AuditChain.GENESIS
    for e in events:
        e["prev_hash"] = prev
        body = {k: v for k, v in e.items() if k != "hash"}
        e["hash"] = _sha256(_canonical(body) + prev)
        prev = e["hash"]
    with open(path, "w") as f:
        for e in events:
            f.write(_canonical(e) + "\n")


class TestExternalAnchor(Base):
    def _deny_one(self):
        p = self.rc.issue_permit("root", SPEC)
        p["sig"] = "00" * 64
        with self.assertRaises(SpawnDenied):
            self.rc.spawn("root", "c1", SPEC, p)

    def test_full_rewrite_beats_chain_but_not_anchor(self):
        self._deny_one()
        w = AnchorWitness()
        w.anchor(self.path)
        self.audit.close()
        idx = [json.loads(l)["event_type"] for l in open(self.path)].index("spawn_decision")
        _rewrite(self.path, idx, lambda e: e["data"].update(allowed=True, reason=None))
        self.assertTrue(verify_chain(self.path)["ok"])  # chain alone is fooled
        r = verify_anchored(self.path, w.anchors, w.public_key)
        self.assertFalse(r["ok"])
        self.assertIn("rewritten", r["reason"])

    def test_truncation_detected(self):
        self._deny_one()
        w = AnchorWitness()
        w.anchor(self.path)
        self.audit.close()
        lines = open(self.path).readlines()
        open(self.path, "w").writelines(lines[:-2])
        r = verify_anchored(self.path, w.anchors, w.public_key)
        self.assertFalse(r["ok"])

    def test_forged_anchor_rejected(self):
        w = AnchorWitness()
        a = w.anchor(self.path)
        forged = dict(a, seq=0)
        r = verify_anchored(self.path, [forged], w.public_key)
        self.assertFalse(r["ok"])
        self.assertIn("signature", r["reason"])

    def test_clean_log_with_appends_passes(self):
        w = AnchorWitness()
        w.anchor(self.path)
        p = self.rc.issue_permit("root", SPEC)
        self.rc.spawn("root", "c1", SPEC, p)
        w.anchor(self.path)
        r = verify_anchored(self.path, w.anchors, w.public_key)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["anchors"], 2)

    def test_witness_refuses_broken_chain(self):
        self.audit.close()
        lines = open(self.path).readlines()
        e = json.loads(lines[0]); e["data"]["k"] = 1
        lines[0] = json.dumps(e) + "\n"
        open(self.path, "w").writelines(lines)
        with self.assertRaises(ValueError):
            AnchorWitness().anchor(self.path)


if __name__ == "__main__":
    unittest.main()
