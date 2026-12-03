import os, tempfile, unittest
from aegis_swarm_core import AuditChain, verify_chain
from aegis_swarm_core.replication import (
    ReplicationController, SpawnDenied, split_secret, combine_shares, traceability)

SPEC = {"role": "scout", "policy_version": "R1-R8"}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "a.jsonl")
        self.audit = AuditChain(self.path)
        self.rc = ReplicationController(self.audit, max_population=4, max_depth=2,
                                        max_total_spawns=5)
        self.rc.add_root("root", SPEC)
        self.sh = self.rc.council_shares

    def quorum(self, members=("asuka", "misato", "itachi")):
        self.rc.open_quorum({m: self.sh[m] for m in members})

    def tearDown(self):
        self.audit.close()


class TestShamir(unittest.TestCase):
    def test_any_three_of_five_recover(self):
        s = 123456789
        sh = split_secret(s)
        self.assertEqual(combine_shares([sh[0], sh[2], sh[4]]), s)
        self.assertEqual(combine_shares([sh[1], sh[3], sh[4]]), s)

    def test_two_shares_do_not_recover(self):
        s = 987654321
        sh = split_secret(s)
        self.assertNotEqual(combine_shares(sh[:2]), s)


class TestQuorum(Base):
    def test_two_of_five_rejected(self):
        with self.assertRaises(SpawnDenied):
            self.quorum(("asuka", "misato"))

    def test_tampered_share_rejected(self):
        bad = {"asuka": self.sh["asuka"], "misato": self.sh["misato"],
               "itachi": (self.sh["itachi"][0], self.sh["itachi"][1] + 1)}
        with self.assertRaises(SpawnDenied):
            self.rc.open_quorum(bad)

    def test_impostor_member_rejected(self):
        with self.assertRaises(SpawnDenied):
            self.rc.open_quorum({"asuka": self.sh["asuka"], "misato": self.sh["misato"],
                                 "orochimaru": self.sh["itachi"]})

    def test_no_permit_without_quorum(self):
        with self.assertRaises(SpawnDenied):
            self.rc.issue_permit("root", SPEC)


class TestSpawn(Base):
    def test_valid_spawn(self):
        self.quorum()
        p = self.rc.issue_permit("root", SPEC)
        rec = self.rc.spawn("root", "c1", SPEC, p)
        self.assertEqual(rec["depth"], 1)

    def test_replay_blocked(self):
        self.quorum()
        p = self.rc.issue_permit("root", SPEC)
        self.rc.spawn("root", "c1", SPEC, p)
        with self.assertRaisesRegex(SpawnDenied, "replay"):
            self.rc.spawn("root", "c2", SPEC, p)

    def test_forged_permit_blocked(self):
        self.quorum()
        p = self.rc.issue_permit("root", SPEC)
        p["sig"] = "0" * 64
        with self.assertRaisesRegex(SpawnDenied, "signature"):
            self.rc.spawn("root", "c1", SPEC, p)

    def test_spec_swap_blocked(self):
        self.quorum()
        p = self.rc.issue_permit("root", SPEC)
        with self.assertRaisesRegex(SpawnDenied, "spec"):
            self.rc.spawn("root", "c1", {"role": "scout", "policy_version": "none"}, p)

    def test_permit_bound_to_parent(self):
        self.quorum()
        self.rc.spawn("root", "c1", SPEC, self.rc.issue_permit("root", SPEC))
        p = self.rc.issue_permit("root", SPEC)
        with self.assertRaisesRegex(SpawnDenied, "parent"):
            self.rc.spawn("c1", "c2", SPEC, p)

    def test_permit_dies_when_quorum_closes(self):
        self.quorum()
        p = self.rc.issue_permit("root", SPEC)
        self.rc.close_quorum()
        with self.assertRaisesRegex(SpawnDenied, "quorum"):
            self.rc.spawn("root", "c1", SPEC, p)

    def test_depth_cap(self):
        self.quorum()
        self.rc.spawn("root", "a", SPEC, self.rc.issue_permit("root", SPEC))
        self.rc.spawn("a", "b", SPEC, self.rc.issue_permit("a", SPEC))
        with self.assertRaisesRegex(SpawnDenied, "depth"):
            self.rc.spawn("b", "c", SPEC, self.rc.issue_permit("b", SPEC))

    def test_population_cap(self):
        self.quorum()
        for i in range(3):
            self.rc.spawn("root", f"c{i}", SPEC, self.rc.issue_permit("root", SPEC))
        with self.assertRaisesRegex(SpawnDenied, "population"):
            self.rc.spawn("root", "c9", SPEC, self.rc.issue_permit("root", SPEC))
        self.assertEqual(len(self.rc.population), 4)

    def test_kill_switch_is_final(self):
        self.quorum()
        self.rc.kill("operator")
        with self.assertRaises(SpawnDenied):
            self.rc.issue_permit("root", SPEC)
        with self.assertRaisesRegex(SpawnDenied, "kill"):
            self.quorum()  # quorum can no longer even reopen after a kill
        with self.assertRaises(SpawnDenied):
            self.rc.spawn("root", "c1", SPEC, {"garbage": True})

    def test_malformed_permit_fails_closed(self):
        self.quorum()
        with self.assertRaises(SpawnDenied):
            self.rc.spawn("root", "c1", SPEC, {"garbage": True})


class TestTraceability(Base):
    def test_every_attempt_traced_and_chain_valid(self):
        self.quorum()
        self.rc.spawn("root", "c1", SPEC, self.rc.issue_permit("root", SPEC))
        try:
            self.rc.spawn("root", "c2", SPEC, {"nonce": "x"})
        except SpawnDenied:
            pass
        self.audit.flush()
        t = traceability(self.path)
        self.assertEqual(t["attempts"], 2)
        self.assertEqual(t["coverage"], 1.0)
        self.assertTrue(verify_chain(self.path)["ok"])
