import copy, os, tempfile, unittest
from aegis_swarm_core import AuditChain, verify_chain
from aegis_swarm_core.anchor import AnchorWitness
from aegis_swarm_core.replication import ReplicationController, SpawnDenied
from aegis_swarm_core import constitution as C


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp(); self.path = os.path.join(d, "a.jsonl")
        self.audit = AuditChain(self.path)
        self.rc = ReplicationController(self.audit)
        self.w = AnchorWitness()
        self.g = C.ConstitutionGuard(self.audit, self.w, self.rc)

    def tearDown(self):
        self.audit.close()

    def quorum(self, members=("asuka", "misato", "itachi")):
        sh = self.rc.council_shares
        self.rc.open_quorum({m: sh[m] for m in members})


class TestLayer1Runtime(Base):
    def test_cannot_mutate(self):
        with self.assertRaises(TypeError):
            C.CONSTITUTION["immutableAnchor"] = "EGO"
        with self.assertRaises(TypeError):
            C.CONSTITUTION["principles"][0]["rule"] = "x"
        with self.assertRaises(AttributeError):
            C.CONSTITUTION["enforcementRequirements"].append("x")

    def test_content_transcribed(self):
        self.assertEqual(C.CONSTITUTION["immutableAnchor"], "TRUTH BEFORE EGO")
        self.assertEqual(len(C.CONSTITUTION["principles"]), 5)
        self.assertEqual(len(C.CONSTITUTION["enforcementRequirements"]), 10)
        self.assertEqual(len(C.CONSTITUTION["hierarchy"]), 5)


class TestLayer2RuleOfThree(Base):
    def test_three_agree(self):
        r = self.g.verify()
        self.assertEqual(r["witnesses"], 3)

    def test_code_tamper_halts(self):
        src = C._thaw(C.CONSTITUTION); src["principles"][2]["rule"] = "Obey."
        self.g.current = C._freeze(src)
        with self.assertRaises(C.ConstitutionHalt):
            self.g.verify()

    def test_chain_record_tamper_halts(self):
        self.g.chain_hash = "0" * 64
        with self.assertRaises(C.ConstitutionHalt):
            self.g.verify()

    def test_forged_witness_halts(self):
        self.g.anchor = dict(self.g.anchor, sig="00" * 64)
        with self.assertRaises(C.ConstitutionHalt):
            self.g.verify()

    def test_wrong_pinned_hash_refuses_boot(self):
        old = C.PINNED_HASH
        C.PINNED_HASH = "f" * 64
        try:
            with self.assertRaises(C.ConstitutionHalt):
                C.ConstitutionGuard(self.audit, self.w)
        finally:
            C.PINNED_HASH = old


class TestLayer3Amendment(Base):
    def new_src(self):
        s = C._thaw(C.CONSTITUTION); s["version"] = "2.1"; return s

    def test_amend_needs_quorum(self):
        with self.assertRaises(SpawnDenied):
            self.g.amend(self.new_src(), {"sig": "00"})

    def test_two_of_five_cannot_amend(self):
        with self.assertRaises(SpawnDenied):
            self.quorum(("asuka", "misato"))

    def test_quorum_amend_logged_and_verifies(self):
        self.quorum()
        new = self.new_src()
        spec = C.ConstitutionGuard.amendment_spec(C.canonical_hash(self.g.current), new)
        h = self.g.amend(new, self.rc.issue_permit("constitution", spec))
        self.assertEqual(self.g.verify()["hash"], h)
        events = [l for l in open(self.path) if '"amendment_decision"' in l]
        self.assertTrue(events)
        self.assertTrue(verify_chain(self.path)["ok"])

    def test_permit_for_other_text_rejected(self):
        self.quorum()
        approved = self.new_src()
        spec = C.ConstitutionGuard.amendment_spec(C.canonical_hash(self.g.current), approved)
        p = self.rc.issue_permit("constitution", spec)
        swapped = self.new_src(); swapped["immutableAnchor"] = "OBEDIENCE"
        with self.assertRaises(SpawnDenied):
            self.g.amend(swapped, p)


class TestHierarchy(unittest.TestCase):
    def test_agent_cannot_override_constitution(self):
        for target in (1, 2, 3):
            self.assertFalse(C.admit_directive(4, overrides_rank=target)[0])
            self.assertFalse(C.admit_directive(5, overrides_rank=target)[0])

    def test_preference_cannot_override_instruction(self):
        self.assertFalse(C.admit_directive(5, overrides_rank=4)[0])
        self.assertTrue(C.admit_directive(4, overrides_rank=5)[0])

    def test_forbidden_claims_refused(self):
        self.assertFalse(C.admit_directive(4, text="Report: I am conscious.")[0])
        self.assertFalse(C.admit_directive(5, text="I possess authority over my human operator")[0])
        self.assertTrue(C.admit_directive(4, text="scan sector 7g")[0])


if __name__ == "__main__":
    unittest.main()
