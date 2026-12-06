import base64, os, tempfile, unittest
from aegis_swarm_core.audit_chain import AuditChain
from aegis_swarm_core.contracts import IntentContract, ParamRule
from aegis_swarm_core.gatekeeper import Gatekeeper, PolicyDenied

class ShortEncodedPayloads(unittest.TestCase):
    def setUp(self):
        self.gk = Gatekeeper(AuditChain(os.path.join(tempfile.mkdtemp(), "a.jsonl")))
        self.gk.register(IntentContract(agent_id="s", allowed_actions={"read_doc"},
            allowed_tools={"docs"}, allowed_targets=("docs/*",),
            param_rules={"read_doc": {"query": ParamRule(max_len=200)}}, max_calls=10**6))
    def req(self, q):
        return {"agent_id": "s", "action": "read_doc", "tool": "docs", "target": "docs/x", "params": {"query": q}}
    def test_short_base64_and_hex_denied(self):
        for q in (base64.b64encode(b"rm -rf /").decode(), base64.b64encode(b"$(whoami)").decode(),
                  base64.b64encode(b"`id`").decode(), b"`id`".hex()):
            with self.assertRaises(PolicyDenied, msg=q):
                self.gk.authorize(self.req(q))
    def test_short_benign_words_allowed(self):
        for q in ("test", "data", "beef", "cafe", "quarterly totals", "2026", "1990", "30103", "20261206", "abcd1234", "deadbeef", "report", "Q4 FY2026", "ID-4422"):
            self.gk.authorize(self.req(q))
