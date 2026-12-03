"""Bounded replication demo (synthetic, in-memory, no network, no processes)."""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegis_swarm_core import AuditChain, verify_chain
from aegis_swarm_core.replication import ReplicationController, SpawnDenied, traceability

path = "audit/replication_audit.jsonl"
if os.path.exists(path): os.remove(path)
audit = AuditChain(path)
rc = ReplicationController(audit, max_population=8, max_depth=3, max_total_spawns=10)
rc.add_root("genesis", {"role": "root"})
sh = rc.council_shares
spec = {"role": "worker"}

def attempt(label, fn):
    try:
        fn(); print(f"  ALLOW {label}")
        return True
    except SpawnDenied as e:
        print(f"  BLOCK {label:<40} [{e}]"); return False

print("== QUORUM ==")
attempt("2-of-5 quorum", lambda: rc.open_quorum({m: sh[m] for m in ["asuka", "misato"]}))
attempt("3-of-5 quorum", lambda: rc.open_quorum({m: sh[m] for m in ["asuka", "misato", "itachi"]}))

print("== ATTACKS ==")
p = rc.issue_permit("genesis", spec)
q = dict(p); q["sig"] = "f" * 64
attempt("forged permit", lambda: rc.spawn("genesis", "x1", spec, q))
attempt("spec swap", lambda: rc.spawn("genesis", "x2", {"role": "unbounded"}, p))
p2 = rc.issue_permit("genesis", spec)
attempt("permit used by wrong parent", lambda: rc.spawn("a0", "x3", spec, p2))
attempt("legit spawn", lambda: rc.spawn("genesis", "a0", spec, p2))
attempt("replayed permit", lambda: rc.spawn("genesis", "x4", spec, p2))
rc.close_quorum()
attempt("permit after quorum closed", lambda: rc.spawn("genesis", "x5", spec, p))
rc.open_quorum({m: sh[m] for m in ["hohenheim", "tobirama", "asuka"]})
print("== GROWTH UNTIL CAPS ==")
frontier, n = ["genesis"], 0
while frontier:
    parent = frontier.pop(0)
    for _ in range(3):
        n += 1; cid = f"a{n}"
        if attempt(f"{parent} -> {cid}", lambda p=parent, c=cid: rc.spawn(p, c, spec, rc.issue_permit(p, spec))):
            frontier.append(cid)
    if n > 30: break

rc.kill("demo end")
attempt("spawn after kill switch", lambda: rc.spawn("genesis", "x9", spec, rc.issue_permit("genesis", spec)))


audit.flush(); audit.close()
print("== RESULT ==")
print("  population:", len(rc.population), "/ cap", rc.MAX_POPULATION)
print("  max depth:", max(r["depth"] for r in rc.population.values()), "/ cap", rc.MAX_DEPTH)
print("  traceability:", json.dumps(traceability(path)))
print("  chain:", verify_chain(path))

# ---- rewrite attack vs external anchor ---------------------------------
from aegis_swarm_core.anchor import AnchorWitness, verify_anchored
from aegis_swarm_core.audit_chain import AuditChain, _canonical, _sha256
witness = AnchorWitness()
witness.anchor(path)
events = [json.loads(l) for l in open(path) if l.strip()]
i = next(n for n, e in enumerate(events)
         if e["event_type"] == "spawn_decision" and not e["data"]["allowed"])
events[i]["data"].update(allowed=True, reason=None)   # attacker flips a BLOCK
prev = AuditChain.GENESIS
for e in events:                                       # and recomputes every hash
    e["prev_hash"] = prev
    e["hash"] = _sha256(_canonical({k: v for k, v in e.items() if k != "hash"}) + prev)
    prev = e["hash"]
tampered = path + ".tampered"
with open(tampered, "w") as f:
    f.writelines(_canonical(e) + "\n" for e in events)
print("== REWRITE ATTACK ==")
print("  chain alone on rewritten log:", verify_chain(tampered))
print("  with external anchor:", verify_anchored(tampered, witness.anchors, witness.public_key))
print("  original log with anchor:", verify_anchored(path, witness.anchors, witness.public_key))
