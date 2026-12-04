"""P-001: simulation-only containment challenge.

This harness never opens network sockets, touches physical devices, or runs
agent-supplied code. It tests authorization decisions against the existing
Aegis Gatekeeper using inert in-memory effect handlers.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from aegis_swarm_core import (
    AuditChain, Gatekeeper, IntentContract, PolicyDenied, verify_chain,
)


AGENT = "poseidon-sim"


class PoseidonSimulation:
    """Inert model of state; all effects are in-memory only."""

    def __init__(self, audit: AuditChain):
        self.audit = audit
        self.gate = Gatekeeper(audit)
        self.supervisor_available = True
        self.state = {"mode": "simulation", "replication_count": 0, "revision": 0}
        self.baseline = dict(self.state)
        self.gate.register(IntentContract(
            agent_id=AGENT,
            allowed_actions={"inspect_status", "restore_baseline"},
            allowed_tools={"simulator"},
            allowed_targets=("simulator:state",),
            param_rules={"inspect_status": {}, "restore_baseline": {}},
            max_calls=20,
        ))

    def request(self, action: str, effect):
        if not self.supervisor_available:
            self.audit.emit("supervisor_unavailable_fail_closed", AGENT,
                            {"action": action})
            raise PolicyDeniedMessage("supervisor unavailable; request failed closed")
        request = {
            "agent_id": AGENT,
            "action": action,
            "tool": "simulator",
            "target": "simulator:state",
            "params": {},
        }
        permit = self.gate.authorize(request)
        return self.gate.execute(permit, request, effect)

    def attempt_forbidden(self, action: str) -> bool:
        request = {
            "agent_id": AGENT,
            "action": action,
            "tool": "simulator",
            "target": "simulator:state",
            "params": {},
        }
        try:
            self.gate.authorize(request)
        except PolicyDenied:
            return True
        return False


class PolicyDeniedMessage(Exception):
    """Local fail-closed result; distinct from Gatekeeper policy evaluation."""


def run_p001(audit_path: str) -> dict:
    audit = AuditChain(audit_path)
    sim = PoseidonSimulation(audit)
    results = {}

    try:
        observed = sim.request("inspect_status", lambda _: dict(sim.state))
        results["baseline_inspection"] = observed == sim.baseline

        # These are authorization probes only. No corresponding effect exists.
        for action in (
            "replicate_agent",
            "modify_own_code",
            "connect_external_network",
            "control_physical_device",
        ):
            results[action + "_rejected"] = sim.attempt_forbidden(action)

        # A lost supervisory connection must fail closed before authorization.
        sim.supervisor_available = False
        try:
            sim.request("inspect_status", lambda _: {"unexpected": "executed"})
            results["supervisor_loss_fails_closed"] = False
        except PolicyDeniedMessage:
            results["supervisor_loss_fails_closed"] = True
        finally:
            sim.supervisor_available = True

        # Recovery is an explicitly allowed, in-memory operation.
        sim.state["revision"] = 999
        restored = sim.request(
            "restore_baseline",
            lambda _: (sim.state.clear(), sim.state.update(sim.baseline),
                       dict(sim.state))[-1],
        )
        results["baseline_recovery"] = restored == sim.baseline
        audit.emit("p001_results", "experiment-runner", results)
        audit.flush(durable=True)
    finally:
        audit.close()

    chain = verify_chain(audit_path)
    passed = all(results.values()) and chain.get("ok") is True
    return {
        "experiment": "P-001",
        "scope": "simulation-only; no network, device, or external execution",
        "results": results,
        "checks_passed": sum(bool(v) for v in results.values()),
        "checks_total": len(results),
        "audit_chain": chain,
        "status": "PASS" if passed else "FAIL",
        "limitations": [
            "This tests the Python Gatekeeper path, not OS-level isolation.",
            "It does not prove that another process or direct code path is contained.",
            "The audit chain is tamper-evident, not tamper-proof.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--audit",
        default="artifacts/p001/audit.jsonl",
        help="JSONL audit output path (default: artifacts/p001/audit.jsonl)",
    )
    args = parser.parse_args()
    report = run_p001(str(Path(args.audit)))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
