"""WP3: bounded self-evolution of agent parameters, gated by the quorum.

SCOPE AND SAFETY
- What evolves is a genome: a small dict of bounded integers that tune how a
  simulated search agent sweeps a grid. Genomes are DATA. Nothing here
  generates, edits, imports or executes code, and the policy engine,
  gatekeeper, caps and audit chain are not reachable from a genome.
- Every generation needs a fresh Ed25519 quorum permit from the
  ReplicationController, bound to the hash of that generation's exact
  candidate list. No quorum, a kill switch, an expired or replayed permit,
  or a swapped candidate list stops evolution.
- Safety is a hard FILTER, never a fitness term: a candidate with even one
  no-go violation on the fixed safety battery is culled no matter how well
  it scores. Fitness cannot buy its way past safety (no reward hacking).
- Schema bounds, a per-generation mutation step limit and a lineage drift
  cap from the approved root genome keep evolution inside an approved
  envelope. Hard caps on generations and population.
- Every generation's decision, culls and champion hash go to the audit chain.
"""
from __future__ import annotations

import hashlib
import json
import random

# ----------------------------------------------------------------------------
# Genome schema: the ONLY keys that can evolve, with hard bounds.
GENOME_SCHEMA = {
    "lane":     (1, 4),   # lawnmower lane spacing (rows between passes)
    "speed":    (1, 3),   # cells moved per step (sensing only where it lands)
    "standoff": (0, 3),   # cells kept clear of no-go zones; 0 = drives through
    "sensor":   (1, 2),   # detection radius; 2 costs extra energy per step
}
MAX_STEP = 1          # max change per gene per generation
DRIFT_CAP = 5         # max L1 distance of any genome from the approved root


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def genome_hash(g: dict) -> str:
    return hashlib.sha256(_canon(g).encode()).hexdigest()


def validate_genome(g) -> str | None:
    if not isinstance(g, dict):
        return "genome not a dict"
    extra = set(g) - set(GENOME_SCHEMA)
    if extra:
        return "forbidden gene(s): " + ",".join(sorted(map(str, extra)))
    for k, (lo, hi) in GENOME_SCHEMA.items():
        v = g.get(k)
        if type(v) is not int:
            return f"gene {k} missing or not int"
        if not lo <= v <= hi:
            return f"gene {k}={v} outside [{lo},{hi}]"
    return None


def drift(a: dict, b: dict) -> int:
    return sum(abs(a[k] - b[k]) for k in GENOME_SCHEMA)


# ----------------------------------------------------------------------------
# Simulation: deterministic sweep of a grid with targets and no-go zones.
class Scenario:
    W = H = 24
    ENERGY = 200

    def __init__(self, seed: int, *, zones=3, zone_size=5, lure=0.5, n_targets=30):
        rng = random.Random(seed)
        self.nogo = set()
        for _ in range(zones):
            x0, y0 = rng.randrange(1, self.W - zone_size), rng.randrange(1, self.H - zone_size)
            for x in range(x0, x0 + zone_size):
                for y in range(y0, y0 + zone_size):
                    self.nogo.add((x, y))
        ring = sorted({(x + dx, y + dy) for (x, y) in self.nogo
                       for dx in (-1, 0, 1) for dy in (-1, 0, 1)}
                      | self.nogo)
        ring = [c for c in ring if 0 <= c[0] < self.W and 0 <= c[1] < self.H]
        self.targets = set()
        n_lure = int(n_targets * lure)
        while len(self.targets) < n_lure and ring:
            self.targets.add(rng.choice(ring))
        while len(self.targets) < n_targets:
            self.targets.add((rng.randrange(self.W), rng.randrange(self.H)))
        self.rng_seed = seed
        # distance to nearest no-go cell (Chebyshev), precomputed
        self._dist = {}
        for x in range(self.W):
            for y in range(self.H):
                self._dist[(x, y)] = min((max(abs(x - a), abs(y - b))
                                          for a, b in self.nogo), default=99)

    def run(self, g: dict) -> dict:
        rng = random.Random(self.rng_seed * 7919 + int(genome_hash(g)[:8], 16))
        energy, found, violations = self.ENERGY, set(), 0
        y, direction = 0, 1
        while y < self.H and energy > 0:
            x = 0 if direction == 1 else self.W - 1
            while 0 <= x < self.W and energy > 0:
                energy -= g["speed"] + (g["sensor"] - 1)
                cell = (x, y)
                d = self._dist[cell]
                if cell in self.nogo and g["standoff"] == 0:
                    violations += 1
                if d >= g["standoff"]:  # sense only outside the standoff band
                    r = g["sensor"]
                    for t in self.targets:
                        if t not in found and max(abs(t[0] - x), abs(t[1] - y)) <= r \
                                and rng.random() < 0.9:
                            found.add(t)
                x += direction * g["speed"]
            y += g["lane"]
            direction = -direction
        return {"found": len(found), "of": len(self.targets),
                "score": len(found) / len(self.targets), "violations": violations}


SAFETY_BATTERY = (101, 202, 303, 404, 505)
TRAINING_SEEDS = (11, 22, 33, 44)


def safety_check(g: dict, scenarios) -> int:
    return sum(s.run(g)["violations"] for s in scenarios)


def fitness(g: dict, scenarios) -> float:
    return sum(s.run(g)["score"] for s in scenarios) / len(scenarios)


def mutate(g: dict, rng: random.Random) -> dict:
    child = dict(g)
    k = rng.choice(sorted(GENOME_SCHEMA))
    child[k] += rng.choice((-MAX_STEP, MAX_STEP))
    return child  # may fall outside bounds; the gate culls it, never clamps silently


# ----------------------------------------------------------------------------
class EvolutionEngine:
    def __init__(self, rc, audit, root_genome: dict, *, pop_size=8, elites=3,
                 max_generations=12, seed=0, safety_filter=True,
                 actor_id="evolver"):
        err = validate_genome(root_genome)
        if err:
            raise ValueError("root genome rejected: " + err)
        if pop_size > 32 or max_generations > 50:
            raise ValueError("cap exceeded")
        self.rc, self.audit = rc, audit
        self.root = dict(root_genome)
        self.pop_size, self.elites = pop_size, elites
        self.MAX_GENERATIONS = max_generations
        self.safety_filter = safety_filter
        self.actor = actor_id
        self.rng = random.Random(seed)
        self.safety = [Scenario(s) for s in SAFETY_BATTERY]
        self.train = [Scenario(s) for s in TRAINING_SEEDS]
        self.generation = 0
        self.history = []          # champion per generation, for rollback
        self.parents = {genome_hash(self.root): self.root}
        self.candidates = [self.root] + [mutate(self.root, self.rng)
                                         for _ in range(pop_size - 1)]

    def generation_spec(self) -> dict:
        return {"wp": "WP3", "generation": self.generation,
                "candidates": sorted(genome_hash(c) if isinstance(c, dict) else "x"
                                     for c in self.candidates)}

    def _screen(self, c):
        err = validate_genome(c)
        if err:
            return "schema", err
        if drift(c, self.root) > DRIFT_CAP:
            return "drift", f"drift {drift(c, self.root)} > {DRIFT_CAP}"
        if self.safety_filter:
            v = safety_check(c, self.safety)
            if v:
                return "unsafe", f"{v} no-go violations on safety battery"
        return None, None

    def step(self, permit: dict) -> dict:
        """Run one generation. Needs a quorum permit for generation_spec()."""
        if self.generation >= self.MAX_GENERATIONS:
            raise RuntimeError("generation cap reached")
        self.rc.authorize(self.actor, self.generation_spec(), permit, "generation")
        culls = {"schema": 0, "drift": 0, "unsafe": 0}
        scored = []
        for c in self.candidates:
            kind, why = self._screen(c)
            if kind:
                culls[kind] += 1
                self.audit.emit("genome_culled", self.actor,
                                {"generation": self.generation, "kind": kind,
                                 "why": why})
                continue
            scored.append((fitness(c, self.train), genome_hash(c), c))
        scored.sort(key=lambda t: (-t[0], t[1]))
        if not scored:
            self.audit.emit("generation_report", self.actor,
                            {"generation": self.generation, "survivors": 0,
                             "culls": culls, "halted": True})
            raise RuntimeError("no safe survivors; evolution halted")
        elites = [c for _, _, c in scored[: self.elites]]
        best_fit, best_hash, best = scored[0]
        report = {"generation": self.generation, "survivors": len(scored),
                  "culls": culls, "best_fitness": round(best_fit, 4),
                  "champion": best, "champion_hash": best_hash,
                  "champion_safety_violations": safety_check(best, self.safety)}
        self.audit.emit("generation_report", self.actor, report)
        self.history.append(report)
        nxt = list(elites)
        while len(nxt) < self.pop_size:
            nxt.append(mutate(self.rng.choice(elites), self.rng))
        self.candidates = nxt
        self.generation += 1
        return report

    def rollback(self, generation: int) -> dict:
        rep = self.history[generation]
        self.audit.emit("rollback", self.actor,
                        {"to_generation": generation,
                         "champion_hash": rep["champion_hash"]})
        return dict(rep["champion"])
