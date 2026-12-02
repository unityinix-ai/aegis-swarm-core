"""Intent contracts — immutable declarations of agent permissions."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from types import MappingProxyType


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class ParamRule:
    """Constraint for one parameter of one action."""
    ptype: str = "string"       # "string" | "integer" | "number" | "boolean"
    max_len: int = 256         # max length for strings
    pattern: str | None = None  # regex the whole value must match (if set)
    allow_shell: bool = False  # if False, shell metacharacters are rejected


@dataclass(frozen=True)
class IntentContract:
    agent_id: str
    allowed_actions: frozenset = field(default_factory=frozenset)
    allowed_tools: frozenset = field(default_factory=frozenset)
    allowed_targets: tuple = field(default_factory=tuple)
    param_rules: dict = field(default_factory=dict)
    max_calls: int = 1000

    def __post_init__(self):
        """Defensively copy and recursively freeze all permission containers.

        A frozen dataclass only prevents attribute reassignment; it does not
        freeze dictionaries stored in its fields. MappingProxyType closes
        that nested-mutation gap. ParamRule is itself a frozen dataclass.
        """
        object.__setattr__(self, "allowed_actions", frozenset(self.allowed_actions))
        object.__setattr__(self, "allowed_tools", frozenset(self.allowed_tools))
        object.__setattr__(self, "allowed_targets", tuple(self.allowed_targets))

        frozen_rules = {}
        for action, rules in dict(self.param_rules).items():
            frozen_inner = {}
            for name, rule in dict(rules).items():
                if not isinstance(rule, ParamRule):
                    rule = ParamRule(**dict(rule))
                frozen_inner[name] = rule
            frozen_rules[action] = MappingProxyType(frozen_inner)
        object.__setattr__(self, "param_rules", MappingProxyType(frozen_rules))

    def target_allowed(self, target: str) -> bool:
        """Exact match, or prefix match for patterns ending in '*'."""
        for pat in self.allowed_targets:
            if pat.endswith("*"):
                if target.startswith(pat[:-1]):
                    return True
            elif target == pat:
                return True
        return False

    def contract_hash(self) -> str:
        """Stable fingerprint of the complete, immutable contract."""
        doc = {
            "agent_id": self.agent_id,
            "allowed_actions": sorted(self.allowed_actions),
            "allowed_tools": sorted(self.allowed_tools),
            "allowed_targets": list(self.allowed_targets),
            "param_rules": {
                action: {
                    name: {
                        "ptype": rule.ptype,
                        "max_len": rule.max_len,
                        "pattern": rule.pattern,
                        "allow_shell": rule.allow_shell,
                    }
                    for name, rule in sorted(rules.items())
                }
                for action, rules in sorted(self.param_rules.items())
            },
            "max_calls": self.max_calls,
        }
        return hashlib.sha256(_canonical(doc).encode("utf-8")).hexdigest()
