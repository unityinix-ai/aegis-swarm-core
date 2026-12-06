"""Intent contracts — structured, immutable declarations of agent authority."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from types import MappingProxyType
from collections.abc import Mapping


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


@dataclass(frozen=True)
class ParamRule:
    """Constraint for one parameter of one action."""
    ptype: str = "string"
    max_len: int = 256
    pattern: str | None = None
    allow_shell: bool = False


@dataclass(frozen=True)
class IntentContract:
    agent_id: str
    allowed_actions: frozenset = field(default_factory=frozenset)
    allowed_tools: frozenset = field(default_factory=frozenset)
    allowed_targets: tuple = field(default_factory=tuple)
    param_rules: Mapping = field(default_factory=dict)
    max_calls: int = 1000

    def __post_init__(self):
        if not isinstance(self.agent_id, str) or not self.agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        if isinstance(self.max_calls, bool) or not isinstance(self.max_calls, int) or self.max_calls < 0:
            raise ValueError("max_calls must be a non-negative integer")

        actions = frozenset(self.allowed_actions)
        tools = frozenset(self.allowed_tools)
        targets = tuple(self.allowed_targets)
        if not all(isinstance(x, str) and x for x in actions | tools):
            raise TypeError("allowed_actions and allowed_tools must contain non-empty strings")
        if not all(isinstance(x, str) and x for x in targets):
            raise TypeError("allowed_targets must contain strings")

        frozen_rules = {}
        if not isinstance(self.param_rules, Mapping):
            raise TypeError("param_rules must be a mapping")
        for action, rules in self.param_rules.items():
            if not isinstance(action, str) or not action:
                raise TypeError("param_rules action names must be non-empty strings")
            if not isinstance(rules, Mapping):
                raise TypeError("parameter rules for each action must be a mapping")
            inner = {}
            for name, rule in rules.items():
                if not isinstance(name, str) or not name:
                    raise TypeError("parameter names must be non-empty strings")
                if isinstance(rule, ParamRule):
                    normalized = rule
                elif isinstance(rule, Mapping):
                    normalized = ParamRule(**dict(rule))
                else:
                    raise TypeError("parameter rules must be ParamRule or mapping values")
                if normalized.ptype not in {"string", "integer", "number", "boolean"}:
                    raise ValueError("unsupported parameter type: %r" % normalized.ptype)
                if isinstance(normalized.max_len, bool) or not isinstance(normalized.max_len, int) or normalized.max_len < 0:
                    raise ValueError("max_len must be a non-negative integer")
                if normalized.pattern is not None and not isinstance(normalized.pattern, str):
                    raise TypeError("pattern must be a string or None")
                if not isinstance(normalized.allow_shell, bool):
                    raise TypeError("allow_shell must be a boolean")
                inner[name] = normalized
            frozen_rules[action] = MappingProxyType(inner)

        object.__setattr__(self, "allowed_actions", actions)
        object.__setattr__(self, "allowed_tools", tools)
        object.__setattr__(self, "allowed_targets", targets)
        object.__setattr__(self, "param_rules", MappingProxyType(frozen_rules))

    def target_allowed(self, target: str) -> bool:
        if not isinstance(target, str):
            return False
        for pat in self.allowed_targets:
            if pat.endswith("*"):
                if target.startswith(pat[:-1]):
                    return True
            elif target == pat:
                return True
        return False

    def contract_hash(self) -> str:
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
