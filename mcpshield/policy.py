"""Allow / deny / approve policy for MCP tools.

Policy format (JSON)::

    {
      "default": "approve",
      "tools": {
        "convert_temperature": "allow",
        "run_shell_command": "deny",
        "send_*": "approve"
      }
    }

Exact tool names win over ``fnmatch`` patterns; patterns are checked in file
order. Anything unmatched falls back to ``default`` (``approve`` when the
file does not say otherwise, so unknown tools are never silently allowed).
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any, Iterable

DECISIONS = ("allow", "deny", "approve")


def _validate_decision(value: Any, where: str) -> str:
    if value not in DECISIONS:
        raise ValueError(
            f"invalid decision for {where}: {value!r} "
            f"(expected one of {', '.join(DECISIONS)})"
        )
    return value


@dataclass
class Policy:
    default: str = "approve"
    tools: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Any) -> "Policy":
        if not isinstance(data, dict):
            raise ValueError("policy must be a JSON object")
        default = _validate_decision(data.get("default", "approve"), "default")
        raw_tools = data.get("tools", {})
        if not isinstance(raw_tools, dict):
            raise ValueError("policy 'tools' must be an object")
        tools = {
            str(name): _validate_decision(decision, repr(name))
            for name, decision in raw_tools.items()
        }
        return cls(default=default, tools=tools)

    def decide(self, tool_name: str) -> tuple[str, str]:
        """Return (decision, matched rule) for a tool name."""
        if tool_name in self.tools:
            return self.tools[tool_name], tool_name
        for pattern, decision in self.tools.items():
            if any(ch in pattern for ch in "*?[") and fnmatch.fnmatchcase(
                tool_name, pattern
            ):
                return decision, pattern
        return self.default, "default"


@dataclass
class PolicyResult:
    decisions: list[dict[str, str]] = field(default_factory=list)

    def by_decision(self, decision: str) -> list[str]:
        return [d["tool"] for d in self.decisions if d["decision"] == decision]

    @property
    def denied(self) -> list[str]:
        return self.by_decision("deny")

    @property
    def ok(self) -> bool:
        """True when no tool is denied."""
        return not self.denied

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "decisions": self.decisions}


def check_policy(
    tools: Iterable[dict[str, Any]], policy: Policy
) -> PolicyResult:
    result = PolicyResult()
    for tool in tools:
        decision, matched = policy.decide(tool["name"])
        result.decisions.append(
            {"tool": tool["name"], "decision": decision, "matched": matched}
        )
    return result
