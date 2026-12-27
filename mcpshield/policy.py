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

A policy can also build on a built-in preset (see ``presets.py``)::

    {"extends": "balanced", "tools": {"send_email": "deny"}}

The preset's rules come first and the file's ``tools`` override individual
entries; ``default`` overrides the preset default when present. Unknown
top-level keys are rejected, so a typo such as ``"extend"`` fails loudly
instead of silently dropping the preset.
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


_POLICY_KEYS = {"default", "tools", "extends", "name", "description"}


@dataclass
class Policy:
    default: str = "approve"
    tools: dict[str, str] = field(default_factory=dict)
    name: str | None = None
    description: str | None = None

    @classmethod
    def from_dict(cls, data: Any) -> "Policy":
        if not isinstance(data, dict):
            raise ValueError("policy must be a JSON object")
        unknown = sorted(set(data) - _POLICY_KEYS)
        if unknown:
            raise ValueError(
                f"unknown policy key(s): {', '.join(unknown)} "
                f"(expected only {', '.join(sorted(_POLICY_KEYS))})"
            )
        base: Policy | None = None
        if "extends" in data:
            # Imported here: presets.py builds Policy objects.
            from .presets import get_preset

            if not isinstance(data["extends"], str):
                raise ValueError("policy 'extends' must be a preset name")
            base = get_preset(data["extends"])
        default = _validate_decision(
            data.get("default", base.default if base else "approve"), "default"
        )
        raw_tools = data.get("tools", {})
        if not isinstance(raw_tools, dict):
            raise ValueError("policy 'tools' must be an object")
        tools = dict(base.tools) if base else {}
        for name, decision in raw_tools.items():
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"invalid tool name in policy: {name!r}")
            tools[name] = _validate_decision(decision, repr(name))
        name = data.get("name", base.name if base else None)
        description = data.get(
            "description", base.description if base else None
        )
        for label, value in (("name", name), ("description", description)):
            if value is not None and not isinstance(value, str):
                raise ValueError(f"policy {label!r} must be a string")
        return cls(
            default=default, tools=tools, name=name, description=description
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialise back to the policy-file format (round-trips)."""
        data: dict[str, Any] = {}
        if self.name is not None:
            data["name"] = self.name
        if self.description is not None:
            data["description"] = self.description
        data["default"] = self.default
        data["tools"] = dict(self.tools)
        return data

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
