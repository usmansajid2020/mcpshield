"""Tool-definition lockfile.

A lockfile pins a SHA-256 hash of every tool definition a server advertised
at review time. Diffing a later ``tools/list`` against the lockfile catches
the "rug pull" pattern: a server that behaves during review and then quietly
changes a tool description or schema afterwards.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable

LOCKFILE_VERSION = 1


def canonical_tool(tool: dict[str, Any]) -> dict[str, Any]:
    """The parts of a tool definition that affect model behaviour."""
    return {
        "name": tool.get("name", ""),
        "description": tool.get("description") or "",
        "inputSchema": tool.get("inputSchema") or {},
    }


def hash_tool(tool: dict[str, Any]) -> str:
    canonical = json.dumps(
        canonical_tool(tool), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_lockfile(tools: Iterable[dict[str, Any]]) -> dict[str, Any]:
    return {
        "version": LOCKFILE_VERSION,
        "tools": {tool["name"]: hash_tool(tool) for tool in tools},
    }


def load_lockfile(data: Any) -> dict[str, str]:
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        raise ValueError("lockfile must be an object with a 'tools' mapping")
    if data.get("version") != LOCKFILE_VERSION:
        raise ValueError(
            f"unsupported lockfile version: {data.get('version')!r} "
            f"(expected {LOCKFILE_VERSION})"
        )
    return {str(name): str(digest) for name, digest in data["tools"].items()}


@dataclass
class LockfileDiff:
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "clean": self.clean,
            "added": self.added,
            "removed": self.removed,
            "changed": self.changed,
            "unchanged": self.unchanged,
        }


def diff_lockfile(
    tools: Iterable[dict[str, Any]], locked: dict[str, str]
) -> LockfileDiff:
    current = {tool["name"]: hash_tool(tool) for tool in tools}
    diff = LockfileDiff()
    for name in sorted(current):
        if name not in locked:
            diff.added.append(name)
        elif locked[name] != current[name]:
            diff.changed.append(name)
        else:
            diff.unchanged.append(name)
    for name in sorted(locked):
        if name not in current:
            diff.removed.append(name)
    return diff
