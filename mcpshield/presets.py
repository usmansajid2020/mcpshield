"""Built-in policy presets: strict, balanced and permissive.

Writing a policy from scratch means guessing every tool name a server might
advertise. The presets are starting points based on common tool-name
conventions instead: read-only sounding names (``get_*``, ``list_*``) are
treated more leniently than names that imply side effects (``send_*``,
``delete_*``, ``*shell*``).

They are only name patterns. A server can call a dangerous tool
``get_report`` and sail through any of them, so treat a preset as a first
draft to review against the actual tool list (``mcpshield scan`` shows what
a server advertises), not as a guarantee. Copy one with
``mcpshield policy init --preset strict`` and edit it, or layer overrides on
top of it in a policy file::

    {
      "extends": "balanced",
      "tools": {"send_email": "deny", "get_weather": "allow"}
    }

Pattern order matters: patterns are checked in the order listed, so the
deny rules for secrets and shell access come before the broader read-only
approvals (``get_secret`` is denied, not approved by ``get_*``).
"""

from __future__ import annotations

import copy
from typing import Any

from .policy import Policy

# Denied in every preset, including permissive: there is no deployment
# where an agent should reach these without a deliberate, named exception
# in a custom policy.
_ALWAYS_DENY = {
    "*shell*": "deny",
    "*exec*": "deny",
    "*payment*": "deny",
    "pay_*": "deny",
    "*secret*": "deny",
    "*credential*": "deny",
    "*password*": "deny",
    "read_any_*": "deny",
    "*_any_file": "deny",
}

# Pure computation / formatting names: no I/O implied by the name.
_COMPUTE_ALLOW = {
    "convert_*": "allow",
    "count_*": "allow",
    "calculate_*": "allow",
    "format_*": "allow",
    "validate_*": "allow",
}

_PRESETS: dict[str, dict[str, Any]] = {
    "strict": {
        "description": (
            "Production default. Unknown tools are denied; read-only names "
            "need human approval; only pure computation is allowed outright."
        ),
        "default": "deny",
        "tools": {
            **_ALWAYS_DENY,
            "delete_*": "deny",
            "remove_*": "deny",
            "drop_*": "deny",
            "send_*": "deny",
            "write_*": "deny",
            "create_*": "deny",
            "update_*": "deny",
            "upload_*": "deny",
            "run_*": "deny",
            "get_*": "approve",
            "list_*": "approve",
            "search_*": "approve",
            "read_*": "approve",
            "fetch_*": "approve",
            "download_*": "approve",
            **_COMPUTE_ALLOW,
        },
    },
    "balanced": {
        "description": (
            "Team default. Unknown tools need human approval; destructive "
            "and payment tools are denied; writes and sends need approval; "
            "read-only names are allowed."
        ),
        "default": "approve",
        "tools": {
            **_ALWAYS_DENY,
            "delete_*": "deny",
            "drop_*": "deny",
            "send_*": "approve",
            "write_*": "approve",
            "create_*": "approve",
            "update_*": "approve",
            "upload_*": "approve",
            "run_*": "approve",
            "move_*": "approve",
            "rename_*": "approve",
            "fetch_*": "approve",
            "download_*": "approve",
            "read_*": "approve",
            "get_*": "allow",
            "list_*": "allow",
            "search_*": "allow",
            **_COMPUTE_ALLOW,
        },
    },
    "permissive": {
        "description": (
            "Local development only. Unknown tools are allowed; shell, "
            "payments, secrets and arbitrary file access stay denied; "
            "sends, writes and deletes need approval. Do not use in "
            "production."
        ),
        "default": "allow",
        "tools": {
            **_ALWAYS_DENY,
            "delete_*": "approve",
            "drop_*": "approve",
            "send_*": "approve",
            "write_*": "approve",
            "upload_*": "approve",
        },
    },
}

PRESET_NAMES = tuple(_PRESETS)


def _preset_or_raise(name: str) -> dict[str, Any]:
    try:
        return _PRESETS[name]
    except KeyError:
        raise ValueError(
            f"unknown policy preset: {name!r} "
            f"(expected one of {', '.join(PRESET_NAMES)})"
        ) from None


def get_preset(name: str) -> Policy:
    """Return a fresh Policy for a built-in preset name."""
    preset = _preset_or_raise(name)
    return Policy(
        default=preset["default"],
        tools=copy.deepcopy(preset["tools"]),
        name=name,
        description=preset["description"],
    )


def preset_to_dict(name: str) -> dict[str, Any]:
    """Return a preset as a policy-file dict, ready to write as JSON."""
    return get_preset(name).to_dict()


def list_presets() -> list[dict[str, Any]]:
    """Summaries of every preset, in strict-to-permissive order."""
    return [
        {
            "name": name,
            "description": preset["description"],
            "default": preset["default"],
            "rules": len(preset["tools"]),
        }
        for name, preset in _PRESETS.items()
    ]
