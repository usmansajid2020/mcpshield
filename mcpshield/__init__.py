"""mcpshield: security scanner and policy checker for MCP servers."""

__version__ = "0.3.0"

from .lockfile import build_lockfile, diff_lockfile, hash_tool
from .policy import Policy, check_policy
from .presets import PRESET_NAMES, get_preset, list_presets, preset_to_dict
from .sarif import to_sarif
from .scanner import Finding, ScanResult, extract_tools, scan_tools

__all__ = [
    "Finding",
    "PRESET_NAMES",
    "Policy",
    "ScanResult",
    "__version__",
    "build_lockfile",
    "check_policy",
    "diff_lockfile",
    "extract_tools",
    "get_preset",
    "hash_tool",
    "list_presets",
    "preset_to_dict",
    "scan_tools",
    "to_sarif",
]
