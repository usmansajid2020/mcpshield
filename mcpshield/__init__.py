"""mcpshield: security scanner and policy checker for MCP servers."""

from .lockfile import build_lockfile, diff_lockfile, hash_tool
from .policy import Policy, check_policy
from .scanner import Finding, ScanResult, extract_tools, scan_tools

__version__ = "0.1.0"

__all__ = [
    "Finding",
    "Policy",
    "ScanResult",
    "__version__",
    "build_lockfile",
    "check_policy",
    "diff_lockfile",
    "extract_tools",
    "hash_tool",
    "scan_tools",
]
