"""Human-readable rendering of scan, diff and policy results."""

from __future__ import annotations

from .lockfile import LockfileDiff
from .policy import PolicyResult
from .scanner import ScanResult

_SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH    ",
    "medium": "MEDIUM  ",
    "low": "LOW     ",
}


def render_scan(result: ScanResult, source: str = "") -> str:
    lines = []
    heading = "mcpshield scan"
    if source:
        heading += f" — {source}"
    lines.append(heading)
    lines.append(
        f"Tools scanned: {result.tool_count}   "
        f"Risk score: {result.score}/100   Grade: {result.grade}"
    )
    counts = result.counts()
    lines.append(
        "Findings: "
        + ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low"))
    )
    if not result.findings:
        lines.append("\nNo findings. Tool definitions look clean.")
        return "\n".join(lines)
    lines.append("")
    by_tool: dict[str, list] = {}
    for finding in result.sorted_findings():
        by_tool.setdefault(finding.tool, []).append(finding)
    # Worst tools first; findings within a tool stay severity-sorted.
    ordered = sorted(
        by_tool.items(),
        key=lambda item: min(
            ("critical", "high", "medium", "low").index(f.severity)
            for f in item[1]
        ),
    )
    for tool, findings in ordered:
        lines.append(f"[{tool}]")
        for finding in findings:
            lines.append(
                f"  {_SEVERITY_LABEL[finding.severity]} {finding.rule}: "
                f"{finding.message}"
            )
            if finding.evidence:
                lines.append(f"           evidence: {finding.evidence}")
    return "\n".join(lines)


def render_diff(diff: LockfileDiff) -> str:
    if diff.clean:
        return (
            f"Lockfile check passed: {len(diff.unchanged)} tool(s) unchanged."
        )
    lines = ["Lockfile check FAILED: tool definitions have changed."]
    for label, names in (
        ("changed", diff.changed),
        ("added", diff.added),
        ("removed", diff.removed),
    ):
        for name in names:
            lines.append(f"  {label:8} {name}")
    lines.append(
        "Review the new definitions, then regenerate the lockfile if the "
        "change is expected."
    )
    return "\n".join(lines)


def render_policy(result: PolicyResult, source: str = "") -> str:
    header = "mcpshield policy check"
    if source:
        header += f" ({source})"
    lines = [header]
    for entry in result.decisions:
        lines.append(
            f"  {entry['decision']:8} {entry['tool']}  (rule: {entry['matched']})"
        )
    if result.denied:
        lines.append(f"\nDenied tools present: {', '.join(result.denied)}")
    else:
        lines.append("\nNo denied tools.")
    return "\n".join(lines)
