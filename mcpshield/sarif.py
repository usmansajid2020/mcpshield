"""SARIF 2.1.0 rendering of scan results.

SARIF is the interchange format consumed by code-scanning dashboards
(GitHub code scanning, Azure DevOps, and similar), so a scan run in CI can
surface findings next to other security alerts instead of only in job logs:

    mcpshield scan --file tools.json --format sarif > mcpshield.sarif

The mapping is deliberately plain: one SARIF rule per mcpshield rule id,
one result per finding, severity mapped onto SARIF levels
(critical/high -> error, medium -> warning, low -> note). The scanned
source is the result location; for a live stdio server there is no file,
so results point at a synthetic ``tools/list`` artifact and carry the tool
name as a logical location.
"""

from __future__ import annotations

import hashlib
from typing import Any

from . import __version__
from .scanner import SEVERITY_ORDER, Finding, ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

# GitHub code scanning ranks alerts by this 0-10 property when present.
_SECURITY_SEVERITY = {
    "critical": "9.0",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.0",
}


def _rule_title(rule: str) -> str:
    """Human-readable title from a rule id such as
    ``prompt-injection:ignore-instructions``."""
    return rule.replace(":", ": ").replace("-", " ").capitalize()


def _fingerprint(finding: Finding) -> str:
    """Stable identity for a finding, so dashboards can tell a finding that
    persists across runs from a new one. Line numbers do not exist here, so
    the fingerprint covers the tool, rule, message and evidence."""
    material = "\x00".join(
        (finding.tool, finding.rule, finding.message, finding.evidence)
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _rules(findings: list[Finding]) -> list[dict[str, Any]]:
    """One reporting descriptor per rule id, at its worst severity."""
    worst: dict[str, Finding] = {}
    for finding in findings:
        current = worst.get(finding.rule)
        if current is None or (
            SEVERITY_ORDER[finding.severity]
            < SEVERITY_ORDER[current.severity]
        ):
            worst[finding.rule] = finding
    rules = []
    for rule_id in sorted(worst):
        finding = worst[rule_id]
        rules.append({
            "id": rule_id,
            "shortDescription": {"text": _rule_title(rule_id)},
            "fullDescription": {"text": finding.message},
            "help": {
                "text": (
                    f"{finding.message} Review the tool definition before "
                    "allowing an agent to call it; narrow the description "
                    "or input schema, or gate the tool with a policy."
                )
            },
            "defaultConfiguration": {"level": _LEVELS[finding.severity]},
            "properties": {
                "tags": ["security", "mcp"],
                "security-severity": _SECURITY_SEVERITY[finding.severity],
                "precision": "medium",
            },
        })
    return rules


def _result(finding: Finding, artifact_uri: str) -> dict[str, Any]:
    message = f"[{finding.tool}] {finding.message}"
    if finding.evidence:
        message += f" Evidence: {finding.evidence}"
    return {
        "ruleId": finding.rule,
        "level": _LEVELS[finding.severity],
        "message": {"text": message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": artifact_uri},
            },
            "logicalLocations": [{
                "name": finding.tool,
                "kind": "function",
            }],
        }],
        "partialFingerprints": {
            "mcpshield/v1": _fingerprint(finding),
        },
        "properties": {
            "tool": finding.tool,
            "severity": finding.severity,
        },
    }


def to_sarif(result: ScanResult, source: str = "") -> dict[str, Any]:
    """Render a scan result as a SARIF 2.1.0 log dictionary.

    ``source`` is the file the tools were read from, when there is one; it
    becomes the artifact location for every result. Pass an empty string
    for a live server, and results point at ``tools/list`` instead.
    """
    findings = result.sorted_findings()
    artifact_uri = source or "tools/list"
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mcpshield",
                    "version": __version__,
                    "rules": _rules(findings),
                },
            },
            "results": [_result(f, artifact_uri) for f in findings],
            "properties": {
                "toolCount": result.tool_count,
                "riskScore": result.score,
                "grade": result.grade,
                "findingCounts": result.counts(),
            },
        }],
    }
