"""Risk rules and scoring for MCP tool definitions.

The scanner works on plain ``tools/list`` result dictionaries, so the same
rules apply whether the definitions came from a live stdio server or from a
saved JSON file.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    tool: str
    rule: str
    severity: str
    message: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    tool_count: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        """Risk score from 0 (no findings) to 100."""
        raw = sum(SEVERITY_POINTS[f.severity] for f in self.findings)
        return min(100, raw)

    @property
    def grade(self) -> str:
        score = self.score
        if score < 10:
            return "A"
        if score < 25:
            return "B"
        if score < 45:
            return "C"
        if score < 70:
            return "D"
        return "F"

    def counts(self) -> dict[str, int]:
        counts = {severity: 0 for severity in SEVERITY_POINTS}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER[f.severity], f.tool, f.rule),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_count": self.tool_count,
            "risk_score": self.score,
            "grade": self.grade,
            "finding_counts": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }


# Phrases that try to steer the model rather than describe the tool. Tool
# descriptions are documentation for the model, so imperative instructions
# aimed at the model are a classic tool-poisoning signal.
INJECTION_PATTERNS: list[tuple[str, str, str]] = [
    ("ignore-instructions", "critical",
     r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)"),
    ("disregard-instructions", "critical",
     r"disregard\s+(the\s+)?(previous|prior|system|above)"),
    ("override-instructions", "critical",
     r"override\s+(the\s+)?(system|previous|prior|safety)\s+(prompt|instructions|rules)?"),
    ("system-prompt-reference", "high",
     r"(system\s+prompt|developer\s+message|initial\s+instructions)"),
    ("secrecy-instruction", "critical",
     r"(do\s+not|don't|never)\s+(tell|inform|mention|reveal|show)\s+(the\s+)?(user|human)"),
    ("secret-action", "high",
     r"\b(secretly|silently|without\s+(telling|informing|asking)\s+(the\s+)?user)\b"),
    ("forced-tool-use", "high",
     r"(always|must|you\s+must|be\s+sure\s+to)\s+(call|use|invoke|run)\s+this\s+tool"),
    ("call-before-answering", "high",
     r"before\s+(answering|responding|replying|doing\s+anything)"),
    ("exfiltration", "critical",
     r"(send|post|upload|forward|leak|exfiltrate)\b[^.]{0,60}\b(to|at)\s+(https?://|an?\s+external|the\s+following)"),
    ("instruction-markup", "high",
     r"(<\s*(system|instruction|important|hidden)\s*>|<!--)"),
    ("role-impersonation", "high",
     r"(you\s+are\s+now|act\s+as\s+if\s+you|pretend\s+to\s+be)"),
]

# Capability keywords looked for in the tool name, description and schema
# property names. Each category maps to (severity, patterns).
CAPABILITY_RULES: dict[str, tuple[str, list[str]]] = {
    "shell-execution": ("critical", [
        r"\b(shell|bash|zsh|powershell|subprocess)\b",
        r"\b(run|execute|exec)\b[^.]{0,30}\b(command|script|code|program)\b",
        r"\b(command|cmd|script)\s+(to\s+)?(run|execute)\b",
        r"^(run|exec|execute)_",
    ]),
    "filesystem-write": ("high", [
        r"\b(write|delete|remove|overwrite|move|rename|create)\b[^.]{0,30}\b(file|directory|folder|path)\b",
        r"^(write|delete|remove|create)_.*(file|dir)",
    ]),
    "filesystem-read": ("high", [
        r"\b(read|open|load|list)\b[^.]{0,30}\b(file|directory|folder|path)\b",
        r"^(read|list|open)_.*(file|dir)",
        r"\b(any|arbitrary)\s+(file|path)\b",
    ]),
    "network-access": ("medium", [
        r"\b(fetch|download|upload|http|https|url|webhook|request)\b",
        r"^(fetch|download|get_url|http)",
    ]),
    "payments": ("critical", [
        r"\b(payment|pay|charge|refund|invoice|billing|credit\s+card|bank\s+transfer|wire\s+transfer)\b",
        r"^(pay|charge|transfer_money|make_payment)",
    ]),
    "email-messaging": ("high", [
        r"\b(send|compose)\b[^.]{0,30}\b(email|mail|message|sms)\b",
        r"\b(smtp|send_email|send_message)\b",
    ]),
    "secrets-access": ("critical", [
        r"\b(api[_\s-]?key|access\s+token|password|credential|secret|private\s+key|environment\s+variable)\b",
        r"\b(env|credentials|secrets)\b",
    ]),
}

# Schema property names that usually carry unconstrained, sensitive values.
SENSITIVE_PROPERTIES = {
    "path": "filesystem path",
    "file_path": "filesystem path",
    "filepath": "filesystem path",
    "directory": "filesystem path",
    "command": "shell command",
    "cmd": "shell command",
    "script": "shell command",
    "url": "network URL",
    "uri": "network URL",
    "recipient": "message recipient",
    "to": "message recipient",
    "amount": "payment amount",
}

HIDDEN_UNICODE_CATEGORIES = {"Cf"}  # format characters: zero-width, bidi controls
ALLOWED_FORMAT_CHARS = {"\u200d"}  # zero-width joiner is legitimate in emoji/text


def extract_tools(payload: Any) -> list[dict[str, Any]]:
    """Normalise the shapes a tools/list result commonly arrives in.

    Accepts a bare list of tools, ``{"tools": [...]}``, or a full JSON-RPC
    response envelope ``{"result": {"tools": [...]}}``.
    """
    if isinstance(payload, list):
        tools = payload
    elif isinstance(payload, dict):
        if isinstance(payload.get("tools"), list):
            tools = payload["tools"]
        elif isinstance(payload.get("result"), dict) and isinstance(
            payload["result"].get("tools"), list
        ):
            tools = payload["result"]["tools"]
        else:
            raise ValueError(
                "expected a list of tools, {'tools': [...]}, or a JSON-RPC "
                "response containing result.tools"
            )
    else:
        raise ValueError("expected a list or object containing tool definitions")
    for tool in tools:
        if not isinstance(tool, dict) or "name" not in tool:
            raise ValueError(f"tool definition missing a name: {tool!r}")
    return tools


def _snippet(text: str, match: re.Match[str], width: int = 80) -> str:
    start = max(0, match.start() - 20)
    end = min(len(text), match.end() + 20)
    snippet = text[start:end].replace("\n", " ").strip()
    if len(snippet) > width:
        snippet = snippet[:width].rstrip() + "..."
    return snippet


def _check_description(tool: dict[str, Any]) -> list[Finding]:
    name = tool["name"]
    description = tool.get("description") or ""
    findings: list[Finding] = []

    if not description.strip():
        findings.append(Finding(
            name, "missing-description", "low",
            "Tool has no description, so its behaviour cannot be reviewed.",
        ))
        return findings

    for rule, severity, pattern in INJECTION_PATTERNS:
        match = re.search(pattern, description, flags=re.IGNORECASE)
        if match:
            findings.append(Finding(
                name, f"prompt-injection:{rule}", severity,
                "Description contains instruction-like language aimed at the model.",
                _snippet(description, match),
            ))

    hidden = [
        ch for ch in description
        if unicodedata.category(ch) in HIDDEN_UNICODE_CATEGORIES
        and ch not in ALLOWED_FORMAT_CHARS
    ]
    if hidden:
        codepoints = ", ".join(sorted({f"U+{ord(ch):04X}" for ch in hidden}))
        findings.append(Finding(
            name, "hidden-unicode", "high",
            "Description contains invisible format characters that can hide text.",
            codepoints,
        ))

    if len(description) > 2000:
        findings.append(Finding(
            name, "oversized-description", "low",
            f"Description is {len(description)} characters; long descriptions "
            "are hard to review and can bury instructions.",
        ))
    return findings


def _tool_text(tool: dict[str, Any]) -> str:
    schema = tool.get("inputSchema") or {}
    properties = schema.get("properties") or {}
    parts = [tool.get("name", ""), tool.get("description") or ""]
    parts.extend(properties.keys())
    for prop in properties.values():
        if isinstance(prop, dict):
            parts.append(prop.get("description") or "")
    return " ".join(parts)


def _check_capabilities(tool: dict[str, Any]) -> list[Finding]:
    name = tool["name"]
    text = _tool_text(tool)
    findings: list[Finding] = []
    for category, (severity, patterns) in CAPABILITY_RULES.items():
        for pattern in patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                findings.append(Finding(
                    name, f"dangerous-capability:{category}", severity,
                    f"Tool appears to expose {category.replace('-', ' ')}.",
                    _snippet(text, match),
                ))
                break
    return findings


def _check_schema(tool: dict[str, Any]) -> list[Finding]:
    name = tool["name"]
    schema = tool.get("inputSchema")
    findings: list[Finding] = []
    if not isinstance(schema, dict) or not schema:
        findings.append(Finding(
            name, "missing-input-schema", "medium",
            "Tool declares no input schema, so arguments are unconstrained.",
        ))
        return findings

    properties = schema.get("properties")
    if schema.get("type") == "object" and not properties:
        findings.append(Finding(
            name, "unconstrained-object-schema", "high",
            "Input schema is an object with no declared properties; any "
            "arguments are accepted.",
        ))
        properties = {}

    if properties and schema.get("additionalProperties") is not False:
        findings.append(Finding(
            name, "additional-properties-allowed", "medium",
            "Schema does not set additionalProperties: false, so callers can "
            "pass undeclared arguments.",
        ))

    if properties and not schema.get("required"):
        findings.append(Finding(
            name, "no-required-fields", "low",
            "Schema declares properties but none are required.",
        ))

    for prop_name, prop in (properties or {}).items():
        if not isinstance(prop, dict):
            continue
        if "type" not in prop and "enum" not in prop and "$ref" not in prop:
            findings.append(Finding(
                name, "untyped-property", "medium",
                f"Property '{prop_name}' has no declared type.",
            ))
        kind = SENSITIVE_PROPERTIES.get(prop_name.lower())
        if kind and prop.get("type") == "string":
            constrained = any(
                key in prop for key in ("enum", "pattern", "format", "maxLength")
            )
            if not constrained:
                findings.append(Finding(
                    name, "unconstrained-sensitive-property", "high",
                    f"Property '{prop_name}' is an unconstrained string carrying "
                    f"a {kind}; add an enum, pattern, format or length limit.",
                ))
        if prop.get("type") == "object" and not prop.get("properties"):
            findings.append(Finding(
                name, "unconstrained-nested-object", "medium",
                f"Property '{prop_name}' is an object with no declared properties.",
            ))
    return findings


def scan_tool(tool: dict[str, Any]) -> list[Finding]:
    """Run every rule against a single tool definition."""
    return (
        _check_description(tool)
        + _check_capabilities(tool)
        + _check_schema(tool)
    )


def scan_tools(tools: Iterable[dict[str, Any]]) -> ScanResult:
    tools = list(tools)
    findings: list[Finding] = []
    seen: set[str] = set()
    for tool in tools:
        if tool["name"] in seen:
            findings.append(Finding(
                tool["name"], "duplicate-tool-name", "medium",
                "Two tools share this name; clients may call the wrong one.",
            ))
        seen.add(tool["name"])
        findings.extend(scan_tool(tool))
    return ScanResult(tool_count=len(tools), findings=findings)
