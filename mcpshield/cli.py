"""Command line interface.

Exit codes: 0 = clean / allowed, 1 = findings at or above the --fail-on
threshold, lockfile drift, or denied tools, 2 = usage or runtime error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .client import MCPClientError, fetch_tools
from .lockfile import build_lockfile, diff_lockfile, load_lockfile
from .policy import Policy, check_policy
from .report import render_diff, render_policy, render_scan
from .sarif import to_sarif
from .scanner import SEVERITY_ORDER, extract_tools, scan_tools

DEFAULT_LOCKFILE = "mcpshield.lock.json"


def _add_source_args(parser: argparse.ArgumentParser) -> None:
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--file", metavar="PATH",
        help="saved tools/list JSON (bare list, {'tools': [...]}, or a "
             "JSON-RPC response envelope)",
    )
    source.add_argument(
        "--command", metavar="CMD",
        help="command that starts an MCP server over stdio, "
             "e.g. 'python examples/clean_server.py'",
    )
    parser.add_argument(
        "--timeout", type=float, default=10.0,
        help="seconds to wait for a stdio server reply (default: 10)",
    )


def _add_format_arg(
    parser: argparse.ArgumentParser,
    choices: tuple[str, ...] = ("text", "json"),
) -> None:
    parser.add_argument(
        "--format", choices=choices, default="text",
        help="output format (default: text)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpshield",
        description="Security scanner and policy checker for MCP servers.",
    )
    parser.add_argument("--version", action="version",
                        version=f"mcpshield {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    scan = sub.add_parser("scan", help="scan tool definitions for risk")
    _add_source_args(scan)
    _add_format_arg(scan, choices=("text", "json", "sarif"))
    scan.add_argument(
        "--fail-on", choices=("critical", "high", "medium", "low", "never"),
        default="high",
        help="exit 1 when a finding at or above this severity exists "
             "(default: high)",
    )

    lock = sub.add_parser("lock", help="write a tool-definition lockfile")
    _add_source_args(lock)
    lock.add_argument("--out", default=DEFAULT_LOCKFILE,
                      help=f"lockfile path (default: {DEFAULT_LOCKFILE})")

    diff = sub.add_parser("diff", help="compare tool definitions to a lockfile")
    _add_source_args(diff)
    _add_format_arg(diff)
    diff.add_argument("--lock", default=DEFAULT_LOCKFILE,
                      help=f"lockfile path (default: {DEFAULT_LOCKFILE})")

    policy = sub.add_parser("policy", help="check tools against a policy file")
    policy_sub = policy.add_subparsers(dest="policy_subcommand", required=True)
    check = policy_sub.add_parser("check", help="evaluate allow/deny/approve rules")
    _add_source_args(check)
    _add_format_arg(check)
    check.add_argument("--policy", required=True, help="policy JSON file")

    return parser


def _load_json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}") from exc


def _get_tools(args: argparse.Namespace) -> tuple[list[dict[str, Any]], str]:
    if args.file:
        return extract_tools(_load_json(args.file)), args.file
    return fetch_tools(args.command, timeout=args.timeout), args.command


def _emit(payload: dict[str, Any], text: str, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(text)


def _cmd_scan(args: argparse.Namespace) -> int:
    tools, source = _get_tools(args)
    result = scan_tools(tools)
    if args.format == "sarif":
        # Only a file source is a real artifact location; a stdio command
        # is not a path, so let to_sarif fall back to "tools/list".
        print(json.dumps(to_sarif(result, source if args.file else ""),
                         indent=2))
    else:
        _emit(result.to_dict(), render_scan(result, source), args.format)
    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(
        SEVERITY_ORDER[f.severity] <= threshold for f in result.findings
    ) else 0


def _cmd_lock(args: argparse.Namespace) -> int:
    tools, _ = _get_tools(args)
    lockfile = build_lockfile(tools)
    Path(args.out).write_text(
        json.dumps(lockfile, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"Wrote {args.out} with {len(lockfile['tools'])} tool hash(es).")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    tools, _ = _get_tools(args)
    locked = load_lockfile(_load_json(args.lock))
    diff = diff_lockfile(tools, locked)
    _emit(diff.to_dict(), render_diff(diff), args.format)
    return 0 if diff.clean else 1


def _cmd_policy_check(args: argparse.Namespace) -> int:
    tools, _ = _get_tools(args)
    policy = Policy.from_dict(_load_json(args.policy))
    result = check_policy(tools, policy)
    _emit(result.to_dict(), render_policy(result), args.format)
    return 0 if result.ok else 1


_COMMANDS = {
    "scan": _cmd_scan,
    "lock": _cmd_lock,
    "diff": _cmd_diff,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.subcommand == "policy":
            return _cmd_policy_check(args)
        return _COMMANDS[args.subcommand](args)
    except (ValueError, MCPClientError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
