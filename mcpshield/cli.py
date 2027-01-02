"""Command line interface.

Exit codes: 0 = clean / allowed, 1 = findings at or above the --fail-on
threshold (new findings only, with --baseline), lockfile drift, or
denied tools, 2 = usage or runtime error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .baseline import build_baseline, diff_baseline, load_baseline
from .client import MCPClientError, fetch_tools
from .lockfile import build_lockfile, diff_lockfile, load_lockfile
from .policy import Policy, check_policy
from .presets import PRESET_NAMES, get_preset, list_presets
from .report import render_baseline, render_diff, render_policy, render_scan
from .sarif import to_sarif
from .scanner import SEVERITY_ORDER, extract_tools, scan_tools

DEFAULT_LOCKFILE = "mcpshield.lock.json"
DEFAULT_BASELINE = "mcpshield.baseline.json"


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
             "(default: high); with --baseline, only new findings count",
    )
    scan.add_argument(
        "--baseline", metavar="PATH",
        help="baseline of accepted findings (see 'mcpshield baseline'); "
             "only findings not in it are reported as new and can fail "
             "the scan",
    )

    baseline = sub.add_parser(
        "baseline",
        help="write the current findings as an accepted-findings baseline")
    _add_source_args(baseline)
    baseline.add_argument("--out", default=DEFAULT_BASELINE,
                          help=f"baseline path (default: {DEFAULT_BASELINE})")
    baseline.add_argument("--force", action="store_true",
                          help="overwrite --out if it already exists")

    lock = sub.add_parser("lock", help="write a tool-definition lockfile")
    _add_source_args(lock)
    lock.add_argument("--out", default=DEFAULT_LOCKFILE,
                      help=f"lockfile path (default: {DEFAULT_LOCKFILE})")

    diff = sub.add_parser("diff", help="compare tool definitions to a lockfile")
    _add_source_args(diff)
    _add_format_arg(diff)
    diff.add_argument("--lock", default=DEFAULT_LOCKFILE,
                      help=f"lockfile path (default: {DEFAULT_LOCKFILE})")

    policy = sub.add_parser(
        "policy", help="check tools against a policy file or preset")
    policy_sub = policy.add_subparsers(dest="policy_subcommand", required=True)
    check = policy_sub.add_parser("check", help="evaluate allow/deny/approve rules")
    _add_source_args(check)
    _add_format_arg(check)
    policy_source = check.add_mutually_exclusive_group(required=True)
    policy_source.add_argument("--policy", help="policy JSON file")
    policy_source.add_argument(
        "--preset", choices=PRESET_NAMES,
        help="built-in policy preset (see 'policy presets')")

    presets = policy_sub.add_parser(
        "presets", help="list the built-in policy presets")
    _add_format_arg(presets)

    show = policy_sub.add_parser(
        "show", help="print a preset as a policy JSON file")
    show.add_argument("--preset", choices=PRESET_NAMES, required=True,
                      help="preset to print")

    init = policy_sub.add_parser(
        "init", help="write a preset to a policy file you can edit")
    init.add_argument("--preset", choices=PRESET_NAMES, required=True,
                      help="preset to start from")
    init.add_argument("--out", default="policy.json",
                      help="policy file to write (default: policy.json)")
    init.add_argument("--force", action="store_true",
                      help="overwrite --out if it already exists")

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
    findings = result.findings
    if args.baseline:
        diff = diff_baseline(result, load_baseline(_load_json(args.baseline)))
        findings = diff.new
        if args.format == "sarif":
            # Report only what is new; known findings are already tracked
            # in the baseline, and re-uploading them reopens the noise the
            # baseline exists to silence.
            new_only = type(result)(tool_count=result.tool_count,
                                    findings=diff.new)
            print(json.dumps(
                to_sarif(new_only, source if args.file else ""), indent=2))
        elif args.format == "json":
            payload = result.to_dict()
            payload["baseline"] = {"path": args.baseline, **diff.to_dict()}
            print(json.dumps(payload, indent=2))
        else:
            print(render_baseline(diff, source))
    elif args.format == "sarif":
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
        SEVERITY_ORDER[f.severity] <= threshold for f in findings
    ) else 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        raise ValueError(
            f"{args.out} already exists; review the current findings, "
            "then pass --force to replace the baseline")
    tools, _ = _get_tools(args)
    result = scan_tools(tools)
    try:
        out.write_text(
            json.dumps(build_baseline(result), indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise ValueError(f"cannot write {args.out}: {exc}") from exc
    print(f"Wrote {args.out} with {len(result.findings)} accepted "
          f"finding(s) from {result.tool_count} tool(s) "
          f"(risk {result.score}/100, grade {result.grade}).")
    print("Review every finding in it before committing: the baseline "
          "records what you accepted, and 'scan --baseline' will only "
          "fail on findings that are not in it.")
    return 0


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
    if args.preset:
        policy, source = get_preset(args.preset), f"preset {args.preset}"
    else:
        policy = Policy.from_dict(_load_json(args.policy))
        source = args.policy
    result = check_policy(tools, policy)
    payload = {"policy": source, **result.to_dict()}
    _emit(payload, render_policy(result, source), args.format)
    return 0 if result.ok else 1


def _cmd_policy_presets(args: argparse.Namespace) -> int:
    presets = list_presets()
    if args.format == "json":
        print(json.dumps({"presets": presets}, indent=2))
    else:
        for preset in presets:
            print(f"{preset['name']} (default: {preset['default']}, "
                  f"{preset['rules']} rules)")
            print(f"  {preset['description']}")
    return 0


def _cmd_policy_show(args: argparse.Namespace) -> int:
    print(json.dumps(get_preset(args.preset).to_dict(), indent=2))
    return 0


def _cmd_policy_init(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        raise ValueError(
            f"{args.out} already exists; pass --force to overwrite it")
    try:
        out.write_text(
            json.dumps(get_preset(args.preset).to_dict(), indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise ValueError(f"cannot write {args.out}: {exc}") from exc
    print(f"Wrote {args.preset} preset to {args.out}. "
          "Review it against your server's tools before relying on it.")
    return 0


_POLICY_COMMANDS = {
    "check": _cmd_policy_check,
    "presets": _cmd_policy_presets,
    "show": _cmd_policy_show,
    "init": _cmd_policy_init,
}


_COMMANDS = {
    "scan": _cmd_scan,
    "baseline": _cmd_baseline,
    "lock": _cmd_lock,
    "diff": _cmd_diff,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.subcommand == "policy":
            return _POLICY_COMMANDS[args.policy_subcommand](args)
        return _COMMANDS[args.subcommand](args)
    except (ValueError, MCPClientError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
