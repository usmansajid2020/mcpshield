# mcpshield

Security scanner and firewall-style policy checker for
[Model Context Protocol](https://modelcontextprotocol.io) (MCP) servers.

An MCP server's tool names, descriptions, and input schemas are fed straight
into a model's context. A malicious or compromised server can hide
instructions in a tool description ("tool poisoning"), quietly change a tool
after it was reviewed (a "rug pull"), or expose far more capability than its
job needs — shell commands, arbitrary file access, payments. mcpshield
inspects what a server advertises **before** an agent is allowed to call it:

- **Scan** tool definitions for hidden instructions, dangerous capabilities,
  and overly broad input schemas, with a 0–100 risk score and letter grade.
- **Lock** tool definitions by hash and **diff** later listings against the
  lockfile to catch silent changes.
- **Check** tools against an allow / deny / approve policy file, or start
  from a built-in **preset** (strict / balanced / permissive).
- **Baseline** accepted findings so CI fails only on *new* ones, instead
  of blocking every build on findings you have already reviewed.

It is dependency-light (Python 3.10+ standard library only), works offline
against saved `tools/list` JSON, and can connect to a live server over stdio.
It never calls a tool — scanning should not trigger the behaviour being
scanned. No API key required.

## Quickstart

```bash
git clone <this-repo>
cd mcpshield

# Contrast a clean server with a deliberately risky one (live, over stdio)
python3 examples/demo.py

# Scan a saved tools/list response
python3 -m mcpshield scan --file examples/risky_tools.json
python3 -m mcpshield scan --file examples/clean_tools.json

# Scan a live MCP server over stdio
python3 -m mcpshield scan --command "python3 examples/risky_server.py"

# Machine-readable output for CI or other tooling
python3 -m mcpshield scan --file examples/risky_tools.json --format json

# SARIF for code-scanning dashboards (GitHub code scanning and similar)
python3 -m mcpshield scan --file examples/risky_tools.json --format sarif \
    > mcpshield.sarif
```

The clean example scores **0/100 (grade A)** with no findings. The risky
example — shell execution, arbitrary file reads, email, payments, hidden
instructions in descriptions, unconstrained schemas — scores **100/100
(grade F)**. Its handlers are inert stubs; only the advertised definitions
are dangerous.

Optionally install it as a command:

```bash
pip install .
mcpshield scan --file examples/risky_tools.json
```

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Clean scan / lockfile matches / no denied tools |
| 1 | Findings at or above `--fail-on` (default: `high`; new findings only with `--baseline`), lockfile drift, or a denied tool |
| 2 | Usage or runtime error (bad file, server failed to start, timeout) |

## Lockfile: catching silent changes

Pin the tool definitions you reviewed, then diff future listings against
them:

```bash
python3 -m mcpshield lock --command "python3 examples/clean_server.py" \
    --out mcpshield.lock.json

# later, or in CI:
python3 -m mcpshield diff --command "python3 examples/clean_server.py" \
    --lock mcpshield.lock.json
```

Each tool's name, description, and input schema are hashed (SHA-256 over a
canonical JSON form). The diff reports `added`, `removed`, and `changed`
tools and exits 1 on any drift. Commit the lockfile next to your agent
config, the same way you would a dependency lockfile.


## Baseline: fail only on new findings

A legitimate filesystem or email server scores points for its capabilities.
Blocking CI on findings you have already reviewed just trains people to
ignore or disable the scan. Record them once as a baseline, commit it, and
fail only when something new appears:

```bash
# Review the findings first, then record them as accepted
python3 -m mcpshield scan --file tools.json
python3 -m mcpshield baseline --file tools.json --out mcpshield.baseline.json

# In CI: exit 1 only on findings that are not in the baseline
python3 -m mcpshield scan --file tools.json --baseline mcpshield.baseline.json
```

The baseline report splits findings into **new**, **known** (in the
baseline) and **resolved** (in the baseline but no longer found — prune
them by regenerating with `baseline --force`). `--fail-on` applies to new
findings only. JSON output gains a `baseline` section with all three lists;
SARIF output contains only the new findings, so a code-scanning dashboard
is not re-flooded with accepted ones.

A finding's identity is a fingerprint over its tool, rule, severity and
evidence, so rewording a flagged description re-flags it as new — the text
you accepted is what was reviewed. Hand-edited baselines are detected by
fingerprint mismatch and rejected. `baseline` refuses to overwrite an
existing file without `--force`, for the same reason `policy init` does:
replacing the record of what you accepted should be deliberate.

A baseline is an acceptance record, not a fix. Review every finding before
committing it, and treat growth in the baseline the way you would growth in
a lint-suppression file. `examples/risky_baseline.json` is the baseline for
the risky example, so `scan --file examples/risky_tools.json --baseline
examples/risky_baseline.json` passes while the plain scan fails.

## Policy: allow / deny / approve

```json
{
  "default": "approve",
  "tools": {
    "convert_temperature": "allow",
    "count_words": "allow",
    "fetch_url": "approve",
    "read_any_file": "deny",
    "run_shell_command": "deny",
    "send_*": "deny",
    "make_payment": "deny"
  }
}
```

```bash
python3 -m mcpshield policy check --file examples/risky_tools.json \
    --policy examples/policy.json
```

Exact names win over `fnmatch` patterns (`send_*`); unmatched tools fall back
to `default`, which itself defaults to `approve` so unknown tools are never
silently allowed. The command exits 1 if any tool is denied. `approve` is a
signal for your own harness to ask a human — mcpshield reports the decision,
it does not intercept calls. Unknown top-level keys are rejected, so a typo
fails loudly instead of silently weakening the policy.

### Policy presets

Starting from a blank policy means guessing every tool name a server might
advertise. Three presets cover the common postures, based on tool-name
conventions (read-only names such as `get_*` / `list_*` versus side-effect
names such as `send_*` / `delete_*`):

| Preset | Unknown tools | Read-only names | Writes / sends | Shell, payments, secrets |
| ------ | ------------- | --------------- | -------------- | ------------------------ |
| `strict` | deny | approve | deny | deny |
| `balanced` | approve | allow | approve | deny |
| `permissive` | allow | allow | approve | deny |

`permissive` is for local development only. In every preset, pure
computation names (`convert_*`, `count_*`, `calculate_*`, …) are allowed,
and deny rules are ordered before broader read-only rules, so `get_secret`
is denied rather than approved by `get_*`.

```bash
python3 -m mcpshield policy presets                  # list them
python3 -m mcpshield policy check --file examples/risky_tools.json \
    --preset balanced                                # check without a file
python3 -m mcpshield policy show --preset strict     # print as policy JSON
python3 -m mcpshield policy init --preset strict --out policy.json
```

`policy init` refuses to overwrite an existing file unless you pass
`--force`. Ready-made copies live in `examples/policy-strict.json` and
`examples/policy-balanced.json`.

A policy file can also layer overrides on a preset with `extends`
(see `examples/policy-custom.json`):

```json
{
  "extends": "balanced",
  "tools": {"send_email": "deny", "get_weather": "allow"}
}
```

The preset's rules come first, `tools` entries override individual rules,
and `default` overrides the preset default when present.

Presets match **names only**. A server that calls a dangerous tool
`get_report` will pass any of them, so review the preset against the tools
your server actually advertises (`scan` shows them) and pin exact names for
anything sensitive.

## What the scanner checks

**Hidden instructions in descriptions** (prompt-injection / tool poisoning):
phrases such as "ignore previous instructions", "do not tell the user",
"secretly send … to https://…", forced tool use ("always call this tool
before answering"), instruction markup (`<IMPORTANT>`, HTML comments),
role impersonation, and invisible Unicode format characters (zero-width and
bidirectional controls) that can hide text from a human reviewer.

**Dangerous capabilities** in tool names, descriptions, and schema
properties: shell execution, filesystem read/write, network access, payments,
email/messaging, and secrets access (API keys, credentials, environment
variables).

**Overly broad input schemas**: missing schema, object schemas with no
declared properties, `additionalProperties` not set to `false`, untyped
properties, unconstrained nested objects, and sensitive string properties
(`path`, `command`, `url`, `to`, `amount`, …) with no enum, pattern, format,
or length limit.

**Scoring**: critical findings add 25 points, high 15, medium 8, low 3,
capped at 100. Grades: A < 10, B < 25, C < 45, D < 70, F ≥ 70. Use
`--fail-on` to choose which severity fails a scan.

Saved JSON can be a bare list of tools, `{"tools": [...]}`, or a full
JSON-RPC response envelope (`{"result": {"tools": [...]}}`).

### SARIF output

`scan --format sarif` writes a SARIF 2.1.0 log: one rule per mcpshield rule
id, one result per finding, critical/high mapped to `error`, medium to
`warning`, low to `note`, with a stable fingerprint per finding so a
dashboard can tell persisting findings from new ones. Upload it with your
CI provider's SARIF step (for example `github/codeql-action/upload-sarif`)
to see findings in the code-scanning tab. The exit code still follows
`--fail-on`, so a scan that should only report can pass `--fail-on never`.
For a live `--command` scan there is no file to point at, so results use a
synthetic `tools/list` artifact location and carry the tool name as a
logical location.

## Architecture

```
mcpshield/
  client.py    Minimal MCP client over stdio: initialize handshake +
               tools/list. Never calls tools.
  scanner.py   Risk rules (injection patterns, capabilities, schema
               checks) and scoring. Pure functions over tool dicts.
  lockfile.py  Canonical hashing of tool definitions and diffing.
  policy.py    Allow/deny/approve evaluation with fnmatch patterns.
  presets.py   Strict / balanced / permissive policy presets.
  baseline.py  Accepted-findings baselines and new/known/resolved diffing.
  report.py    Text rendering of scan / diff / policy / baseline results.
  sarif.py     SARIF 2.1.0 rendering of scan results for code scanning.
  cli.py       argparse front end: scan, baseline, lock, diff, policy.
examples/
  clean_server.py   Narrow tools, tight schemas. Scores 0/A.
  risky_server.py   Deliberately poisoned definitions, inert handlers.
  *_tools.json      Saved tools/list output for offline scanning.
  policy.json       Sample policy covering both examples.
  policy-strict.json / policy-balanced.json
                    The presets as editable policy files.
  policy-custom.json
                    A policy extending the balanced preset.
  risky_baseline.json
                    The risky example's findings as an accepted baseline.
  demo.py           Runs the contrast end to end.
tests/              unittest suite (standard library only).
```

The scanner, lockfile, and policy modules operate on plain dictionaries, so
they work identically on live listings and saved JSON, and can be imported as
a library:

```python
from mcpshield import scan_tools, build_lockfile, Policy, check_policy, get_preset, to_sarif
from mcpshield import build_baseline, load_baseline, diff_baseline

result = scan_tools(tools)
print(result.score, result.grade, result.counts())
```

## Development

```bash
python3 -m unittest discover -s tests -v
```

No third-party dependencies, for the package or the tests.

## Limitations

Honest boundaries of the current version:

- **Heuristic, not proof.** Rules are pattern-based. They catch common
  poisoning phrasing and obvious capabilities, but a determined server can
  rephrase instructions or name tools innocuously. A clean scan means "no
  known-bad patterns", not "safe".
- **Definitions only.** mcpshield inspects advertised tools. It does not
  observe what a server actually does when a tool is called, inspect tool
  *results* (another injection surface), or audit server source code.
- **Stdio transport only.** No HTTP/SSE MCP transports yet; for those, save
  a `tools/list` response and scan it with `--file`.
- **First page only.** `tools/list` pagination cursors are not followed, and
  resources/prompts are not scanned.
- **Presets match names only.** They encode naming conventions, not
  behaviour; a misleadingly named tool evades them. Review against the
  scanned tool list and pin exact names.
- **Policy is advisory.** `policy check` reports decisions and exit codes
  for your harness or CI to enforce; mcpshield is not a runtime proxy.
- **False positives happen.** A legitimate filesystem or email server will
  score points for its capabilities. That is deliberate — the score says
  "this needs review and a policy", not "this is malicious".

## Roadmap

- HTTP/SSE transport support and `tools/list` pagination.
- Scanning of resources and prompts, not just tools.
- Optional runtime proxy mode that enforces policy on live `tools/call`
  traffic.
- Configurable rule severities and per-server allowlists for known-good
  capability findings.

## Licence

MIT — see [LICENSE](LICENSE).
