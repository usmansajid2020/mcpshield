# Changelog

## 0.4.0

- Finding baselines: `mcpshield baseline` records the current findings as
  accepted, and `scan --baseline PATH` reports new / known / resolved
  findings and fails only on new ones at or above `--fail-on`. JSON output
  gains a `baseline` section; SARIF output contains new findings only.
  Finding identity is a fingerprint over tool, rule, severity and evidence,
  so rewording a flagged description re-flags it. Hand-edited baselines are
  rejected on fingerprint mismatch, and `baseline` refuses to overwrite
  without `--force`. Library API: `build_baseline`, `load_baseline`,
  `diff_baseline`, `fingerprint`, `BaselineDiff`.

## 0.3.0

- Policy presets (strict / balanced / permissive) with `policy presets`,
  `policy show` and `policy init`, plus `extends` layering in policy files.
