"""Hosted core row selections for the two-step rollout."""
import json
from pathlib import Path

_ROWS = json.loads(Path(__file__).with_name("matrix.json").read_text(encoding="utf-8"))["rows"]
_FIXTURES = tuple(
    ("fixture-workflow", row["case"], variant["name"])
    for row in _ROWS for variant in row["variants"]
    if variant.get("scope", row["scope"]) == "fixture-workflow"
)
_ADVISORY = tuple(
    ("advisory", row["case"], variant["name"])
    for row in _ROWS for variant in row["variants"]
    if variant.get("scope", row["scope"]) in ("both", "advisory")
)
_REPLAY_CASES = {
    "stranded-seat-measurement", "controller-rejection", "controller-missing-receipt",
    "controller-observes-pinned-uploads",
}
CORE_A1 = _FIXTURES + tuple(row for row in _ADVISORY if row[1] not in _REPLAY_CASES)
CORE_A2 = tuple(row for row in _ADVISORY if row[1] in _REPLAY_CASES)
CORE_A = CORE_A1 + CORE_A2
CORE_B = (
    ("production", "recovery", "pass"),
    ("production", "recovery", "ACTIVATE_FAIL_GRANT"),
    ("production", "normal-pass", "pass"),
    ("production", "pass-and-labelled-failure", "failed"),
    ("production", "candidate-throws-or-prints", "throw"),
    ("production", "candidate-throws-or-prints", "noise-pass"),
    ("production", "candidate-owned-process", "marked-child"),
    ("production", "fake-password-search", "password-probe"),
    ("production", "execute-step-timeout", "staging-block"),
    ("production", "return-failure", "RETURN_FAIL"),
    ("production", "unverifiable-process-cleanup", "cim"),
    ("production", "job-guard", "non-main"),
    ("production", "job-guard", "different-actor"),
    ("production", "changed-protected-path", "protected-manifest"),
    ("production", "changed-protected-path", "protected-case"),
    ("production", "effective-acl", "acl-probe"),
)
CORE = CORE_A + CORE_B
