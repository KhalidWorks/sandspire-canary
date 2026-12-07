"""Minimum hosted sequence before merging with controller dispatch paused."""
CORE = (
    ("fixture-workflow", "hosted-smoke", "windows-2022-s4u"),
    ("fixture-workflow", "summary-control", "step-summary"),
    ("production", "normal-pass", "pass"),
    ("advisory", "normal-pass", "pass"),
    ("production", "pass-and-labelled-failure", "failed"),
    ("advisory", "pass-and-labelled-failure", "failed"),
    ("production", "candidate-throws-or-prints", "throw"),
    ("production", "candidate-throws-or-prints", "noise-pass"),
    ("production", "candidate-owned-process", "marked-child"),
    ("production", "fake-password-search", "password-probe"),
    ("production", "execute-step-timeout", "staging-block"),
    ("production", "return-failure", "RETURN_FAIL"),
    ("production", "unverifiable-process-cleanup", "cim"),
    ("production", "job-guard", "non-main"),
)
