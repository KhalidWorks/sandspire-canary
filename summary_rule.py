"""Fail closed on summary command references outside the isolated fixture control."""
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
REFERENCE = re.compile(rb"github[_-]step[_-]summary", re.I)
CONTROL_WORKFLOW = Path(".github/workflows/canary-fixtures.yml")
CONTROL_LINE = b"          Add-Content -LiteralPath $env:" + b"GITHUB_STEP_" + b"SUMMARY -Value 'RkFLRS1DQU5BUlktTUFSS0VSLVNVTU1BUlktQ09OVFJPTC03ZjNhOWM='"


def summary_violations(paths, canary=HERE):
    violations = []
    for path in sorted(set(paths)):
        if not path.is_file():
            raise ValueError(f"Missing summary audit input: {path}")
        control_seen = False
        for number, line in enumerate(path.read_bytes().splitlines(), 1):
            if not REFERENCE.search(line.replace(b"\0", b"")):
                continue
            if (path.is_relative_to(canary) and
                    path.relative_to(canary).parts[-3:] == CONTROL_WORKFLOW.parts
                    and line == CONTROL_LINE and not control_seen):
                control_seen = True
                continue
            violations.append(f"{path}:{number}")
    return violations


def audit_tree(root=HERE):
    paths = [p for p in root.rglob("*") if p.is_file()
             and not {".git", "__pycache__"}.intersection(p.relative_to(root).parts)]
    if root == HERE:
        # The builder audits fresh generated trees separately.
        paths = [p for p in paths if p.relative_to(root).parts[0] not in ("out", "variants")]
        parent = root.parent
        paths += [parent / "unity-advisory.yml", parent / "current/unity-editmode.yml"]
        paths += [p for p in (parent / "harness").rglob("*") if p.is_file()]
    return summary_violations(paths, root)
