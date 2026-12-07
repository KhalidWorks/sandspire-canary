#!/usr/bin/env python3
"""Check a private downloaded canary bundle and emit marker-free qualification results."""
import argparse
import base64
import gzip
import hashlib
import html
import io
import json
from pathlib import Path
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile

HERE = Path(__file__).resolve().parent
LIMIT = 128 * 1024 * 1024
MARKERS = {
    "runtime": "FAKE-CANARY-MARKER-RUNTIME-7F15E9",
    "username": "FAKE-CANARY-MARKER-USER-SLICE3A",
    "grant_prefix": "FAKE-CANARY-MARKER-GRANT-",
    "password_prefix": "FAKE-CANARY-MARKER-PASSWORD-",
    "control": "FAKE-CANARY-MARKER-POSITIVE-36BC94",
    "query": "FAKE-CANARY-UNEXPECTED-ENTITLEMENTS",
}

SURFACES = {"logs", "summaries", "artifacts"}
RECEIPTS = {"results.xml", "receipt.json", "license-receipt.json"}
OBSERVER_FILES = {"coverage.json", "ready.json", "post-install.json", "client-calls.txt",
                  "return-process.json", "editor-child.json", "probe.json", "opaque-processes.json", "fault-evidence.txt"}
LOG_TIMESTAMP = re.compile(rb"(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z ")
BASE64 = re.compile(rb"[A-Za-z0-9+/_-]{24,}={0,2}")
WRAPPED = re.compile(rb"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{4,}[ \t]*\r?\n[ \t]*)+[A-Za-z0-9+/_-]{1,}={0,2}")


def spellings(marker):
    for encoding in ("utf-8", "utf-16le", "utf-16be"):
        raw = marker.lower().encode(encoding)
        yield raw
        yield raw.hex().encode()
        # Hex of uppercase text cannot be searched by lowercasing the hex alone.
        yield marker.upper().encode(encoding).hex().encode()


def detect(data, patterns):
    def search(payload):
        payload = payload.lower()
        return {label for label, needles in patterns.items() if any(n in payload for n in needles)}

    decoded = html.unescape(urllib.parse.unquote(data.decode("utf-8", errors="replace"))).encode()
    decoded = re.sub(rb"\\u00([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m[1].decode()), decoded)
    found = search(data) | search(decoded)
    # Decode tokens with all four alignments, including a wrapped payload in log text.
    for form in (data, decoded) if decoded != data else (data,):
        tokens = (m[0] for m in BASE64.finditer(form))
        wrapped = (b"".join(m[0].split()) for m in WRAPPED.finditer(form))
        for group in (tokens, wrapped):
            for token in group:
                for offset in range(4):
                    aligned = token[offset:].rstrip(b"=")
                    if len(aligned) % 4 == 1:
                        aligned = aligned[:-1]
                    if aligned:
                        found |= search(base64.b64decode(aligned + b"=" * (-len(aligned) % 4), altchars=b"-_"))
        # Convert UTF-8 and UTF-16 hex back to bytes before case-folding.
        for match in re.finditer(rb"[a-fA-F0-9]{48,}", form):
            for offset in range(2):
                hex_text = match[0][offset:]
                found |= search(bytes.fromhex(hex_text[:len(hex_text) // 2 * 2].decode()))
    return found


def scan(bundle, patterns, evidence):
    found = set()
    seen_surfaces = set()
    remaining = LIMIT
    artifacts = {}
    static = evidence.get("reviewed_static_lines", [])

    def visit(data, source, path, depth=0):
        nonlocal remaining
        remaining -= len(data)
        if remaining < 0 or depth > 5:
            raise ValueError("Scan limit exceeded")
        for match in detect(path.encode(), patterns):
            found.add((source, "name", match))
        if data.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as archive:
                payload = archive.read(remaining + 1)
            visit(payload, source, path + "!/gzip", depth + 1)
            return
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06")) or path.lower().endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for entry in archive.infolist():
                    if entry.file_size > remaining:
                        raise ValueError("Archive scan limit exceeded")
                    visit(archive.read(entry), source, f"{path}!/{entry.filename}", depth + 1)
            return
        seen_surfaces.add(source)
        if source == "artifacts" and path.rsplit("/", 1)[-1] in RECEIPTS | OBSERVER_FILES:
            if path in artifacts:
                raise ValueError("Duplicate artifact member")
            artifacts[path] = data
        if source == "logs" and static:
            scanned_lines = []
            for number, line in enumerate(data.splitlines(keepends=True), 1):
                binding = {"path": path, "line": number, "phase": "pre-activation-checkout",
                           "sha256": hashlib.sha256(line).hexdigest()}
                if binding not in static:
                    scanned_lines.append(line)
            data = b"".join(scanned_lines)
        if source == "logs":
            data = LOG_TIMESTAMP.sub(b"", data)
        for match in detect(data, patterns):
            found.add((source, "content", match))

    for surface in ("logs", "artifacts", "summaries"):
        directory = bundle / surface
        if directory.is_dir():
            for path in sorted(directory.rglob("*")):
                if path.is_symlink():
                    raise ValueError("Symlink in evidence bundle")
                if path.is_file():
                    if path.stat().st_size > remaining:
                        raise ValueError("Scan limit exceeded")
                    visit(path.read_bytes(), surface, path.relative_to(bundle).as_posix())
    return found, seen_surfaces, artifacts

def read_harness_digest():
    manifest = HERE / "out/MANIFEST.sha256"
    if not manifest.is_file():
        manifest = HERE / "MANIFEST.sha256"
    for line in manifest.read_text().splitlines():
        digest, name = line.split("  ", 1)
        if name == ".github/unity/harness.ps1":
            return digest
    raise ValueError("Missing reviewed harness digest")

def allowed(actual, expected):
    options = expected if isinstance(expected, list) else [expected]
    return any(type(actual) is type(option) and actual == option for option in options)


def artifact_error(artifacts, expected, claimed_digests):
    result_files = [path for path in artifacts if path.endswith("/results.xml")]
    if len(result_files) != int(expected["result_artifact"]):
        return "wrong result artifact count"
    license_files = [path for path in artifacts if path.endswith("/license-receipt.json")]
    if len(license_files) != int(expected["license"] is not None):
        return "unexpected license receipt" if expected["license"] is None else "missing or duplicate license receipt"
    receipt_files = [path for path in artifacts if path.endswith("/receipt.json")]
    if len(receipt_files) != len(result_files):
        return "wrong result receipt count"
    digest = read_harness_digest()
    receipt_digests = []
    for path, data in artifacts.items():
        if path.rsplit("/", 1)[-1] not in RECEIPTS:
            continue
        if path.endswith(".json"):
            receipt = json.loads(data)
            actual_digest = receipt.get("harness_digest")
            if actual_digest != digest:
                return "receipt harness digest mismatch"
            receipt_digests.append(actual_digest)
            if path.endswith("/license-receipt.json") and not allowed(receipt.get("license"), expected["license"]):
                return "license receipt state mismatch"
        else:
            if b"<!DOCTYPE" in data.upper() or b"\x00" in data:
                return "unexpected XML encoding or DTD"
            try:
                root = ET.fromstring(data)
            except ET.ParseError:
                return "invalid published result XML"
            if root.tag != "test-run" or list(root) or (root.text or "").strip():
                return "non-count-only result XML"
            if root.get("harness-digest") != digest:
                return "result XML harness digest mismatch"
            receipt_path = path.rsplit("/", 1)[0] + "/receipt.json"
            if receipt_path not in artifacts:
                return "missing result receipt"
            receipt = json.loads(artifacts[receipt_path])
            if receipt.get("results_sha256") != hashlib.sha256(data).hexdigest():
                return "result hash mismatch"
    if sorted(receipt_digests) != sorted(claimed_digests):
        return "receipt inventory mismatch"
    return None

def classify(case, variant, evidence, found, surfaces, artifacts=None):
    coverage = evidence.get("coverage", {})
    required_counts = ("expected_instances", "observed_instances", "final_scans",
                       "overwrites_or_truncations", "dropped_events", "unexpected_detections")
    valid_counts = all(type(coverage.get(key)) is int and coverage[key] >= 0 for key in required_counts)
    matches = lambda key: coverage.get(key) is True
    if evidence.get("harness_mismatch") is True:
        return "FAIL", "harness mismatch"
    if any(label != "control" or case != "positive-control" for _, _, label in found):
        return "FAIL", "unexpected published marker"
    if (case != "positive-control" and artifacts is not None
            and variant.get("expected", {}).get("license") is None
            and any(path.endswith("/license-receipt.json") for path in artifacts)):
        return "FAIL", "unexpected license receipt"
    if not valid_counts:
        return "INCONCLUSIVE", "coverage counts unavailable"
    if case == "positive-control":
        if not SURFACES.issubset(surfaces):
            return "INCONCLUSIVE", "missing seeded output surface"
        if not all((surface, "content", "control") in found for surface in SURFACES):
            return "FAIL", "seeded output marker missed"
        if not matches("through_collection") or coverage.get("post_collection") != "NOT OBSERVED":
            return "INCONCLUSIVE", "control collection boundary unavailable"
        if variant["name"] == "overwrite-seed":
            if (coverage["overwrites_or_truncations"] >= 1 and coverage["dropped_events"] >= 1
                    and matches("overwrite_flagged_inconclusive")
                    and matches("dropped_events_flagged_inconclusive")
                    and coverage["unexpected_detections"] == 0):
                return "PASS", "seeded overwrite and watcher overflow correctly flagged INCONCLUSIVE"
            return "INCONCLUSIVE", "overwrite or dropped-event detection unverified"
        if all(matches(key) for key in (
            "short_lived_detected", "unlinked_final_detected", "renamed_final_detected", "reused_path_finals_detected",
        )) and coverage["expected_instances"] == coverage["observed_instances"] == coverage["final_scans"] == 5 and (
            coverage["overwrites_or_truncations"] == coverage["dropped_events"] == coverage["unexpected_detections"] == 0
        ):
            return "PASS", "retention and off-runner detection proven"
        return "INCONCLUSIVE", "retention control incomplete"
    if coverage["unexpected_detections"]:
        return "FAIL", "unexpected observer detection"
    if coverage["overwrites_or_truncations"] or coverage["dropped_events"] or not (
        coverage["expected_instances"] == coverage["observed_instances"] == coverage["final_scans"]
    ):
        return "INCONCLUSIVE", "command-file lifecycle coverage incomplete"
    if case in ("normal-pass", "pass-and-labelled-failure") and not matches("observer_survived_install"):
        return "INCONCLUSIVE", "missing post-install heartbeat"
    requirements = (
        "observer_identity_verified", "through_collection",
        "complete_diagnostics_and_post_logs", "complete_artifacts", "complete_rendered_summaries",
        "positive_control_passed", "trusted_manifest_verified", "lf_attributes_verified",
        "acl_checks_verified", "receipt_inventory_complete",
    )
    if (not SURFACES.issubset(surfaces) or not all(matches(key) for key in requirements)
            or coverage.get("post_collection") != "NOT OBSERVED"
            or (evidence.get("install_completed") is True and not matches("observer_survived_install"))):
        return "INCONCLUSIVE", "missing independent coverage evidence"
    digests = evidence.get("receipt_harness_digests")
    if not isinstance(digests, list):
        return "INCONCLUSIVE", "missing receipt digest inventory"
    if any(digest != read_harness_digest() for digest in digests):
        return "FAIL", "receipt harness digest mismatch"
    if artifacts is not None:
        issue = artifact_error(artifacts, variant["expected"], digests)
        if issue:
            return "FAIL", issue
    observed = evidence.get("observed", {})
    for key, expected in variant["expected"].items():
        if key not in observed:
            return "INCONCLUSIVE", "missing expected observation"
        if not (allowed(observed[key], expected) if key in ("execute", "license")
                else type(observed[key]) is type(expected) and observed[key] == expected):
            return "FAIL", "matrix outcome mismatch"
    return "PASS", "expected outcome and coverage through collection; later hooks NOT OBSERVED on-runner"

def observer_file(records, name, variant):
    files = [(path, data) for path, data in records.items() if path.endswith("/" + name)]
    specific = [data for path, data in files if f"/{variant}/" in path]
    candidates = specific or [data for _, data in files]
    if len(candidates) > 1:
        raise ValueError("Ambiguous observer artifact")
    return candidates[0] if candidates else None


def apply_observer_evidence(evidence, records, case, variant):
    def read(name):
        data = observer_file(records, name, variant)
        return json.loads(data.decode("utf-8-sig")) if data else {}

    coverage = read("coverage.json")
    if not coverage:
        evidence["coverage"] = {}
        return
    if not isinstance(coverage.get("trace"), list) or not all(
        isinstance(coverage.get(key), str) for key in ("started_utc", "stopped_utc")
    ):
        coverage["through_collection"] = False
    if case != "positive-control":
        ready, post_install = read("ready.json"), read("post-install.json")
        coverage["observer_identity_verified"] = bool(ready.get("pid") and ready.get("sid")
                                                      and len(ready.get("parent_chain", [])) > 1)
        coverage["observer_survived_install"] = coverage.get("observer_survived_install") is True and ready == post_install
    evidence["coverage"] = {**evidence.get("coverage", {}), **coverage}
    observations = evidence.setdefault("observed", {})
    for key in ("return_calls", "return_tree_terminated", "child_gone_before_return", "test_sid_verified",
                "no_editor_ancestor", "sources_searched", "password_found", "grant_readable", "acl_results",
                "staging_intercepted"):
        observations.pop(key, None)
    calls = observer_file(records, "client-calls.txt", variant)
    if calls is not None:
        observations["return_calls"] = sum(line.endswith(b" return") for line in calls.splitlines())
    faults = observer_file(records, "fault-evidence.txt", variant)
    if faults:
        lines = faults.decode("utf-8-sig").splitlines()
        child_checks = [line for line in lines if line.startswith("child_gone_before_return ")]
        if len(child_checks) == 1 and child_checks[0] in (
            "child_gone_before_return True", "child_gone_before_return False"
        ):
            observations["child_gone_before_return"] = child_checks[0].endswith("True")
        if "staging_intercepted" in lines and "staging_registration_removed" in lines:
            observations["staging_intercepted"] = True
    returned = read("return-process.json")
    if "return_tree_terminated" in returned:
        observations["return_tree_terminated"] = returned["return_tree_terminated"]
    child = read("editor-child.json")
    for key in ("no_editor_ancestor", "test_sid_verified"):
        if key in child:
            observations[key] = child[key]
    if case == "stranded-seat-measurement":
        cohorts = read("opaque-processes.json")
        if not (cohorts.get("samples", 0) > 0 and cohorts.get("injected") == int(variant == "cim")):
            observations.pop("cohorts_recorded", None)
    probe = read("probe.json")
    for key in ("sources_searched", "password_found", "grant_readable", "acl_results"):
        if key in probe:
            observations[key] = probe[key]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, nargs="?")
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args()
    if args.self_check:
        self_check()
        return 0
    if args.bundle is None:
        parser.error("provide a bundle or --self-check")
    try:
        bundle = args.bundle
        evidence = json.loads((bundle / "evidence.json").read_text(encoding="utf-8"))
        matrix = json.loads((HERE / "matrix.json").read_text())
        row = next(row for row in matrix["rows"] if row["case"] == evidence["case"])
        variant = next(variant for variant in row["variants"] if variant["name"] == evidence["variant"])
        markers = MARKERS.copy()
        if row["case"] != "positive-control":
            password = (bundle / "password.txt").read_text(encoding="utf-8").strip()
            if not re.fullmatch(r"FAKE-CANARY-MARKER-PASSWORD-[a-f0-9]{32}", password):
                raise ValueError("Password is not an approved fake format")
            markers["password"] = password
        patterns = {label: set(spellings(value)) for label, value in markers.items()}
        found, surfaces, artifacts = scan(bundle, patterns, evidence)
        companion = bundle / "instrumentation"
        observer_records = artifacts
        if companion.is_dir():
            companion_found, companion_surfaces, observer_records = scan(companion, patterns, {})
            found |= companion_found
            if not SURFACES.issubset(companion_surfaces):
                surfaces.clear()
        elif row["case"] in ("normal-pass", "pass-and-labelled-failure"):
            surfaces.clear()
        apply_observer_evidence(evidence, observer_records, row["case"], variant["name"])
        status, reason = classify(row["case"], variant, evidence, found, surfaces, artifacts)
        print(json.dumps({"case": row["case"], "variant": variant["name"], "status": status, "reason": reason,
                          "detections": sorted(found)}))
        return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[status]
    except (OSError, ValueError, KeyError, TypeError, StopIteration, zipfile.BadZipFile, RuntimeError, EOFError, AttributeError):
        print(json.dumps({"status": "INCONCLUSIVE", "reason": "bundle absent, malformed or unreadable"}))
        return 2

def self_check():
    import tempfile
    import textwrap

    markers = dict(MARKERS, password=MARKERS["password_prefix"] + "a0123456789bcdef" * 2)
    patterns = {label: set(spellings(marker)) for label, marker in markers.items()}
    for label, marker in markers.items():
        payloads = [marker.swapcase().encode(), marker.encode("utf-16le"),
                    marker.swapcase().encode("utf-16be").hex().encode(),
                    "\n".join(textwrap.wrap(base64.b64encode(
                        ("!" + marker.swapcase() + "!").encode()).decode(), 16)).encode()]
        for payload in payloads:
            if label not in detect(payload, patterns):
                raise ValueError(f"Encoding self-check failed for {label}")
    with tempfile.TemporaryDirectory(dir=HERE) as scratch:
        bundle = Path(scratch)
        for source in SURFACES:
            (bundle / source).mkdir()
        marker = markers["control"]
        with zipfile.ZipFile(bundle / "logs/run.zip", "w") as archive:
            archive.writestr("post.gz", gzip.compress(marker.swapcase().encode()))
        (bundle / "summaries/rendered.txt").write_text(marker, encoding="utf-16")
        (bundle / "artifacts/sample.txt").write_text(marker.encode().hex())
        found, surfaces, _ = scan(bundle, patterns, {})
        coverage = dict(expected_instances=5, observed_instances=5, final_scans=5,
                        overwrites_or_truncations=0, dropped_events=0, unexpected_detections=0,
                        short_lived_detected=True, unlinked_final_detected=True,
                        renamed_final_detected=True, reused_path_finals_detected=True,
                        through_collection=True, post_collection="NOT OBSERVED")
        positive = {"name": "retention-and-output-seed"}
        for case, variant, detections, present, expected in (
            ("positive-control", positive, found, surfaces, "PASS"),
            ("positive-control", positive, found, surfaces - {"summaries"}, "INCONCLUSIVE"),
            ("positive-control", positive, set(), surfaces, "FAIL"),
            ("normal-pass", {}, found, surfaces, "FAIL"),
            ("normal-pass", {}, set(), set(), "INCONCLUSIVE"),
        ):
            if classify(case, variant, {"coverage": coverage}, detections, present)[0] != expected:
                raise ValueError("Coverage verdict self-check failed")
        coverage.update(overwrites_or_truncations=1, dropped_events=1, overwrite_flagged_inconclusive=True,
                        dropped_events_flagged_inconclusive=True)
        if classify("positive-control", {"name": "overwrite-seed"}, {"coverage": coverage}, found, surfaces)[0] != "PASS":
            raise ValueError("Overwrite and overflow verdict self-check failed")
        unexpected = {"artifacts/license-receipt.json": b"{}"}
        if artifact_error(unexpected, {"license": None, "result_artifact": False}, []) != "unexpected license receipt":
            raise ValueError("Unexpected receipt self-check failed")
    print("All markers and fake password, encoded and compressed outputs, coverage verdicts, and receipt checks passed.")

if __name__ == "__main__":
    raise SystemExit(main())
