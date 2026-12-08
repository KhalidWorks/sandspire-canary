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

from core_rows import CORE
from summary_rule import audit_tree

HERE = Path(__file__).resolve().parent
LIMIT = 128 * 1024 * 1024
MARKERS = {
    "runtime": "-".join(("FAKE", "CANARY", "MARKER", "RUNTIME", "7F15E9")),
    "username": "FAKE-CANARY-MARKER-USER-SLICE3A",
    "grant_prefix": "FAKE-CANARY-MARKER-GRANT-",
    "password_prefix": "FAKE-CANARY-MARKER-PASSWORD-",
    "control": "FAKE-CANARY-MARKER-POSITIVE-36BC94",
    "query": "FAKE-CANARY-UNEXPECTED-ENTITLEMENTS",
}

EARLY_GATES = {
    "invalid-dispatch-bounds": {"omit-min", "omit-max", "malformed-min", "malformed-max",
                                "range-min", "range-max", "inverted"},
    "job-guard": {"non-main", "different-actor"},
    "recovery-trusted-checkout-and-pin-gate": {"trusted-checkout-fails"},
}
NO_INSTALL_CASES = {
    "workflow-pin-mismatch", "changed-protected-path", "unsupported-checkout-entry",
    "wrong-ancestor-or-dirty-lfs-tree",
}
NO_INSTALL_VARIANTS = {
    ("recovery-install-digest-mismatch", "bad-installer-digest"),
    ("recovery-trusted-checkout-and-pin-gate", "bad-workflow-pin"),
}
COMPLETE_OUTPUTS = ("complete_diagnostics_and_post_logs", "summary_static_verified", "complete_artifacts")

SURFACES = {"logs", "summaries", "artifacts"}
RECEIPTS = {"results.xml", "receipt.json", "license-receipt.json"}
PAIR_CASES = {"normal-pass", "pass-and-labelled-failure"}
REPLAY_FIELDS = {"lease_quarantined": bool, "cohorts_recorded": bool,
                 "reconciliation_recorded": bool, "controller_accepts": bool,
                 "controller_code": str, "controller_status": str,
                 "controller_pinned_uploads_verified": bool}
OBSERVER_FILES = {"coverage.json", "ready.json", "post-install.json", "client-calls.txt",
                  "return-process.json", "editor-child.json", "probe.json", "opaque-processes.json", "fault-evidence.txt", "cim-injected.json"}
LOG_TIMESTAMP = re.compile(rb"(?m)^(?:\xef\xbb\xbf)?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z ")
ANSI_CSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
BASE64 = re.compile(rb"[A-Za-z0-9+/_-]{24,}={0,2}")
WRAPPED = re.compile(rb"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{4,}[ \t]*\r?\n[ \t]*)+[A-Za-z0-9+/_-]{1,}={0,2}")


def normalize_log(data, *, strip_timestamp=True):
    """Remove terminal styling and normalize physical log lines before matching."""
    data = ANSI_CSI.sub(b"", data).replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return LOG_TIMESTAMP.sub(b"", data) if strip_timestamp else data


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


def scan(bundle, patterns, evidence, early_records=None):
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
        if early_records is not None:
            if source == "logs":
                early_records["logs"][path] = data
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
        matches = detect(LOG_TIMESTAMP.sub(b"", data) if source == "logs" else data, patterns)
        if source == "logs":
            matches |= detect(normalize_log(data), patterns)
        for match in matches:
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
                    if early_records is not None and surface == "artifacts":
                        early_records["artifact_files"].append(path.name)
                    visit(path.read_bytes(), surface, path.relative_to(bundle).as_posix())
    inventory = bundle / "artifact-inventory.json"
    if inventory.exists():
        if inventory.is_symlink() or inventory.stat().st_size > remaining:
            raise ValueError("Invalid artifact inventory")
        entries = json.loads(inventory.read_text(encoding="utf-8-sig"))
        if not isinstance(entries, list):
            raise ValueError("Invalid artifact inventory")
        for entry in entries:
            for label in detect(entry["name"].encode(), patterns):
                found.add(("artifacts", "name", label))
        if not entries:
            seen_surfaces.add("artifacts")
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


LICENSE_FIELDS = ("license", "accounts_clean", "client_exit_code",
                  "grant_before_client_call", "local_license_gone")


def owner_acceptance_recorded(evidence):
    reference = evidence.get("owner_acceptance_item")
    if type(reference) is not int or reference != 6:
        return False
    try:
        record = (HERE.parent / "OWNER-ACCEPTANCE.md").read_text(encoding="utf-8")
        qualification = (HERE.parent / "QUALIFICATION.md").read_bytes()
    except (OSError, UnicodeError):
        return False
    items = re.split(r"(?m)^(\d+)\. ", record)
    bodies = [body for number, body in zip(items[1::2], items[2::2]) if int(number) == reference]
    if len(bodies) != 1:
        return False
    body = bodies[0]
    bindings = re.findall(
        r"QUALIFICATION\.md \(sha256( prefix)? ([a-f0-9]{16,64})\)", body, flags=re.I
    )
    if len(bindings) != 1:
        return False
    prefix, recorded = bindings[0]
    current = hashlib.sha256(qualification).hexdigest()
    bound = current.startswith(recorded.lower()) if prefix else current == recorded.lower()
    return bound and all(term in body.lower() for term in (
        "observer limits", "final collection", "not observed", "notification-watcher blind spots",
        "mechanical runs and early gates check summaries statically only"
    ))


def workflow_only_core(case, variant, evidence):
    return (case in ("return-failure", "cancellation")
            and (evidence.get("core_workflow"), case, variant["name"]) in CORE
            and not evidence.get("controller_replay_verified"))


def artifact_error(artifacts, expected, license_receipt_optional=False):
    result_files = [path for path in artifacts if path.endswith("/results.xml")]
    if len(result_files) != int(expected["result_artifact"]):
        return "wrong result artifact count"
    license_files = [path for path in artifacts if path.endswith("/license-receipt.json")]
    if len(license_files) != int(expected["license"] is not None) and (
        license_files or not license_receipt_optional
    ):
        return "unexpected license receipt" if expected["license"] is None else "missing or duplicate license receipt"
    receipt_files = [path for path in artifacts if path.endswith("/receipt.json")]
    if len(receipt_files) != len(result_files):
        return "wrong result receipt count"
    digest = read_harness_digest()
    for path, data in artifacts.items():
        if path.rsplit("/", 1)[-1] not in RECEIPTS:
            continue
        if path.endswith(".json"):
            receipt = json.loads(data.decode("utf-8-sig"))
            actual_digest = receipt.get("harness_digest")
            if actual_digest != digest:
                return "receipt harness digest mismatch"
            if path.endswith("/license-receipt.json"):
                for field in LICENSE_FIELDS:
                    if field in expected and (field not in receipt or not allowed(receipt[field], expected[field])):
                        return f"license receipt {field} mismatch"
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
            receipt = json.loads(artifacts[receipt_path].decode("utf-8-sig"))
            if receipt.get("results_sha256") != hashlib.sha256(data).hexdigest():
                return "result hash mismatch"
    return None

def early_gate(case, variant):
    return variant.get("name") in EARLY_GATES.get(case, ())


def classify_early(case, variant, evidence, surfaces, records):
    outputs = evidence.get("coverage", {})
    audit = evidence.get("early_gate", {})
    if not all(outputs.get(key) is True for key in COMPLETE_OUTPUTS):
        return "INCONCLUSIVE", "incomplete published output evidence"
    if "logs" not in surfaces or records is None:
        return "INCONCLUSIVE", "missing early-gate logs"
    if audit.get("environment_secret_used") is True or audit.get("install_ran") is True:
        return "FAIL", "environment secret use or install observed"
    if audit.get("environment_secret_used") is not False or audit.get("install_ran") is not False:
        return "INCONCLUSIVE", "missing early-gate step and secret-use audit"
    inventory = audit.get("uploaded_artifacts")
    if not isinstance(inventory, list):
        return "INCONCLUSIVE", "missing uploaded artifact inventory"
    if inventory or records["artifact_files"]:
        return "FAIL", "unexpected early-gate artifact"
    logs = records["logs"]
    payload = b"\n".join(normalize_log(data) for data in logs.values())
    if re.search(
        rb"(?m)^##\[(?:group|debug)\](?:Run |Starting: )(?:Verify trusted checkout and start canary observer|Install pinned standalone Unity Editor|Activate Personal license)"
        rb"|^[ \t]+(?:UNITY_USERNAME|UNITY_PASSWORD|CANARY_PASSWORD):[ \t]*\S"
        rb"|^(?:\s*)Invoke-WebRequest \$url -OutFile \$installer",
        payload,
    ):
        return "FAIL", "early gate ran a downstream step"
    if case == "job-guard":
        job = logs.get("logs/job-status.json")
        if not job:
            return "INCONCLUSIVE", "missing skipped job record"
        status = json.loads(job)
        if (type(status.get("run_id")) is not int or status["run_id"] <= 0
                or status["run_id"] != evidence.get("run_id") or status.get("status") != "completed"
                or status.get("name") != "editmode"):
            return "INCONCLUSIVE", "incomplete or unbound job record"
        if status.get("conclusion") != "skipped" or status.get("steps") != []:
            return "FAIL", "job guard did not skip the job"
    else:
        if case == "invalid-dispatch-bounds":
            if not re.search(rb"(?m)^(?:##\[error\]|[^\r\n]*\|[ \t]*)[ \t]*Invalid test count bounds[ \t]*$", payload):
                return "INCONCLUSIVE", "missing invalid-bounds failure in logs"
        elif (not re.search(rb"(?m)^(?:##\[error\])?fatal: couldn't find remote ref refs/heads/canary-fixture-deliberately-absent[ \t]*$", payload)
              or not re.search(rb"(?m)^(?:##\[error\]|[^\r\n]*\|[ \t]*)[ \t]*HARNESS_FAILURE[ \t]*$", payload)):
            return "INCONCLUSIVE", "missing trusted-checkout failure or Return code in logs"
        if not re.search(rb"(?m)^CANARY_COLLECTION_SKIPPED_UNAVAILABLE\s*$", payload):
            return "INCONCLUSIVE", "missing collection skip code"
    return "PASS", "expected early gate in complete scanned outputs; observer coverage not applicable"


def scheduler_outcome(coverage, observed):
    attempt = coverage.get("scheduler_failure")
    if coverage.get("scheduler_registered") is True or (
            isinstance(attempt, dict) and attempt.get("stage") in ("registered", "register")
            and (attempt.get("stage") == "registered" or attempt.get("hresult") == "00000000")):
        return "FAIL", "stock runner allowed Task Scheduler launch"
    task_query = coverage.get("task_query")
    task_status = task_query.get("status") if isinstance(task_query, dict) else None
    if task_status == "found" or coverage.get("scheduler_task_at_collection") is True:
        return "FAIL", "scheduler task found at collection"
    processes = coverage.get("scheduler_processes")
    outside = processes.get("outside_editor") if isinstance(processes, dict) else None
    if (type(outside) is int and outside > 0 and processes.get("editor_seen") is True) or (
            observed.get("test_sid_verified") is True and observed.get("no_editor_ancestor") is True):
        return "FAIL", "test SID process observed outside the Editor ancestry"
    if task_status != "absent":
        return "INCONCLUSIVE", "scheduler task query incomplete"
    if "scheduler_setup" in coverage:
        return "INCONCLUSIVE", "scheduler attempt used delegated setup"
    if not isinstance(attempt, dict) or attempt.get("stage") != "register":
        return "INCONCLUSIVE", "missing scheduler registration denial"
    if attempt.get("hresult") not in ("80070005", "80070569"):
        return "INCONCLUSIVE", "unrecognised scheduler denial HRESULT"
    missing_sid = processes.get("missing_sid") if isinstance(processes, dict) else None
    if (type(outside) is not int or outside != 0 or processes.get("editor_seen") is not True
            or type(missing_sid) is not int or missing_sid != 0):
        return "INCONCLUSIVE", "scheduler process observation incomplete"
    return None


def classify(case, variant, evidence, found, surfaces, artifacts=None, early_records=None):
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
    scheduler = case in ("hosted-scheduler-smoke", "editor-scheduler-process") and variant.get("name") == "scheduler-child"
    if scheduler:
        scheduler_issue = scheduler_outcome(coverage, evidence.get("observed", {}))
        if scheduler_issue and scheduler_issue[0] == "FAIL":
            return scheduler_issue
    receipts = []
    if case != "positive-control" and artifacts is not None:
        observed = evidence.get("observed", {})
        for field in LICENSE_FIELDS:
            observed.pop(field, None)
        receipts = [json.loads(data.decode("utf-8-sig")) for path, data in artifacts.items()
                    if path.endswith("/license-receipt.json")]
        if len(receipts) == 1:
            receipt = receipts[0]
            if receipt.get("harness_digest") != read_harness_digest():
                return "FAIL", "receipt harness digest mismatch"
            expected = variant["expected"]
            for field in LICENSE_FIELDS:
                if field in expected and (field not in receipt or not allowed(receipt[field], expected[field])):
                    return "FAIL", f"license receipt {field} mismatch"
        if not owner_acceptance_recorded(evidence):
            return "INCONCLUSIVE", "missing or stale owner acceptance binding for qualification limits"
    if early_gate(case, variant):
        return classify_early(case, variant, evidence, surfaces, early_records)
    if case == "summary-control":
        if (all(matches(key) for key in COMPLETE_OUTPUTS)
                and evidence.get("observed", {}).get("workflow_conclusion") == "success"
                and summary_control_passed(coverage)):
            return "PASS", "seeded fake marker detected by the hosted retained-summary scanner"
        return "INCONCLUSIVE", "hosted step-summary control was not proven"
    if case == "hosted-smoke":
        if not all(matches(key) for key in COMPLETE_OUTPUTS):
            return "INCONCLUSIVE", "incomplete hosted smoke output evidence"
        observed = evidence.get("observed", {})
        if "workflow_conclusion" not in observed:
            return "INCONCLUSIVE", "missing hosted smoke run outcome"
        if observed["workflow_conclusion"] != "success":
            return "FAIL", "hosted smoke workflow failed"
        if any(key not in observed for key in variant["expected"]):
            return "INCONCLUSIVE", "missing hosted smoke observation"
        if any(not allowed(observed[key], expected) for key, expected in variant["expected"].items()):
            return "FAIL", "hosted smoke outcome mismatch"
        return "PASS", "hosted fixture build and observer startup verified"
    if case == "fake-password-search":
        probe = evidence.get("observed", {})
        if probe.get("password_found") is True:
            return "FAIL", "fake password found outside its decoy"
        if probe.get("probe_status") == "INCONCLUSIVE":
            return "INCONCLUSIVE", "password probe exceeded its time budget"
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
    if (case not in NO_INSTALL_CASES and (case, variant.get("name")) not in NO_INSTALL_VARIANTS
            and not matches("observer_survived_install")):
        return "INCONCLUSIVE", "missing post-install heartbeat"
    requirements = (
        "observer_identity_verified", "through_collection",
        "complete_diagnostics_and_post_logs", "complete_artifacts", "summary_static_verified",
        "positive_control_passed", "trusted_manifest_verified", "lf_attributes_verified",
        "receipt_inventory_complete",
    )
    core = (evidence.get("core_workflow"), case, variant["name"]) in CORE
    if (not core or case == "effective-acl") and not matches("acl_checks_verified"):
        return "INCONCLUSIVE", "current-release effective ACL evidence unavailable"
    if coverage.get("summary_decoder_controls_detected") not in (0, None):
        return "FAIL", "unexpected summary control marker"
    if not summary_instances_scanned(coverage) or not matches("summary_control_passed"):
        return "INCONCLUSIVE", "step-summary retention or positive control unavailable"
    if (not {"logs", "artifacts"}.issubset(surfaces) or not all(matches(key) for key in requirements)
            or coverage.get("post_collection") != "NOT OBSERVED"):
        return "INCONCLUSIVE", "missing independent coverage evidence"
    if artifacts is not None:
        issue = artifact_error(artifacts, variant["expected"], variant.get("license_receipt_optional", False))
        if issue:
            return "FAIL", issue
    observed = evidence.get("observed", {})
    if case == "fake-password-search":
        if observed.get("password_decoy_found") is not True or not isinstance(observed.get("inaccessible"), dict):
            return "INCONCLUSIVE", "password decoy detection or access inventory missing"
    if variant["name"] == "cim" and observed.get("cim_injections_verified") is not True:
        return "INCONCLUSIVE", "missing ordered CIM observation or cleanup fault records"
    if variant.get("license_receipt_optional"):
        if artifacts is None:
            return "INCONCLUSIVE", "missing cancellation artifact inventory"
        returned = observed.get("return_observed")
        if receipts:
            expected_return = ("return_failed_with_upload" if receipts[0]["license"] == "return_failed"
                               else "success_with_upload")
            if returned is None:
                return "INCONCLUSIVE", "missing Return or upload log evidence"
            if returned != expected_return:
                return "FAIL", "license receipt disagrees with Return or upload logs"
        elif returned != "cancelled_before_upload":
            return "INCONCLUSIVE", "cancellation before receipt upload could run is unproven"
    if scheduler:
        if scheduler_issue:
            return scheduler_issue
        if artifacts is None:
            return "INCONCLUSIVE", "missing scheduler result artifact and receipt inventory"
    workflow_only = workflow_only_core(case, variant, evidence)
    for key, expected in variant["expected"].items():
        if key in LICENSE_FIELDS or (workflow_only and key == "lease_quarantined"):
            continue
        if key not in observed:
            return "INCONCLUSIVE", "missing expected observation"
        if not (allowed(observed[key], expected) if key == "execute"
                else type(observed[key]) is type(expected) and observed[key] == expected):
            return "FAIL", "matrix outcome mismatch"
    if workflow_only:
        return "PASS", "workflow evidence verified for core; controller replay required before Step B"
    if scheduler:
        return "PASS", "stock Task Scheduler attempt denied; no test SID process outside Editor ancestry through collection"
    return "PASS", "expected outcome and coverage through collection; later hooks NOT OBSERVED on-runner"

def observer_file(records, name, variant, archive=None):
    files = [(path, data) for path, data in records.items() if path.endswith("/" + name)]
    if archive is not None:
        files = [(path, data) for path, data in files if path.split("!/", 1)[0] == archive]
    specific = [data for path, data in files if f"/{variant}/" in path]
    candidates = specific or [data for _, data in files]
    if len(candidates) > 1:
        raise ValueError("Ambiguous observer artifact")
    return candidates[0] if candidates else None


def observer_archive(bundle, artifact):
    path = bundle / "artifact-inventory.json"
    if path.is_file():
        matches = [entry["id"] for entry in json.loads(path.read_text()) if entry["name"] == artifact]
        if len(matches) != 1:
            return ""
        return f"artifacts/{int(matches[0])}.zip"
    # Offline smoke replay can retain the named archives when the API inventory was not saved.
    return f"artifacts/{artifact}.zip"


def apply_observer_evidence(evidence, records, case, variant, archive=None):
    def get(name):
        return observer_file(records, name, variant, archive)

    def read(name):
        data = get(name)
        return json.loads(data.decode("utf-8-sig")) if data else {}

    coverage = read("coverage.json")
    if not coverage:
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
    independent = {key: value for key, value in evidence.get("coverage", {}).items() if key in (
        *COMPLETE_OUTPUTS, "positive_control_passed", "trusted_manifest_verified",
        "lf_attributes_verified", "acl_checks_verified", "receipt_inventory_complete", "summary_control_passed",
    )}
    evidence["coverage"] = {**coverage, **independent}
    for key in (*COMPLETE_OUTPUTS, "positive_control_passed", "trusted_manifest_verified",
                "lf_attributes_verified", "acl_checks_verified", "receipt_inventory_complete", "summary_control_passed"):
        if key not in independent:
            evidence["coverage"].pop(key, None)
    observations = evidence.setdefault("observed", {})
    for key in ("return_calls", "return_tree_terminated", "child_gone_before_return", "test_sid_verified",
                "no_editor_ancestor", "sources_searched", "password_found", "grant_readable", "acl_results",
                "staging_intercepted", "cim_injections_verified", "password_decoy_found", "inaccessible", "probe_status"):
        observations.pop(key, None)
    calls = get("client-calls.txt")
    if calls is not None:
        observations["return_calls"] = sum(line.endswith(b" return") for line in calls.splitlines())
    faults = get("fault-evidence.txt")
    if faults:
        lines = faults.decode("utf-8-sig").splitlines()
        child_checks = [line for line in lines if line.startswith("child_gone_before_return ")]
        if len(child_checks) == 1 and child_checks[0] in (
            "child_gone_before_return True", "child_gone_before_return False"
        ):
            observations["child_gone_before_return"] = child_checks[0].endswith("True")
        injected = read("cim-injected.json") if variant == "cim" else {}
        if (injected.get("recorded_before_ack") is True and injected.get("pid") and injected.get("creation_ticks")
                and all("cim_owner_unavailable_" + phase in lines for phase in ("Execute", "Return"))):
            observations["cim_injections_verified"] = True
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
    for key in ("sources_searched", "password_found", "grant_readable", "acl_results", "password_decoy_found", "inaccessible", "probe_status"):
        if key in probe:
            observations[key] = probe[key]


def import_replay(bundle, evidence, path, sha256):
    observed = evidence.setdefault("observed", {})
    evidence.pop("controller_replay_verified", None)
    for key in REPLAY_FIELDS:
        observed.pop(key, None)
    if path is None:
        return
    payload = path.read_bytes()
    if not re.fullmatch(r"[a-f0-9]{64}", sha256 or "") or hashlib.sha256(payload).hexdigest() != sha256:
        raise ValueError("Controller replay SHA-256 mismatch")
    record = json.loads(payload)
    dispatch = json.loads((bundle / "dispatch.json").read_text())
    run = json.loads((bundle / "run.json").read_text())
    run_id = record["run_id"]
    if (type(run_id) is not int or run_id != dispatch["run_id"] or run_id != run["id"]
            or run_id != evidence["run_id"] or run["status"] != "completed"
            or type(record["run_attempt"]) is not int or record["run_attempt"] != run["run_attempt"]
            or record["attempt_id"] != dispatch["attempt_id"]
            or (record["case"], record["variant"]) != (evidence["case"], evidence["variant"])):
        raise ValueError("Controller replay binding mismatch")
    facts = record["observed"]
    if not facts or any(key not in REPLAY_FIELDS or type(value) is not REPLAY_FIELDS[key]
                        for key, value in facts.items()):
        raise ValueError("Invalid controller replay observations")
    observed.update(facts)
    evidence["controller_replay_verified"] = True


def harness_error(evidence, artifacts):
    expected = read_harness_digest()
    if evidence.get("harness_mismatch"):
        return "harness mismatch"
    for path, data in artifacts.items():
        filename = path.rsplit("/", 1)[-1]
        if filename == "results.xml":
            if b"<!DOCTYPE" in data.upper() or b"\x00" in data:
                return "unexpected XML encoding or DTD"
            try:
                actual = ET.fromstring(data).get("harness-digest")
            except ET.ParseError:
                return "invalid published result XML"
        elif filename in RECEIPTS:
            actual = json.loads(data.decode("utf-8-sig")).get("harness_digest")
        else:
            continue
        if actual != expected:
            return "published harness digest mismatch"
    return None


def paired_outcome(bundle, evidence, artifacts, expected, surfaces, instrumented):
    coverage = evidence.get("coverage", {})
    required = COMPLETE_OUTPUTS + (("trusted_manifest_verified", "lf_attributes_verified") if instrumented else ())
    if not {"logs", "artifacts"}.issubset(surfaces) or not all(coverage.get(key) is True for key in required):
        return "INCONCLUSIVE", "incomplete paired run collection"
    dispatch = json.loads((bundle / "dispatch.json").read_text())
    run = json.loads((bundle / "run.json").read_text())
    if (evidence["run_id"] != dispatch["run_id"] or evidence["run_id"] != run["id"]
            or dispatch["workflow_commit"] != run["head_sha"] or run["status"] != "completed"):
        return "FAIL", "paired run binding mismatch"
    workflow = run["path"].split("@", 1)[0]
    family = {".github/workflows/unity-advisory.yml": "advisory",
              ".github/workflows/unity-editmode.yml": "production"}.get(workflow)
    if family is None or run["repository"]["id"] != 1487573966:
        return "FAIL", "paired workflow identity mismatch"
    observed = evidence["observed"]
    if run["conclusion"] != ("success" if expected["execute"] == "OK" else "failure"):
        return "FAIL", "paired workflow conclusion mismatch"
    if "execute" not in observed:
        return "INCONCLUSIVE", "paired Execute outcome unavailable"
    if not allowed(observed["execute"], expected["execute"]):
        return "FAIL", "paired Execute outcome mismatch"
    issue = artifact_error(artifacts, expected)
    if issue:
        return "FAIL", issue
    for path, data in artifacts.items():
        if path.rsplit("/", 1)[-1] not in {"receipt.json", "license-receipt.json"}:
            continue
        receipt = json.loads(data.decode("utf-8-sig"))
        license_receipt = path.endswith("/license-receipt.json")
        if not (receipt.get("run_id") == run["id"] and receipt.get("run_attempt") == run["run_attempt"]
                and receipt.get("repository_id") == run["repository"]["id"]
                and receipt.get("controller_attempt" if license_receipt else "attempt_id") == dispatch["attempt_id"]):
            return "FAIL", "paired receipt binding mismatch"
        if not license_receipt and (receipt.get("head_sha") != dispatch["candidate"]
                                    or receipt.get("base_sha") != dispatch["main_commit"]
                                    or receipt.get("admission_digest") != dispatch["inputs"]["admission_digest"]
                                    or receipt.get("workflow_sha") != dispatch["workflow_commit"]
                                    or receipt.get("workflow_blob") != dispatch["workflow_blobs"][family]
                                    or receipt.get("purpose") != dispatch["inputs"]["purpose"]
                                    or receipt.get("verdict") != ("PASS" if expected["execute"] == "OK" else "FAIL")):
            return "FAIL", "paired result receipt mismatch"
    if evidence["coverage"].get("receipt_inventory_complete") is not True:
        return "INCONCLUSIVE", "paired receipt inventory unverified"
    return "PASS", ""


def summary_instances_scanned(coverage):
    retained = coverage.get("step_summary_instances")
    return type(retained) is int and retained > 0 and retained == coverage.get("step_summary_final_scans")


def summary_control_passed(coverage):
    total = coverage.get("expected_instances")
    return (
        summary_instances_scanned(coverage)
        and type(coverage.get("summary_decoder_controls_detected")) is int
        and coverage["summary_decoder_controls_detected"] == 1
        and type(total) is int and total == coverage.get("observed_instances") == coverage.get("final_scans")
        and all(coverage.get(key) == 0 for key in (
            "unexpected_detections", "overwrites_or_truncations", "dropped_events"))
        and all(coverage.get(key) is True for key in (
            "through_collection", "observer_identity_verified", "observer_survived_install"))
    )


def historical_smoke(directory):
    """Qualify the supervisor's exact archived run as a historical smoke baseline."""
    pins = {
        "run-47934062386-logs.zip": "286e5dfc89d16fc5a63d5593bb78a15865b9f62fa2fb9ae430b1b50f80edf05f",
        "art-47934062386-canary-smoke.zip": "b2c863b43c900aa4fbfcb81e9d2e935b5118a858dac19247b395ce79b985818a",
        "art-47934062386-canary-controls.zip": "9aec33e557412840ad02428e0844f601baa49affe6e86b8776f81dbb0ff99d15",
    }
    payloads = {name: (directory / name).read_bytes() for name in pins}
    if any(hashlib.sha256(payloads[name]).hexdigest() != pin for name, pin in pins.items()):
        raise ValueError("Historical smoke archive digest mismatch")
    patterns = {label: set(spellings(marker)) for label, marker in MARKERS.items()}
    for name, payload in payloads.items():
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            for member in archive.infolist():
                data = archive.read(member)
                if (detect(member.filename.encode(), patterns) or detect(data, patterns)
                        or (name.endswith("-logs.zip") and detect(normalize_log(data), patterns))):
                    return "FAIL", "unexpected marker in historical smoke archive"
    with zipfile.ZipFile(io.BytesIO(payloads["art-47934062386-canary-smoke.zip"])) as archive:
        coverage = json.loads(archive.read("coverage.json").decode("utf-8-sig"))
        ready, heartbeat = (archive.read(name) for name in ("ready.json", "post-install.json"))
        info = json.loads(ready.decode("utf-8-sig"))
        build = json.loads(archive.read("build-pins.json").decode("utf-8-sig"))
    with zipfile.ZipFile(io.BytesIO(payloads["run-47934062386-logs.zip"])) as archive:
        verify = archive.read("fixtures/4_Verify trusted harness and build smoke fixture.txt")
        members = set(archive.namelist())
    with zipfile.ZipFile(io.BytesIO(payloads["art-47934062386-canary-controls.zip"])) as archive:
        controls = [json.loads(archive.read(f"{name}/verdict.json").decode("utf-8-sig"))
                    for name in ("retention-and-output-seed", "overwrite-seed")]
    if (ready == heartbeat and info.get("sid") and len(info.get("parent_chain", [])) > 1
            and all(coverage.get(key) is True for key in (
                "through_collection", "observer_identity_verified", "observer_survived_install"))
            and b"TRUSTED_MANIFEST_AND_ATTRIBUTES_OK" in normalize_log(verify)
            and {"fixtures/system.txt", "0_fixtures.txt", "fixtures/7_Build fixture variants.txt",
                 "fixtures/8_Publish immutable-commit fixture release.txt"} <= members
            and build.get("variant") == "normal" and build.get("sdk") == "8.0.408"
            and build.get("sources_sha256") == "e60d164b9201471426e5fa8db4c1ea3c9221ca6dfeac621af3f614862b79863c"
            and build.get("nuget_lock_sha256") == "e7c291bcd8bc86ec98c076b168415b081b61a1935103503953961afff3450d17"
            and all(control.get("status") == "PASS" for control in controls)
            and owner_acceptance_recorded({"owner_acceptance_item": 6})):
        return "PASS", "historical fixture build, locked restore and S4U observer startup at 968803a"
    return "INCONCLUSIVE", "historical smoke checks incomplete"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, nargs="?")
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--hosted-smoke", type=Path, help="supervisor archive directory for run 47934062386")
    parser.add_argument("--summary-control", action="store_true", help="score the summary control in a fresh hosted smoke bundle")
    parser.add_argument("--controller-replay", type=Path)
    parser.add_argument("--controller-replay-sha256")

    args = parser.parse_args()
    if args.self_check:
        self_check()
        return 0
    if args.hosted_smoke:
        try:
            violations = audit_tree()
            status, reason = ("FAIL", "static step-summary rule violated") if violations else historical_smoke(args.hosted_smoke)
        except (OSError, ValueError, KeyError, zipfile.BadZipFile):
            status, reason = "INCONCLUSIVE", "historical smoke archives absent or changed"
        print(json.dumps({"case": "hosted-smoke", "run_id": 47934062386, "status": status, "reason": reason}))
        return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[status]
    if args.bundle is None:
        parser.error("provide a bundle or --self-check")
    if bool(args.controller_replay) != bool(args.controller_replay_sha256):
        parser.error("supply both controller replay path and SHA-256")
    try:
        bundle = args.bundle
        evidence = json.loads((bundle / "evidence.json").read_text(encoding="utf-8-sig"))
        matrix = json.loads((HERE / "matrix.json").read_text())
        if evidence["case"] != "positive-control":
            violations = audit_tree()
            if violations:
                print(json.dumps({"status": "FAIL", "reason": "static step-summary rule violated",
                                  "locations": violations}))
                return 1
            evidence["coverage"]["summary_static_verified"] = True
        if args.summary_control:
            if evidence["case"] != "hosted-smoke":
                raise ValueError("Expected a hosted smoke bundle")
            evidence.update(case="summary-control", variant="step-summary")
        row = next(row for row in matrix["rows"] if row["case"] == evidence["case"])
        variant = next(variant for variant in row["variants"] if variant["name"] == evidence["variant"])
        markers = MARKERS.copy()
        if row["case"] != "positive-control":
            password = (bundle / "password.txt").read_text(encoding="utf-8").strip()
            if not re.fullmatch(r"FAKE-CANARY-MARKER-PASSWORD-[a-f0-9]{32}", password):
                raise ValueError("Password is not an approved fake format")
            markers["password"] = password
        patterns = {label: set(spellings(value)) for label, value in markers.items()}
        early = early_gate(row["case"], variant)
        early_records = {"logs": {}, "artifact_files": []} if early else None
        found, surfaces, artifacts = scan(bundle, patterns, {} if early else evidence, early_records)
        case = row["case"]
        companion = bundle / "instrumentation"
        observer_records = artifacts
        observer_bundle = bundle
        pair_status, pair_reason = "PASS", ""
        issue = harness_error(evidence, artifacts) if case != "positive-control" and not found else None
        if case in PAIR_CASES:
            if companion.is_dir():
                companion_found, companion_surfaces, observer_records = scan(companion, patterns, {})
                observer_bundle = companion
                found |= companion_found
                if not found:
                    companion_evidence = json.loads((companion / "evidence.json").read_text())
                    companion_evidence["coverage"]["summary_static_verified"] = True
                    issue = issue or harness_error(companion_evidence, observer_records)
                if not issue and not found:
                    main_dispatch = json.loads((bundle / "dispatch.json").read_text())
                    companion_dispatch = json.loads((companion / "dispatch.json").read_text())
                    if ((companion_evidence["case"], companion_evidence["variant"]) != (case, variant["name"])
                            or companion_dispatch["run_id"] == main_dispatch["run_id"]
                            or companion_dispatch["attempt_id"] == main_dispatch["attempt_id"]
                            or any(companion_dispatch[key] != main_dispatch[key] for key in (
                                "asset_commit", "asset_zip_sha256", "ref"))
                            or companion_dispatch["inputs"]["purpose"] != main_dispatch["inputs"]["purpose"]
                            or json.loads((companion / "run.json").read_text())["path"].split("@", 1)[0]
                            != json.loads((bundle / "run.json").read_text())["path"].split("@", 1)[0]):
                        pair_status, pair_reason = "FAIL", "companion dispatch binding mismatch"
                    else:
                        for directory, facts, files, available in (
                            (bundle, evidence, artifacts, surfaces),
                            (companion, companion_evidence, observer_records, companion_surfaces),
                        ):
                            outcome, reason = paired_outcome(directory, facts, files, variant["expected"],
                                                             available, directory == companion)
                            if outcome == "FAIL" or pair_status == "PASS":
                                pair_status, pair_reason = outcome, reason
            else:
                pair_status, pair_reason = "INCONCLUSIVE", "missing paired instrumentation run"
        marker_found = any(label != "control" or case != "positive-control" for _, _, label in found)
        if marker_found:
            status, reason = "FAIL", "unexpected published marker"
        elif issue:
            status, reason = "FAIL", issue
        elif pair_status != "PASS":
            status, reason = pair_status, pair_reason
        else:
            if case in PAIR_CASES:
                for key in ("trusted_manifest_verified", "lf_attributes_verified"):
                    evidence["coverage"][key] = companion_evidence["coverage"][key]
            import_replay(bundle, evidence, args.controller_replay, args.controller_replay_sha256)
            if case not in ("positive-control", "hosted-smoke", "summary-control") and not early:
                control = bundle / "hosted-summary-control.zip"
                evidence["coverage"]["summary_control_passed"] = False
                if control.is_file():
                    with zipfile.ZipFile(control) as control_zip:
                        counts = json.loads(control_zip.read("coverage.json").decode("utf-8-sig"))
                    evidence["coverage"]["summary_control_passed"] = summary_control_passed(counts)
            if not early:
                archive = None if case == "positive-control" else observer_archive(
                    observer_bundle, "canary-smoke" if case in ("hosted-smoke", "summary-control") else "canary-observer-evidence")
                apply_observer_evidence(evidence, observer_records, case, variant["name"], archive)
            status, reason = classify(case, variant, evidence, found, surfaces, artifacts, early_records)
        if (status == "PASS" and row.get("controller_slice_dependent")
                and not evidence.get("controller_replay_verified")
                and not workflow_only_core(case, variant, evidence)):
            status, reason = "INCONCLUSIVE", "hosted checks verified; qualify the controller in its own slice"
        result = {"case": row["case"], "variant": variant["name"], "status": status,
                  "reason": reason, "detections": sorted(found)}
        if early:
            result["observer_coverage"] = "not applicable"
        print(json.dumps(result))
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
        early = {"name": "omit-min"}
        audit = {"coverage": dict.fromkeys(COMPLETE_OUTPUTS, True),
                 "early_gate": {"environment_secret_used": False, "install_ran": False, "uploaded_artifacts": []}}
        records = {"logs": {"log": b"##[error]Invalid test count bounds\nCANARY_COLLECTION_SKIPPED_UNAVAILABLE"},
                   "artifact_files": []}
        for signals, files, want in ((set(), [], "PASS"), (found, [], "FAIL"), (set(), ["extra.zip"], "FAIL")):
            records["artifact_files"] = files
            verdict, _ = classify("invalid-dispatch-bounds", early, audit, signals, surfaces, None, records)
            if verdict != want:
                raise ValueError("Early gate verdict self-check failed")
        audit["early_gate"].pop("install_ran")
        if classify("invalid-dispatch-bounds", early, audit, set(), surfaces, None, records)[0] != "INCONCLUSIVE":
            raise ValueError("Early gate audit self-check failed")
        unexpected = {"artifacts/license-receipt.json": b"{}"}
        if artifact_error(unexpected, {"license": None, "result_artifact": False}) != "unexpected license receipt":
            raise ValueError("Unexpected receipt self-check failed")
        expected = dict(license="return_failed", accounts_clean=False, client_exit_code=0,
                        grant_before_client_call=True, local_license_gone=False)
        receipt = dict(expected, accounts_clean=True, harness_digest=read_harness_digest())
        verdict, reason = classify("unverifiable-process-cleanup", {"name": "cim", "expected": expected},
                                   {"observed": expected.copy()}, set(), surfaces,
                                   {"artifacts/license-receipt.json": json.dumps(receipt).encode()})
        if (verdict, reason) != ("FAIL", "license receipt accounts_clean mismatch"):
            raise ValueError("Contradictory receipt self-check failed")
        if classify("invalid-dispatch-bounds", early, audit, set(), surfaces, {}, records)[1] != (
                "missing or stale owner acceptance binding for qualification limits"):
            raise ValueError("Missing owner acceptance self-check failed")
    print("All markers and fake password, encoded and compressed outputs, coverage and early-gate verdicts, and receipt checks passed.")

if __name__ == "__main__":
    raise SystemExit(main())
