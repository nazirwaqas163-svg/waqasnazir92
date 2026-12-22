"""Forensa Engineering Intelligence: offline test runner and evidence report.

This first version runs the existing pytest suite. It does not call the live
Forensa API, access production credentials, modify application source, merge,
or deploy. Feature-group PASS applies only to the tests listed in the manifest.
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = Path(__file__).with_name("fei_manifest.json")


def load_manifest(path: Path = MANIFEST_PATH) -> dict[str, Any]:
    """Load and minimally validate the feature-to-test mapping."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("Unsupported FEI manifest schema_version")
    groups = data.get("feature_groups")
    if not isinstance(groups, list) or not groups:
        raise ValueError("FEI manifest must contain feature_groups")

    seen: set[str] = set()
    for group in groups:
        group_id = group.get("id")
        if not isinstance(group_id, str) or not group_id.strip():
            raise ValueError("Every feature group needs a non-empty id")
        if group_id in seen:
            raise ValueError(f"Duplicate feature group id: {group_id}")
        seen.add(group_id)
        files = group.get("test_files", [])
        if not isinstance(files, list) or any(not isinstance(item, str) for item in files):
            raise ValueError(f"test_files must be a list of strings for {group_id}")
    return data


def _test_file(testcase: ET.Element) -> str:
    """Return the test module file from JUnit XML across pytest versions."""
    file_attr = testcase.attrib.get("file")
    if file_attr:
        return Path(file_attr).name

    class_name = testcase.attrib.get("classname", "")
    module = class_name.rsplit(".", 1)[-1] if class_name else ""
    if module.endswith(".py"):
        return Path(module).name
    return f"{module}.py" if module else ""


def parse_junit(path: Path) -> list[dict[str, Any]]:
    """Read pytest JUnit XML into a small, stable internal representation."""
    if not path.exists():
        return []
    root = ET.parse(path).getroot()
    results: list[dict[str, Any]] = []

    for case in root.iter("testcase"):
        failed = case.find("failure") is not None
        errored = case.find("error") is not None
        skipped = case.find("skipped") is not None
        results.append(
            {
                "name": case.attrib.get("name", "unnamed test"),
                "classname": case.attrib.get("classname", ""),
                "file": _test_file(case),
                "status": "FAIL" if failed or errored else ("PARTIAL" if skipped else "PASS"),
            }
        )
    return results


def summarise_group(
    cases: list[dict[str, Any]], test_files: list[str]
) -> dict[str, Any]:
    """Classify only the tests explicitly mapped to a feature group."""
    wanted = {Path(name).name for name in test_files}
    matching = [case for case in cases if case.get("file") in wanted]
    passed = sum(case["status"] == "PASS" for case in matching)
    failed = sum(case["status"] == "FAIL" for case in matching)
    skipped = sum(case["status"] == "PARTIAL" for case in matching)

    if not matching:
        status = "NOT TESTED"
    elif failed:
        status = "FAIL"
    elif skipped:
        status = "PARTIAL"
    else:
        status = "PASS"

    return {
        "status": status,
        "tests_found": len(matching),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "test_cases": matching,
    }


def overall_status(pytest_exit_code: int, group_results: list[dict[str, Any]]) -> str:
    """Never report a complete PASS while any feature group remains untested."""
    if pytest_exit_code != 0:
        return "FAIL"
    statuses = [group["result"]["status"] for group in group_results]
    if "FAIL" in statuses:
        return "FAIL"
    if any(status in {"PARTIAL", "NOT TESTED"} for status in statuses):
        return "PARTIAL"
    return "PASS"


def _git_value(root: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def build_report(
    manifest: dict[str, Any],
    cases: list[dict[str, Any]],
    *,
    pytest_exit_code: int,
    metadata: dict[str, Any],
    runner_error: str | None = None,
) -> dict[str, Any]:
    group_results = []
    for group in manifest["feature_groups"]:
        result = summarise_group(cases, group.get("test_files", []))
        group_results.append(
            {
                "id": group["id"],
                "name": group["name"],
                "evidence_type": group.get("evidence_type", "unspecified"),
                "coverage_limit": group.get("coverage_limit", ""),
                "result": result,
            }
        )

    counts = {
        "tests_found": len(cases),
        "passed": sum(case["status"] == "PASS" for case in cases),
        "failed": sum(case["status"] == "FAIL" for case in cases),
        "skipped": sum(case["status"] == "PARTIAL" for case in cases),
        "feature_groups_pass": sum(g["result"]["status"] == "PASS" for g in group_results),
        "feature_groups_fail": sum(g["result"]["status"] == "FAIL" for g in group_results),
        "feature_groups_partial": sum(g["result"]["status"] == "PARTIAL" for g in group_results),
        "feature_groups_not_tested": sum(g["result"]["status"] == "NOT TESTED" for g in group_results),
    }
    status = "BLOCKED" if runner_error else overall_status(pytest_exit_code, group_results)

    return {
        "report_schema_version": 1,
        "product": "Forensa",
        "component": "Forensa Engineering Intelligence",
        "status": status,
        "metadata": metadata,
        "pytest": {
            "exit_code": pytest_exit_code,
            "command": "python -m pytest -q",
            "runner_error": runner_error,
        },
        "counts": counts,
        "feature_groups": group_results,
        "safety": {
            "live_api_called": False,
            "production_credentials_used": False,
            "application_source_modified": False,
            "merge_or_deploy_performed": False,
            "note": "This run is an offline automated test run. Staging and production behaviour are not certified by it.",
        },
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render a short, plain-English report suitable for a reviewer."""
    meta = report["metadata"]
    counts = report["counts"]
    lines = [
        "# Forensa Engineering Intelligence report",
        "",
        f"**Overall result: {report['status']}**",
        "",
        f"- Source commit: `{meta.get('commit_sha') or 'unknown'}`",
        f"- Branch: `{meta.get('branch') or 'unknown'}`",
        f"- Run time (UTC): {meta['started_at_utc']}",
        f"- Python: {meta['python_version']}",
        f"- Tests: {counts['passed']} passed, {counts['failed']} failed, {counts['skipped']} skipped",
        f"- Feature groups: {counts['feature_groups_pass']} PASS, {counts['feature_groups_fail']} FAIL, "
        f"{counts['feature_groups_partial']} PARTIAL, {counts['feature_groups_not_tested']} NOT TESTED",
        "",
        "## Feature results",
        "",
        "| Feature area | Result | Tests found | Evidence type |",
        "|---|---:|---:|---|",
    ]
    for group in report["feature_groups"]:
        result = group["result"]
        lines.append(
            f"| {group['name']} | {result['status']} | {result['tests_found']} | {group['evidence_type']} |"
        )
    lines.extend(
        [
            "",
            "## Important limits",
            "",
            "- PASS applies only to the tests listed for that feature area; it does not certify untested behaviour.",
            "- Mocked tests do not prove that live API routes or Supabase workflows work.",
            "- NOT TESTED means FEI found no mapped automated test for that feature area.",
            "- This run did not call the live API or use production credentials.",
            "",
            "## Safety",
            "",
            "- Application source was not modified.",
            "- No merge or deployment was performed.",
            "",
        ]
    )
    if report["pytest"].get("runner_error"):
        lines.extend(["## Runner error", "", report["pytest"]["runner_error"], ""])
    return "\n".join(lines)


def run_validation(root: Path = ROOT, output_dir: Path | None = None) -> tuple[dict[str, Any], int]:
    output_dir = output_dir or (root / "artifacts" / "fei")
    output_dir.mkdir(parents=True, exist_ok=True)
    junit_path = output_dir / "junit.xml"
    json_path = output_dir / "report.json"
    markdown_path = output_dir / "report.md"

    manifest = load_manifest()
    metadata = {
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "commit_sha": _git_value(root, "rev-parse", "HEAD"),
        "branch": _git_value(root, "branch", "--show-current"),
        "working_tree_before_run": "clean" if _git_value(root, "status", "--porcelain") == "" else "modified_or_unknown",
        "python_version": platform.python_version(),
        "platform": platform.platform(),
    }

    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "--junitxml",
        str(junit_path),
    ]
    runner_error = None
    try:
        completed = subprocess.run(
            command,
            cwd=root,
            text=True,
            capture_output=True,
            timeout=900,
            check=False,
        )
        exit_code = completed.returncode
        # Keep console output available to the CI log without copying arbitrary
        # test output into the report artifact.
        if completed.stdout:
            print(completed.stdout, end="")
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, end="")
    except subprocess.TimeoutExpired:
        exit_code = 124
        runner_error = "The pytest run exceeded the 15-minute safety limit."
    except OSError as exc:
        exit_code = 127
        runner_error = f"Could not start pytest: {type(exc).__name__}"

    cases = parse_junit(junit_path)
    report = build_report(
        manifest,
        cases,
        pytest_exit_code=exit_code,
        metadata=metadata,
        runner_error=runner_error,
    )
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    markdown_path.write_text(render_markdown(report), encoding="utf-8")

    print(f"FEI_RESULT={report['status']}")
    print(f"FEI_REPORT={markdown_path.relative_to(root) if markdown_path.is_relative_to(root) else markdown_path}")
    print(
        "FEI_COUNTS="
        f"passed:{report['counts']['passed']},"
        f"failed:{report['counts']['failed']},"
        f"skipped:{report['counts']['skipped']},"
        f"not_tested_groups:{report['counts']['feature_groups_not_tested']}"
    )
    return report, exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts" / "fei",
        help="Directory for the JUnit, JSON, and Markdown reports.",
    )
    args = parser.parse_args(argv)
    _, exit_code = run_validation(ROOT, args.output_dir)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
