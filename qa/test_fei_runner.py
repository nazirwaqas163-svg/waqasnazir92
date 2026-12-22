from __future__ import annotations

import xml.etree.ElementTree as ET

from qa.fei_runner import (
    load_manifest,
    overall_status,
    summarise_group,
    _test_file,
)


def _case(name: str, *, file: str = "test_example.py", outcome: str = "pass") -> ET.Element:
    case = ET.Element("testcase", {"name": name, "file": file, "classname": file.removesuffix(".py")})
    if outcome == "fail":
        ET.SubElement(case, "failure", {"message": "expected test failure"})
    elif outcome == "error":
        ET.SubElement(case, "error", {"message": "test error"})
    elif outcome == "skip":
        ET.SubElement(case, "skipped", {"message": "not run"})
    return case


def test_manifest_has_unique_feature_group_ids() -> None:
    manifest = load_manifest()
    ids = [group["id"] for group in manifest["feature_groups"]]
    assert len(ids) == len(set(ids))
    assert "api_auth_tenant_boundaries" in ids


def test_junit_module_name_is_used_when_file_attribute_is_missing() -> None:
    case = ET.Element("testcase", {"name": "test_one", "classname": "qa.test_example"})
    assert _test_file(case) == "test_example.py"


def test_group_reports_only_its_mapped_test_files() -> None:
    cases = [
        {
            "name": "test_one",
            "file": "test_example.py",
            "status": "PASS",
        },
        {
            "name": "unrelated",
            "file": "test_other.py",
            "status": "FAIL",
        },
    ]
    result = summarise_group(cases, ["test_example.py"])
    assert result["status"] == "PASS"
    assert result["tests_found"] == 1


def test_group_marks_failure_and_skip_correctly() -> None:
    failed = summarise_group([{"file": "test_example.py", "status": "FAIL"}], ["test_example.py"])
    skipped = summarise_group([{"file": "test_example.py", "status": "PARTIAL"}], ["test_example.py"])
    assert failed["status"] == "FAIL"
    assert skipped["status"] == "PARTIAL"


def test_group_without_mapped_tests_is_not_tested() -> None:
    result = summarise_group([], [])
    assert result["status"] == "NOT TESTED"


def test_overall_never_reports_pass_with_untested_features() -> None:
    groups = [
        {"result": {"status": "PASS"}},
        {"result": {"status": "NOT TESTED"}},
    ]
    assert overall_status(0, groups) == "PARTIAL"


def test_overall_fails_when_pytest_fails() -> None:
    groups = [{"result": {"status": "PASS"}}]
    assert overall_status(1, groups) == "FAIL"
