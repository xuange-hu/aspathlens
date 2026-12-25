"""aspathlens tests: private ASN, prepends, prefix limits, exit gate."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aspathlens import audit_file, audit_text, passes, render_json, render_text  # noqa: E402

CLEAN = "route 10.0.0.0/8 15169 permit rov=yes max-prefix=100\n"


def test_clean_route():
    report = audit_text(CLEAN)
    assert not report.findings
    assert report.routes == 1


def test_private_asn(tmp_path):
    path = tmp_path / "p.conf"
    path.write_text("route 10.0.0.0/8 64512 65000 permit rov=yes max-prefix=10\n", encoding="utf-8")
    report = audit_file(str(path))
    assert "AP001" in {f.rule for f in report.findings}


def test_prepend_abuse():
    path = "65000 " * 7
    report = audit_text(f"route 10.0.0.0/8 {path}permit rov=yes max-prefix=10\n")
    assert "AP002" in {f.rule for f in report.findings}


def test_over_specific_prefix():
    report = audit_text("route 192.0.2.0/25 65000 permit rov=yes max-prefix=10\n")
    assert "AP003" in {f.rule for f in report.findings}


def test_missing_max_prefix():
    report = audit_text("route 10.0.0.0/8 65000 permit rov=yes\n")
    assert "AP004" in {f.rule for f in report.findings}


def test_missing_rov():
    report = audit_text("route 10.0.0.0/8 65000 permit max-prefix=10\n")
    assert "AP005" in {f.rule for f in report.findings}


def test_invalid_prefix_goes_to_errors():
    report = audit_text("route 999.0.0.0/8 65000 permit rov=yes max-prefix=10\n")
    assert report.errors


def test_text_json_and_gate():
    report = audit_text("route 10.0.0.0/8 64512 permit rov=no\n")
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "high")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("aspathlens.__main__")
    assert cli.main(['--policy', str(tmp_path / "missing-input")]) == 2
