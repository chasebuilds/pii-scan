"""SARIF shape, JSON and inventory content, HTML structure, determinism."""

import csv
import io
import json

import pytest

from pii_scan import reports
from pii_scan.detectors import DETECTORS, ScanConfig
from pii_scan.generate import generate
from pii_scan.scanner import scan_paths

CFG = ScanConfig(include_test_values=True)


@pytest.fixture(scope="module")
def result(corpus):
    return scan_paths([corpus / "corpus"], CFG)


def test_sarif_shape(result):
    doc = json.loads(reports.to_sarif(result))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "pii-scan" and driver["informationUri"].startswith("https://")
    ids = [r["id"] for r in driver["rules"]]
    assert ids == [d.id for d in DETECTORS] and len(set(ids)) == len(ids)
    for r in driver["rules"]:
        assert r["defaultConfiguration"]["level"] in ("error", "warning", "note")
        assert r["shortDescription"]["text"]
    assert len(run["results"]) == len(result.findings)
    for res in run["results"]:
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        assert res["message"]["text"]
        loc = res["locations"][0]["physicalLocation"]
        uri = loc["artifactLocation"]["uri"]
        assert "\\" not in uri and not uri.startswith("/") and ":" not in uri
        if "region" in loc:
            assert isinstance(loc["region"]["startLine"], int) and loc["region"]["startLine"] >= 1
        assert res["partialFingerprints"]["piiScan/v1"]


def test_json_report(result):
    doc = json.loads(reports.to_json(result))
    assert doc["summary"]["findings"] == len(result.findings)
    assert {"detector", "masked", "confidence", "file", "fingerprint"} <= set(doc["findings"][0])
    assert all("value" not in f for f in doc["findings"])
    assert doc["columns"] and {"column", "detector", "share", "basis"} <= set(doc["columns"][0])


def test_inventory_csv(result):
    rows = list(csv.reader(io.StringIO(reports.to_inventory_csv(result))))
    assert rows[0] == reports.INVENTORY_HEADER
    by = {(r[0], r[1]): r for r in rows[1:]}
    ssn = by[("hr/hr_roster_1.xlsx", "ssn")]
    assert int(ssn[3]) > 5 and "Staff!ssn" in ssn[6]
    assert by[("templates/form_template.txt", "none")][3] == "0"


def test_html_is_self_contained(result):
    page = reports.to_html(result)
    assert page.startswith("<!doctype html>")
    for marker in ("backdrop-filter", 'class="dock glass"', "<svg", 'id="data"', "prefers-color-scheme"):
        assert marker in page
    assert "http://" not in page.replace("http://www.w3.org", "")
    assert "<script src" not in page and "<link" not in page
    data = page.split('id="data">', 1)[1].split("</script>", 1)[0]
    parsed = json.loads(data.replace("<\\/", "</"))
    assert len(parsed["findings"]) == len(result.findings)


def test_html_escapes_hostile_file_names(tmp_path):
    p = tmp_path / "x</script><b>.txt"
    try:
        p.write_text("SSN: 987-65-4320\n", encoding="utf-8")
    except OSError:
        pytest.skip("file system does not allow this name")
    page = reports.to_html(scan_paths([tmp_path], CFG))
    assert "x</script>" not in page


def test_scans_are_deterministic(corpus):
    a = scan_paths([corpus / "corpus"], CFG)
    b = scan_paths([corpus / "corpus"], CFG)
    for fn in (reports.to_json, reports.to_sarif, reports.to_html, reports.to_inventory_csv, reports.text):
        assert fn(a) == fn(b)


def test_generator_is_deterministic(tmp_path):
    generate(tmp_path / "a", seed=3, sets=1)
    generate(tmp_path / "b", seed=3, sets=1)
    files_a = sorted(p.relative_to(tmp_path / "a").as_posix() for p in (tmp_path / "a").rglob("*") if p.is_file())
    files_b = sorted(p.relative_to(tmp_path / "b").as_posix() for p in (tmp_path / "b").rglob("*") if p.is_file())
    assert files_a == files_b
    for rel in files_a:
        assert (tmp_path / "a" / rel).read_bytes() == (tmp_path / "b" / rel).read_bytes(), rel


def test_rules_table_has_citations_where_standards_exist():
    rows = {r["id"]: r for r in reports.rules_table()}
    for det in ("card", "ssn", "itin", "aba_routing", "iban", "phone"):
        assert rows[det]["citation"]
    assert rows["name"]["needs_context"] and "Never general" in rows["name"]["note"]
