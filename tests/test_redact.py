"""Redaction round trip: no detector fires on the redacted copy."""

import json

import pytest

from pii_scan.detectors import ScanConfig
from pii_scan.readers import read_xlsx
from pii_scan.redact import redact_file
from pii_scan.scanner import scan_paths

CFG = ScanConfig(include_test_values=True)
REDACTABLE = ["crm/crm_export_1.csv", "crm/customers_1.xlsx", "hr/hr_roster_1.xlsx", "hr/hr_notes_1.txt",
              "support/support_1.log", "finance/invoices_1.json", "web/events_1.jsonl", "clinic/intake_notes_1.txt"]


@pytest.mark.parametrize("rel", REDACTABLE)
def test_round_trip_leaves_nothing(corpus, tmp_path, rel):
    src = corpus / "corpus" / rel
    before = scan_paths([src], CFG).findings
    assert before, "fixture file should contain PII"
    dst = tmp_path / src.name
    n = redact_file(src, dst, CFG)
    assert n == len(before)
    assert scan_paths([dst], CFG).findings == []
    assert src.read_bytes() != dst.read_bytes()


def test_tokens_replace_values(tmp_path):
    src = tmp_path / "note.txt"
    src.write_text("Patient: Amara Okafor\nSSN: 987-65-4320\nCard 4242 4242 4242 4242\n", encoding="utf-8")
    dst = tmp_path / "out" / "note.txt"
    redact_file(src, dst, CFG)
    assert dst.read_text(encoding="utf-8") == "Patient: [NAME]\nSSN: [SSN]\nCard [CARD]\n"


def test_csv_structure_kept(tmp_path):
    src = tmp_path / "c.csv"
    src.write_text("first_name,email,city\nAmara,a.okafor@example.com,Fairhaven\n", encoding="utf-8")
    dst = tmp_path / "r.csv"
    redact_file(src, dst, CFG)
    assert dst.read_text(encoding="utf-8") == "first_name,email,city\n[NAME],[EMAIL],Fairhaven\n"


def test_json_numbers_become_tokens(tmp_path):
    src = tmp_path / "p.json"
    src.write_text('{"card_number": 4242424242424242, "qty": 3}', encoding="utf-8")
    dst = tmp_path / "r.json"
    redact_file(src, dst, CFG)
    assert json.loads(dst.read_text(encoding="utf-8")) == {"card_number": "[CARD]", "qty": 3}


def test_xlsx_keeps_row_positions(tmp_path):
    from pii_scan.readers import write_xlsx
    src = tmp_path / "s.xlsx"
    src.write_bytes(write_xlsx({"S": [["full_name", "note"], ["Amara Okafor", "keep"], [], ["Lucas Brennan", "x"]]}))
    dst = tmp_path / "r.xlsx"
    redact_file(src, dst, CFG)
    rows = read_xlsx(dst.read_bytes())["S"]
    assert rows == [(1, ["full_name", "note"]), (2, ["[NAME]", "keep"]), (4, ["[NAME]", "x"])]


def test_unsupported_type_raises(tmp_path):
    src = tmp_path / "a.docx"
    src.write_bytes(b"PK")
    with pytest.raises(ValueError):
        redact_file(src, tmp_path / "b.docx", CFG)
