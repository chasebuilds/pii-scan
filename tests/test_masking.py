"""Masking never leaks the full value, in any output format."""

import json

import pytest

from pii_scan import reports
from pii_scan.detectors import ScanConfig
from pii_scan.masking import mask
from pii_scan.scanner import scan_paths

SAMPLES = {
    "card": ["4242 4242 4242 4242", "378282246310005"],
    "ssn": ["987-65-4320", "987654325"],
    "itin": ["912-70-1234"],
    "aba_routing": ["011000015"],
    "bank_account": ["4839201745", "482913"],
    "iban": ["GB82 WEST 1234 5698 7654 32"],
    "email": ["m.okafor7@example.com", "ab@example.com"],
    "phone": ["(212) 555-0142", "+44 20 7946 0123"],
    "ipv4": ["203.0.113.45"],
    "ipv6": ["2001:db8:85a3::8a2e:370"],
    "dob": ["1984-03-02", "March 2, 1984"],
    "passport": ["512345678", "K12345678"],
    "drivers_license": ["D12345678"],
    "address": ["742 Maple Street, Apt 3, Fairhaven, OH 43001"],
    "name": ["Amara Okafor", "Lucas"],
    "medical_id": ["MRN-4897602", "HPX-482913201"],
}


@pytest.mark.parametrize("det,value", [(d, v) for d, vs in SAMPLES.items() for v in vs])
def test_mask_hides_value(det, value):
    m = mask(det, value)
    assert value not in m
    assert value.replace(" ", "") not in m.replace(" ", "")
    assert len(m) > 0


def test_mask_shapes():
    assert mask("card", "4242 4242 4242 4242").endswith("4242")
    assert mask("ssn", "987-65-4320") == "***-**-4320"
    assert mask("email", "m.okafor7@example.com") == "m***7@e***.com"
    assert mask("name", "Amara Okafor") == "A. O."
    assert mask("iban", "GB82WEST12345698765432").startswith("GB**")


@pytest.fixture(scope="module")
def scanned(corpus):
    return scan_paths([corpus / "corpus"], ScanConfig(include_test_values=True))


def _leaks(text: str, findings) -> list[str]:
    # Short values (single first names, 2-digit tails) can occur by coincidence; check everything 6+ chars.
    return sorted({f.value for f in findings if len(f.value.strip()) >= 6 and f.value.strip() in text})


@pytest.mark.parametrize("fmt", ["text", "json", "sarif", "html", "csv"])
def test_reports_never_contain_raw_values(scanned, fmt):
    assert len(scanned.findings) > 100
    out = {"text": lambda r: reports.text(r), "json": reports.to_json, "sarif": reports.to_sarif,
           "html": reports.to_html, "csv": reports.to_inventory_csv}[fmt](scanned)
    assert _leaks(out, scanned.findings) == []


def test_reveal_text_does_show_values(scanned):
    out = reports.text(scanned, reveal=True)
    assert _leaks(out, scanned.findings)


def test_finding_repr_and_dict_hide_value(scanned):
    f = next(x for x in scanned.findings if len(x.value) >= 6)
    assert f.value not in repr(f)
    assert "value" not in f.to_dict()
    assert json.dumps(f.to_dict()).find(f.value) == -1
