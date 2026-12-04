"""Column classification from header plus sampled values."""

from pii_scan.detectors import ScanConfig
from pii_scan.scanner import classify_column, scan_paths

CFG = ScanConfig(include_test_values=True)
EMAILS = ["a.okafor@example.com", "l.brennan@example.com", "p.varga@example.com", "m.novak@example.com"]


def test_header_and_values_agree():
    det, share, n, basis = classify_column(EMAILS, "Customer Email", CFG)
    assert (det, share, n, basis) == ("email", 1.0, 4, "header+values")


def test_values_alone_classify_strong_types():
    det, share, _, basis = classify_column(EMAILS, "col7", CFG)
    assert det == "email" and basis == "values"


def test_values_alone_never_classify_context_types():
    # names and dates need a header: a column of words or dates is not PII on shape alone
    assert classify_column(["Amara", "Lucas", "Priya", "Mateo"], "col3", CFG)[0] is None
    assert classify_column(["1984-03-02", "1990-11-30", "1975-06-14"], "when", CFG)[0] is None
    assert classify_column(["Amara", "Lucas", "Priya", "Mateo"], "first_name", CFG)[0] == "name"
    assert classify_column(["1984-03-02", "1990-11-30", "1975-06-14"], "DOB", CFG)[0] == "dob"


def test_header_without_valid_values_is_not_classified():
    det, _, _, basis = classify_column(["n/a", "pending", "unknown"], "ssn", CFG)
    assert det is None and "did not validate" in basis


def test_share_threshold_for_values_only():
    mixed = EMAILS[:3] + ["none", "tbd"]  # 60% valid: below the 0.8 bar for values-only
    assert classify_column(mixed, "contact", CFG)[0] is None


def test_negative_header_blocks_classification():
    pans = ["4242424242424242", "5555555555554444", "378282246310005"]
    assert classify_column(pans, "order_number", CFG)[0] is None
    assert classify_column(pans, "card_number", CFG)[0] == "card"


def test_tax_id_header_picks_the_type_that_validates():
    itins = ["912-70-1234", "934-81-5550", "955-94-1200"]
    assert classify_column(itins, "tax_id", CFG)[0] == "itin"


def test_corpus_columns_match_labels(corpus, labels):
    res = scan_paths([corpus / "corpus"], CFG)
    pred = {(c.file, c.sheet, c.column): c.detector for c in res.columns}
    total = right = 0
    for file, d in labels["files"].items():
        for col in d["columns"]:
            total += 1
            right += pred.get((file, col["sheet"], col["column"])) == col["expected"]
    assert total > 40
    assert right / total >= 0.95
