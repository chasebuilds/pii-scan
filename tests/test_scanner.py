"""Walking, ignore globs, inline suppression, baselines and the labeled corpus."""

import json

from pii_scan.detectors import ScanConfig
from pii_scan.scanner import baseline_json, iter_files, load_baseline, scan_paths

CFG = ScanConfig(include_test_values=True)


def _tree(tmp_path):
    (tmp_path / "sub" / "deep").mkdir(parents=True)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "a.txt").write_text("SSN: 987-65-4320\n", encoding="utf-8")
    (tmp_path / "sub" / "b.csv").write_text("email\na.okafor@example.com\n", encoding="utf-8")
    (tmp_path / "sub" / "deep" / "c.log").write_text("client_ip=203.0.113.9\n", encoding="utf-8")
    (tmp_path / "node_modules" / "d.txt").write_text("SSN: 987-65-4322\n", encoding="utf-8")
    (tmp_path / "image.png").write_bytes(b"\x89PNG")
    return tmp_path


def test_walk_uses_forward_slashes_and_default_excludes(tmp_path):
    root = _tree(tmp_path)
    names = [d for _, d in iter_files([root])]
    assert names == ["a.txt", "sub/b.csv", "sub/deep/c.log"]
    assert all("\\" not in n for n in names)


def test_exclude_globs(tmp_path):
    root = _tree(tmp_path)
    assert [d for _, d in iter_files([root], ("*.log",))] == ["a.txt", "sub/b.csv"]
    assert [d for _, d in iter_files([root], ("sub",))] == ["a.txt"]
    assert [d for _, d in iter_files([root], ("sub/*.csv",))] == ["a.txt", "sub/deep/c.log"]


def test_single_file_argument(tmp_path):
    root = _tree(tmp_path)
    res = scan_paths([root / "a.txt"], CFG)
    assert [f.file for f in res.findings] == ["a.txt"]


def test_inline_suppression_text(tmp_path):
    p = tmp_path / "n.txt"
    p.write_text("SSN: 987-65-4320  # pii-scan: ignore\nSSN: 987-65-4322\n"
                 "Email a.okafor@example.com SSN 987-65-4323 pii-scan: ignore[email]\n", encoding="utf-8")
    res = scan_paths([p], CFG)
    assert sorted((f.line, f.detector) for f in res.findings) == [(2, "ssn"), (3, "ssn")]
    assert res.files[0].suppressed_inline == 2


def test_inline_suppression_table_row(tmp_path):
    p = tmp_path / "t.csv"
    p.write_text("email,note\na.okafor@example.com,pii-scan: ignore\nl.brennan@example.com,\n", encoding="utf-8")
    res = scan_paths([p], CFG)
    assert [f.line for f in res.findings] == [3]


def test_baseline_suppresses_known_findings(tmp_path):
    p = tmp_path / "n.txt"
    p.write_text("SSN: 987-65-4320\nEmail a.okafor@example.com\n", encoding="utf-8")
    first = scan_paths([tmp_path], CFG)
    assert len(first.findings) == 2
    bl = tmp_path / "baseline.json"
    bl.write_text(baseline_json(first), encoding="utf-8")
    assert "987-65-4320" not in bl.read_text(encoding="utf-8")  # baselines hold masked values only

    known = load_baseline(bl)
    again = scan_paths([tmp_path], CFG, baseline=known)
    assert again.findings == [] and again.baseline_suppressed == 2

    p.write_text("New line on top\nSSN: 987-65-4320\nEmail a.okafor@example.com\nSSN: 987-65-4326\n", encoding="utf-8")
    moved = scan_paths([tmp_path], CFG, baseline=known)
    assert [f.masked for f in moved.findings] == ["***-**-4326"]  # line shifts do not resurface old findings


def test_baseline_file_is_valid_json(tmp_path):
    (tmp_path / "n.txt").write_text("SSN: 987-65-4320\n", encoding="utf-8")
    data = json.loads(baseline_json(scan_paths([tmp_path], CFG)))
    assert data["tool"] == "pii-scan" and len(data["findings"]) == 1
    assert set(data["findings"][0]) == {"fingerprint", "detector", "file", "masked"}


def test_min_confidence_filters(tmp_path):
    (tmp_path / "n.txt").write_text("Card: 4242 4242 4242 4242\n", encoding="utf-8")
    assert scan_paths([tmp_path], ScanConfig()).findings == []  # test PAN capped below 0.5
    assert len(scan_paths([tmp_path], ScanConfig(min_confidence=0.2)).findings) == 1


def test_only_restricts_detectors(tmp_path):
    (tmp_path / "n.txt").write_text("SSN: 987-65-4320\nEmail a.okafor@example.com\n", encoding="utf-8")
    res = scan_paths([tmp_path], ScanConfig(include_test_values=True, detectors=frozenset({"email"})))
    assert [f.detector for f in res.findings] == ["email"]


def test_template_hard_negatives_stay_quiet(corpus):
    res = scan_paths([corpus / "corpus" / "templates"], CFG)
    assert res.findings == []


def test_corpus_precision_and_recall(corpus, labels):
    res = scan_paths([corpus / "corpus"], CFG)
    found = {(f.file, f.detector) for f in res.findings}
    labeled = {(file, x["type"]) for file, d in labels["files"].items() for x in d["pii"] if not file.startswith("misc/")}
    assert len(found & labeled) / len(labeled) > 0.9
