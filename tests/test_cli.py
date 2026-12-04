"""Command line behavior."""

import json

from pii_scan.cli import main


def _setup(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    (d / "n.txt").write_text("Patient: Amara Okafor\nSSN: 987-65-4320\n", encoding="utf-8")
    return d


def test_scan_text_masks_by_default(tmp_path, capsys):
    d = _setup(tmp_path)
    assert main(["scan", str(d), "--include-test-values"]) == 0
    out = capsys.readouterr().out
    assert "***-**-4320" in out and "987-65-4320" not in out and "A. O." in out


def test_reveal_warns_and_shows(tmp_path, capsys):
    d = _setup(tmp_path)
    assert main(["scan", str(d), "--include-test-values", "--reveal"]) == 0
    cap = capsys.readouterr()
    assert "987-65-4320" in cap.out and "WARNING" in cap.err


def test_reveal_refused_for_reports(tmp_path, capsys):
    d = _setup(tmp_path)
    assert main(["scan", str(d), "--reveal", "-f", "json"]) == 2
    assert main(["scan", str(d), "--reveal", "-o", str(tmp_path / "r.txt")]) == 2


def test_formats_to_files(tmp_path):
    d = _setup(tmp_path)
    for fmt, name in (("json", "r.json"), ("sarif", "r.sarif"), ("html", "r.html"), ("csv", "inv.csv")):
        out = tmp_path / "reports" / name
        assert main(["scan", str(d), "--include-test-values", "-f", fmt, "-o", str(out)]) == 0
        assert "987-65-4320" not in out.read_text(encoding="utf-8")
    assert json.loads((tmp_path / "reports" / "r.json").read_text(encoding="utf-8"))["summary"]["findings"] == 2


def test_fail_on(tmp_path):
    d = _setup(tmp_path)
    assert main(["scan", str(d), "--include-test-values", "--fail-on", "high"]) == 1
    assert main(["scan", str(d), "--fail-on", "high"]) == 0  # without the flag the test SSN is not a hit


def test_baseline_cli(tmp_path, capsys):
    d = _setup(tmp_path)
    bl = tmp_path / "bl.json"
    main(["scan", str(d), "--include-test-values", "--write-baseline", str(bl)])
    capsys.readouterr()
    assert main(["scan", str(d), "--include-test-values", "--baseline", str(bl), "--fail-on", "low"]) == 0
    assert "2 in baseline" in capsys.readouterr().out


def test_redact_folder(tmp_path):
    d = _setup(tmp_path)
    out = tmp_path / "clean"
    assert main(["redact", str(d), "-o", str(out), "--include-test-values"]) == 0
    assert (out / "n.txt").read_text(encoding="utf-8") == "Patient: [NAME]\nSSN: [SSN]\n"


def test_redact_single_file_to_file(tmp_path):
    d = _setup(tmp_path)
    out = tmp_path / "x" / "clean.txt"
    assert main(["redact", str(d / "n.txt"), "-o", str(out), "--include-test-values"]) == 0
    assert "[SSN]" in out.read_text(encoding="utf-8")


def test_inventory_and_rules_and_generate(tmp_path, capsys):
    d = _setup(tmp_path)
    assert main(["inventory", str(d), "--include-test-values"]) == 0
    assert "n.txt,ssn" in capsys.readouterr().out
    assert main(["rules", "--format", "md"]) == 0
    assert "| `card` |" in capsys.readouterr().out
    assert main(["generate", str(tmp_path / "g"), "--sets", "1"]) == 0
    assert (tmp_path / "g" / "labels.json").exists()
    assert not list((tmp_path / "g" / "corpus").rglob("labels.json"))


def test_unknown_detector_id(tmp_path):
    import pytest
    with pytest.raises(SystemExit):
        main(["scan", str(_setup(tmp_path)), "--only", "nope"])
