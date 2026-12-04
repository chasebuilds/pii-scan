"""Evaluate pii-scan on the synthetic labeled corpus and write eval/results.md.

    py -m pip install -e .
    python eval/run_eval.py            # generates a corpus in a temp folder, scans it, writes results.md

The corpus is synthetic and the same author wrote the generator and the detectors, so these numbers show
the detectors agree with the generator's idea of PII. They are not a measure of real-world accuracy.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from pii_scan.detectors import DETECTORS, ScanConfig
from pii_scan.generate import generate
from pii_scan.scanner import scan_paths
from pii_scan.validators import digits, parse_date

THRESHOLD = 0.5


def norm(kind: str, value: str) -> str:
    value = value.strip()
    if kind in ("card", "ssn", "itin", "aba_routing", "bank_account"):
        return digits(value)
    if kind == "phone":
        d = digits(value)
        return d[1:] if len(d) == 11 and d[0] == "1" else d
    if kind in ("passport", "drivers_license", "medical_id", "iban"):
        return re.sub(r"[^A-Z0-9]", "", value.upper())
    if kind == "email":
        return value.lower()
    if kind in ("ipv4", "ipv6"):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return value
    if kind == "dob":
        d = parse_date(value)
        return d.isoformat() if d else value
    if kind == "address":
        return " ".join(re.sub(r"[^\w\s]", " ", value.lower()).split()[:3])
    return " ".join(value.lower().split())


def is_hard(file: str) -> bool:
    return file.startswith("misc/")


def score_run(result, labels: dict, threshold: float, hard: bool = False) -> dict[str, Counter]:
    """Per-detector TP/FP/FN. ``hard`` selects the hard-case files instead of the main corpus."""
    stats: dict[str, Counter] = defaultdict(Counter)
    truth = {f: Counter((x["type"], norm(x["type"], x["value"])) for x in d["pii"]) for f, d in labels["files"].items()
             if is_hard(f) == hard}
    found: dict[str, Counter] = defaultdict(Counter)
    for f in result.findings:
        if f.confidence >= threshold and is_hard(f.file) == hard:
            found[f.file][(f.detector, norm(f.detector, f.value))] += 1
    for file in set(truth) | set(found):
        t, p = truth.get(file, Counter()), found.get(file, Counter())
        for key in set(t) | set(p):
            tp = min(t[key], p[key])
            stats[key[0]]["tp"] += tp
            stats[key[0]]["fp"] += p[key] - tp
            stats[key[0]]["fn"] += t[key] - tp
    return stats


def prf(c: Counter) -> tuple[float, float, float]:
    p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else float("nan")
    r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else float("nan")
    f1 = 2 * p * r / (p + r) if p == p and r == r and p + r else float("nan")
    return p, r, f1


def column_accuracy(result, labels: dict) -> tuple[int, int, list[str]]:
    pred = {(c.file, c.sheet, c.column): c.detector for c in result.columns}
    right = total = 0
    misses = []
    for file, d in labels["files"].items():
        for col in d["columns"]:
            got = pred.get((file, col["sheet"], col["column"]))
            total += 1
            if got == col["expected"]:
                right += 1
            else:
                misses.append(f"{file} {col['column']}: expected {col['expected']}, got {got}")
    return right, total, misses


def calibration(result, labels: dict) -> list[tuple[str, int, float]]:
    """Observed precision per confidence bucket, over every candidate the full model emits."""
    truth = {f: Counter((x["type"], norm(x["type"], x["value"])) for x in d["pii"]) for f, d in labels["files"].items()}
    remaining = {f: Counter(c) for f, c in truth.items()}
    buckets = [(0.0, 0.3), (0.3, 0.5), (0.5, 0.7), (0.7, 0.9), (0.9, 1.01)]
    agg = {b: [0, 0] for b in buckets}
    for f in sorted(result.findings, key=lambda f: -f.confidence):
        key = (f.detector, norm(f.detector, f.value))
        hit = remaining.get(f.file, Counter())[key] > 0
        if hit:
            remaining[f.file][key] -= 1
        for b in buckets:
            if b[0] <= f.confidence < b[1]:
                agg[b][0] += 1
                agg[b][1] += hit
    return [(f"{lo:.1f} to {min(hi, 1.0):.1f}", n, (ok / n if n else float("nan"))) for (lo, hi), (n, ok) in agg.items()]


def fmt(x: float) -> str:
    return "n/a" if x != x else f"{x:.3f}"


def run(seed: int, sets: int) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        info = generate(tmp, seed, sets)
        labels = json.loads((Path(tmp) / "labels.json").read_text(encoding="utf-8"))
        corpus = Path(tmp) / "corpus"
        # Display paths are relative to the corpus root, so they match the label keys.
        full = scan_paths([corpus], ScanConfig(include_test_values=True, min_confidence=0.0))
        bare = scan_paths([corpus], ScanConfig(context=False, include_test_values=True, min_confidence=0.0))
    return {
        "info": info,
        "full": score_run(full, labels, THRESHOLD), "bare": score_run(bare, labels, 0.0),
        "hard_full": score_run(full, labels, THRESHOLD, hard=True), "hard_bare": score_run(bare, labels, 0.0, hard=True),
        "cols_full": column_accuracy(full, labels), "cols_bare": column_accuracy(bare, labels),
        "calib": calibration(full, labels),
    }


def total(stats: dict[str, Counter]) -> Counter:
    t: Counter = Counter()
    for c in stats.values():
        t.update(c)
    return t


def row(label: str, c: Counter) -> str:
    p, r, f1 = prf(c)
    return f"| {label} | {c['tp'] + c['fp']} | {fmt(p)} | {fmt(r)} | {fmt(f1)} |"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=7, help="development seed (the one the rules were tuned on)")
    ap.add_argument("--heldout-seed", type=int, default=2026)
    ap.add_argument("--sets", type=int, default=3)
    ap.add_argument("--out", default=str(Path(__file__).with_name("results.md")))
    a = ap.parse_args(argv)

    dev = run(a.seed, a.sets)
    held = run(a.heldout_seed, a.sets)
    info = dev["info"]

    lines = [
        "# Evaluation results",
        "",
        "Generated by `python eval/run_eval.py` "
        f"(development seed {a.seed}, held-out seed {a.heldout_seed}, {a.sets} sets each: {info['files']} files, "
        f"{info['labeled_values']} labeled values and {info['labeled_columns']} labeled columns per seed).",
        "",
        "**Read this first.** The corpus is synthetic, and one author wrote both the generator and the detectors. "
        "The main corpus numbers show that the detectors agree with the generator's idea of what PII looks like, "
        "including the hard negatives it plants. They say little about accuracy on real files, where formats are "
        "messier and names appear without labels. Treat them as a regression check, not a benchmark.",
        "",
        "What was tuned: three changes were made after looking at development-seed errors (keyword windows stop at "
        "line ends, a bare 9-digit number goes to the type with the closest keyword, `benefits@` counts as a role "
        "mailbox). Two more came from unit and redaction tests rather than eval errors (`routing` is no longer a "
        "negative keyword for account numbers; `ticket` and `case` are negatives for passport and license numbers). "
        "The held-out seed uses the same templates with different random values, so it is not an "
        "independent test. The hard-case files (`misc/hard_cases_*.txt`) were written after the eval-driven "
        "changes and no rule was changed to fit them; they use formats the detectors were not built for, and are the most honest "
        "number here.",
        "",
        "All scans use `--include-test-values`, because every positive is drawn from documented test ranges "
        "(test card numbers, the SSA advertising block, 555-01xx phones, documentation IP ranges, example.com).",
        "",
        "## Summary",
        "",
        "| corpus and model | findings | precision | recall | F1 |",
        "|---|---:|---:|---:|---:|",
        row(f"main, dev seed: full model (threshold {THRESHOLD})", total(dev["full"])),
        row("main, dev seed: pattern + validator only", total(dev["bare"])),
        row(f"main, held-out seed: full model (threshold {THRESHOLD})", total(held["full"])),
        row("main, held-out seed: pattern + validator only", total(held["bare"])),
        row(f"hard cases: full model (threshold {THRESHOLD})", total(dev["hard_full"])),
        row("hard cases: pattern + validator only", total(dev["hard_bare"])),
        "",
        "## Ablation: what context scoring buys",
        "",
        "\"Pattern + validator only\" turns off keyword windows, header semantics, column agreement and placeholder "
        "checks and reports every match that passes its structural validator. Detectors that normally need a "
        "label (names, birth dates, passport, license, member and account numbers) then fire on any matching "
        "shape, which is where most of the precision loss comes from. Context also raises recall in tables, "
        "because a header such as `first_name` lets single-word cells count.",
        "",
        f"## Per detector, main corpus, held-out seed (full model, threshold {THRESHOLD})",
        "",
        "| detector | TP | FP | FN | precision | recall | F1 | precision without context |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for d in DETECTORS:
        c, b = held["full"].get(d.id, Counter()), held["bare"].get(d.id, Counter())
        if not (c or b):
            continue
        p, r, f1 = prf(c)
        lines.append(f"| `{d.id}` | {c['tp']} | {c['fp']} | {c['fn']} | {fmt(p)} | {fmt(r)} | {fmt(f1)} | {fmt(prf(b)[0])} |")
    lines += [
        "",
        "## Hard cases by type (full model)",
        "",
        "| detector | found | missed | false positives |",
        "|---|---:|---:|---:|",
    ]
    for d in DETECTORS:
        c = dev["hard_full"].get(d.id, Counter())
        if c:
            lines.append(f"| `{d.id}` | {c['tp']} | {c['fn']} | {c['fp']} |")
    lines += [
        "",
        "Expected misses: names without a label, PO boxes, a card number split across two lines, dotted "
        "European dates, an email written as `name dot surname at example dot com`, and a UK mobile without `+44`.",
        "",
        "## Column classification",
        "",
        "| seed and model | correct | total | accuracy |",
        "|---|---:|---:|---:|",
    ]
    for label, res in (("dev", dev), ("held-out", held)):
        for kind, name in (("cols_full", "header + values"), ("cols_bare", "values only")):
            ok, n, _ = res[kind]
            lines.append(f"| {label}: {name} | {ok} | {n} | {fmt(ok / n)} |")
    misses = held["cols_full"][2]
    if misses:
        lines += ["", "Columns the full model got wrong (held-out seed):", ""] + [f"- {m}" for m in misses[:15]]
    lines += [
        "",
        "## Calibration (held-out seed)",
        "",
        "Every candidate the full model scores, before the threshold, bucketed by confidence, with the share that "
        "matched a labeled value. On this synthetic data the buckets are sharply separated (everything under 0.5 "
        "is wrong, everything over it is right), which says more about how clean the corpus is than about the "
        "confidence model. Real files will fill the middle buckets.",
        "",
        "| confidence | candidates | observed precision |",
        "|---|---:|---:|",
    ] + [f"| {b} | {n} | {fmt(o)} |" for b, n, o in held["calib"]] + [""]
    text = "\n".join(lines)
    Path(a.out).write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
