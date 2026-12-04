"""Command line: scan, redact, inventory, rules, generate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, reports
from .detectors import BY_ID, DETECTORS, ScanConfig
from .generate import generate
from .redact import REDACTABLE_EXTS, redact_file
from .scanner import baseline_json, iter_files, load_baseline, scan_paths

FORMATS = ("text", "json", "sarif", "html", "csv")
REVEAL_WARNING = "WARNING: --reveal prints full personal data values to this terminal. Do not paste or log this output."


def _config(a) -> ScanConfig:
    dets = None
    if a.only:
        dets = frozenset(x.strip() for x in a.only.split(",") if x.strip())
        unknown = dets - set(BY_ID)
        if unknown:
            raise SystemExit(f"unknown detector id(s): {', '.join(sorted(unknown))}")
    return ScanConfig(context=not a.no_context, include_test_values=a.include_test_values,
                      min_confidence=a.min_confidence, detectors=dets)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("paths", nargs="+", help="files or folders")
    p.add_argument("-x", "--exclude", action="append", default=[], metavar="GLOB", help="ignore glob (repeatable)")
    p.add_argument("--min-confidence", type=float, default=0.5, help="report threshold, 0 to 1 (default 0.5)")
    p.add_argument("--only", metavar="IDS", help="comma-separated detector ids")
    p.add_argument("--no-context", action="store_true", help="pattern + validator only (ablation)")
    p.add_argument("--include-test-values", action="store_true",
                   help="treat documented test values (test card numbers, 555-01xx, example.com) as real hits")
    p.add_argument("--baseline", metavar="FILE", help="suppress findings listed in this baseline file")
    p.add_argument("--max-bytes", type=int, default=20 * 1024 * 1024, help="skip files larger than this")


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


def cmd_scan(a) -> int:
    if a.reveal and (a.format != "text" or a.output):
        print("--reveal only works for text output to the terminal; reports are always masked.", file=sys.stderr)
        return 2
    cfg = _config(a)
    baseline = load_baseline(a.baseline) if a.baseline else None
    result = scan_paths(a.paths, cfg, tuple(a.exclude), baseline, a.max_bytes)
    if a.write_baseline:
        Path(a.write_baseline).write_text(baseline_json(result), encoding="utf-8", newline="\n")
        print(f"wrote baseline with {len(result.findings)} findings to {a.write_baseline}", file=sys.stderr)
    if a.reveal:
        print(REVEAL_WARNING, file=sys.stderr)
    out = {"text": lambda: reports.text(result, a.reveal), "json": lambda: reports.to_json(result),
           "sarif": lambda: reports.to_sarif(result), "html": lambda: reports.to_html(result),
           "csv": lambda: reports.to_inventory_csv(result)}[a.format]()
    _write(out, a.output)
    if a.output:
        print(f"{len(result.findings)} findings, report written to {a.output}", file=sys.stderr)
    if a.fail_on != "none":
        rank = {"low": 0, "medium": 1, "high": 2}
        if any(rank[f.severity] >= rank[a.fail_on] for f in result.findings):
            return 1
    return 0


def cmd_inventory(a) -> int:
    result = scan_paths(a.paths, _config(a), tuple(a.exclude), load_baseline(a.baseline) if a.baseline else None, a.max_bytes)
    _write(reports.to_inventory_csv(result), a.output)
    return 0


def cmd_redact(a) -> int:
    cfg = _config(a)
    out = Path(a.output)
    total = 0
    sources = iter_files(a.paths, tuple(a.exclude))
    if not sources:
        print("nothing to redact", file=sys.stderr)
        return 1
    single = len(a.paths) == 1 and Path(a.paths[0]).is_file()
    for src, display in sources:
        if src.suffix.lower() not in REDACTABLE_EXTS:
            print(f"skip {display}: redact supports csv, tsv, xlsx, txt/log and json", file=sys.stderr)
            continue
        dst = out if single and out.suffix else out / (Path(display).name if single else display)
        if dst.resolve() == src.resolve():
            print(f"refusing to overwrite the source file {display}", file=sys.stderr)
            return 2
        try:
            n = redact_file(src, dst, cfg)
        except ValueError as e:
            print(f"skip {display}: {e}", file=sys.stderr)
            continue
        total += n
        print(f"{display}: {n} values replaced", file=sys.stderr)
    print(f"{total} values replaced in total", file=sys.stderr)
    return 0


def cmd_rules(a) -> int:
    rows = reports.rules_table()
    if a.format == "json":
        print(json.dumps(rows, indent=2))
    elif a.format == "md":
        print("| id | detects | severity | method | confidence | source |")
        print("|---|---|---|---|---|---|")
        for r in rows:
            conf = f"base {r['base_confidence']:.2f}, max {r['max_confidence']:.2f}"
            conf += ", needs context" if r["needs_context"] else ""
            print(f"| `{r['id']}` | {r['name']} | {r['severity']} | {r['method']} | {conf} | {r['citation'] or 'none'} |")
    else:
        for d in DETECTORS:
            print(f"{d.id:<16} {d.severity:<7} {d.name}")
            print(f"{'':<16} {d.method}")
            if d.citation:
                print(f"{'':<16} source: {d.citation}")
    return 0


def cmd_generate(a) -> int:
    s = generate(a.outdir, a.seed, a.sets)
    print(f"wrote {s['files']} synthetic files to {Path(a.outdir) / 'corpus'} "
          f"({s['labeled_values']} labeled values, {s['labeled_columns']} labeled columns); labels in labels.json")
    print("scan it with: pii-scan scan <outdir>/corpus --include-test-values")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pii-scan", description="Offline discovery of personal data in business files.")
    p.add_argument("--version", action="version", version=f"pii-scan {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan files or folders")
    _common(s)
    s.add_argument("-f", "--format", choices=FORMATS, default="text")
    s.add_argument("-o", "--output", help="write the report here instead of stdout")
    s.add_argument("--reveal", action="store_true", help="show full values (text to terminal only)")
    s.add_argument("--write-baseline", metavar="FILE", help="record current findings as known")
    s.add_argument("--fail-on", choices=("none", "low", "medium", "high"), default="none",
                   help="exit 1 when a finding at or above this severity remains")
    s.set_defaults(fn=cmd_scan)

    i = sub.add_parser("inventory", help="write the data inventory CSV")
    _common(i)
    i.add_argument("-o", "--output", help="CSV path (default stdout)")
    i.set_defaults(fn=cmd_inventory)

    r = sub.add_parser("redact", help="write redacted copies with values replaced by [TYPE] tokens")
    _common(r)
    r.add_argument("-o", "--output", required=True, help="output file (single input) or folder")
    r.set_defaults(fn=cmd_redact)

    ru = sub.add_parser("rules", help="list detectors")
    ru.add_argument("--format", choices=("text", "json", "md"), default="text")
    ru.set_defaults(fn=cmd_rules)

    g = sub.add_parser("generate", help="write a synthetic labeled corpus")
    g.add_argument("outdir")
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--sets", type=int, default=3)
    g.set_defaults(fn=cmd_generate)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
