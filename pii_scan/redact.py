"""Write a copy of a file with every finding replaced by a type token such as [SSN] or [CARD].

Supported: CSV/TSV, XLSX (rewritten as a values-only workbook), plain text and logs, JSON and JSON Lines.
The source file is never modified.
"""

from __future__ import annotations

import csv
import io
import json
from collections import defaultdict
from pathlib import Path

from .detectors import BY_ID, ScanConfig
from .readers import TABLE_EXTS, TEXT_EXTS, decode, load, read_csv_rows, read_xlsx, write_xlsx
from .scanner import Finding, scan_document

REDACTABLE_EXTS = TEXT_EXTS | TABLE_EXTS | {".json", ".jsonl", ".ndjson", ".xlsx"}


def _apply(value: str, spans: list[tuple[int, int, str]]) -> str:
    for start, end, token in sorted(spans, reverse=True):
        value = value[:start] + token + value[end:]
    return value


def _spans(findings: list[Finding], kind: str) -> dict[int, list[tuple[int, int, str]]]:
    out: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    for f in findings:
        k, idx, start, end = f._ref
        if k == kind:
            out[idx].append((start, end, BY_ID[f.detector].token))
    return out


def _set_path(obj, keys: tuple, value):
    for k in keys[:-1]:
        obj = obj[k]
    obj[keys[-1]] = value


def redact_file(src: Path, dst: Path, cfg: ScanConfig | None = None) -> int:
    """Redact ``src`` into ``dst``; returns how many values were replaced."""
    cfg = cfg or ScanConfig()
    ext = src.suffix.lower()
    if ext not in REDACTABLE_EXTS:
        raise ValueError(f"redact supports csv, tsv, xlsx, txt/log and json files, not {ext or 'no extension'}")
    doc = load(src, src.name)
    if doc.skipped:
        raise ValueError(f"cannot redact {src.name}: {doc.skipped}")
    fr = scan_document(doc, cfg)
    findings = [f for f in fr.findings if f.confidence >= cfg.min_confidence]
    data = src.read_bytes()
    dst.parent.mkdir(parents=True, exist_ok=True)

    if ext in TABLE_EXTS:
        delim = "\t" if ext == ".tsv" else ","
        rows = [r for _, r in read_csv_rows(decode(data), delim)]
        for ci, spans in _spans(findings, "cell").items():
            _, ri, col = doc.cells[ci].pos
            rows[ri][col] = _apply(rows[ri][col], spans)
        buf = io.StringIO()
        csv.writer(buf, delimiter=delim, lineterminator="\n").writerows(rows)
        dst.write_text(buf.getvalue(), encoding="utf-8", newline="")
    elif ext == ".xlsx":
        sheets = read_xlsx(data)
        grid: dict[str, list[list[str]]] = {}
        for name, rows in sheets.items():
            height = max((n for n, _ in rows), default=0)
            g = [[] for _ in range(height)]
            for n, r in rows:
                g[n - 1] = list(r)
            grid[name] = g
        for ci, spans in _spans(findings, "cell").items():
            sheet, ri, col = doc.cells[ci].pos
            excel_row = sheets[sheet][ri][0]
            row = grid[sheet][excel_row - 1]
            row[col] = _apply(row[col], spans)
        dst.write_bytes(write_xlsx(grid))
    elif ext == ".json":
        obj = json.loads(decode(data))
        for ci, spans in _spans(findings, "cell").items():
            cell = doc.cells[ci]
            _set_path(obj, cell.pos, _apply(cell.value, spans))
        dst.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif ext in (".jsonl", ".ndjson"):
        lines = decode(data).splitlines()
        objs: dict[int, object] = {}
        for ci, spans in _spans(findings, "cell").items():
            cell = doc.cells[ci]
            if cell.line not in objs:
                objs[cell.line] = json.loads(lines[cell.line - 1])
            obj = objs[cell.line]
            if cell.pos:
                _set_path(obj, cell.pos, _apply(cell.value, spans))
            else:
                objs[cell.line] = _apply(cell.value, spans)
        for si, spans in _spans(findings, "seg").items():
            seg = doc.segments[si]
            lines[seg.line - 1] = _apply(seg.text, spans)
        for ln, obj in objs.items():
            lines[ln - 1] = json.dumps(obj, ensure_ascii=False)
        dst.write_text("\n".join(lines) + "\n", encoding="utf-8")
    else:
        text = decode(data)
        dst.write_text(_apply(text, _spans(findings, "seg").get(0, [])), encoding="utf-8", newline="")
    return len(findings)
