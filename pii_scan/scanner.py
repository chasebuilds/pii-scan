"""Walk files, run detectors, classify columns, apply suppression and baselines."""

from __future__ import annotations

import bisect
import fnmatch
import hashlib
import json
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .detectors import BY_ID, DETECTORS, ScanConfig, header_info, scan_text, value_matches
from .masking import mask
from .readers import SUPPORTED_EXTS, Cell, Document, TextSegment, load

DEFAULT_EXCLUDES = (".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
                    ".pytest_cache", ".ruff_cache", ".pii-scan-baseline.json")
IGNORE_RE = re.compile(r"pii-scan:\s*ignore(?:\[([a-z_,\s]+)\])?", re.I)
COLUMN_SAMPLE = 200


@dataclass
class Finding:
    detector: str
    severity: str
    confidence: float
    file: str
    line: int | None
    unit: str  # line, row, paragraph, page, json
    field: str | None
    sheet: str | None
    column: str | None
    masked: str
    reasons: list[str]
    value: str = field(repr=False, default="")
    fingerprint: str = ""
    # internal handles for redaction: (segment or cell index, start, end)
    _ref: tuple[str, int, int, int] = field(repr=False, default=("", 0, 0, 0))

    @property
    def name(self) -> str:
        return BY_ID[self.detector].name

    def location(self) -> str:
        parts = [self.file]
        if self.sheet:
            parts.append(f"sheet {self.sheet}")
        if self.line is not None:
            parts.append(f"{self.unit} {self.line}")
        if self.field and self.unit != "paragraph" and self.unit != "page":
            parts.append(self.field)
        return ", ".join(parts)

    def to_dict(self, reveal: bool = False) -> dict:
        d = {
            "detector": self.detector, "name": self.name, "severity": self.severity, "confidence": self.confidence,
            "file": self.file, "sheet": self.sheet, "line": self.line, "unit": self.unit, "field": self.field,
            "column": self.column, "masked": self.masked, "reasons": self.reasons, "fingerprint": self.fingerprint,
        }
        if reveal:
            d["value"] = self.value
        return d


@dataclass
class ColumnResult:
    file: str
    sheet: str | None
    column: str
    header: str
    detector: str | None
    share: float
    sampled: int
    basis: str

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class FileResult:
    path: str
    kind: str
    findings: list[Finding] = field(default_factory=list)
    columns: list[ColumnResult] = field(default_factory=list)
    skipped: str | None = None
    suppressed_inline: int = 0


@dataclass
class ScanResult:
    files: list[FileResult]
    baseline_suppressed: int = 0

    @property
    def findings(self) -> list[Finding]:
        return [f for fr in self.files for f in fr.findings]

    @property
    def columns(self) -> list[ColumnResult]:
        return [c for fr in self.files for c in fr.columns]


# ---------------------------------------------------------------- column classification

def classify_column(values: list[str], header: str, cfg: ScanConfig) -> tuple[str | None, float, int, str]:
    """(detector id or None, share of sampled values that validate, sample size, basis)."""
    sample = [s.strip() for s in values if s.strip()][:COLUMN_SAMPLE]
    if not sample:
        return None, 0.0, 0, "empty"
    hdr_types, hdr_negative = header_info(header) if cfg.context else (frozenset(), False)

    def share(det_id: str) -> float:
        det = BY_ID[det_id]
        return sum(value_matches(det, s, cfg) for s in sample) / len(sample)

    if hdr_types and not hdr_negative:
        best = max(sorted(hdr_types), key=share)
        sh = share(best)
        if sh >= 0.5:
            return best, round(sh, 3), len(sample), "header+values"
    if hdr_negative:
        return None, 0.0, len(sample), "non-PII header"
    if len(sample) >= 3:
        scored = [(share(d.id), -i, d.id) for i, d in enumerate(DETECTORS) if d.strong and cfg.enabled(d)]
        sh, _, best = max(scored)
        if sh >= 0.8:
            return best, round(sh, 3), len(sample), "values"
    return None, 0.0, len(sample), "header only, values did not validate" if hdr_types else "no match"


# ---------------------------------------------------------------- per-document scan

def _ignored_types(text: str) -> set[str] | None:
    """None when no marker; empty set means ignore everything; otherwise the ids listed."""
    m = IGNORE_RE.search(text)
    if not m:
        return None
    return {t.strip() for t in m.group(1).split(",") if t.strip()} if m.group(1) else set()


def _suppressed(ign: set[str] | None, det: str) -> bool:
    return ign is not None and (not ign or det in ign)


def scan_document(doc: Document, cfg: ScanConfig) -> FileResult:
    fr = FileResult(doc.path, doc.kind, skipped=doc.skipped)
    if doc.skipped:
        return fr
    for si, seg in enumerate(doc.segments):
        _scan_segment(fr, seg, si, cfg)
    if doc.cells:
        _scan_cells(fr, doc.cells, cfg)
    return fr


def _scan_segment(fr: FileResult, seg: TextSegment, si: int, cfg: ScanConfig) -> None:
    text = seg.text
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
    ignores: dict[int, set[str] | None] = {}
    if "pii-scan" in text.lower():
        for i, s in enumerate(line_starts):
            chunk = text[s:line_starts[i + 1] if i + 1 < len(line_starts) else len(text)]
            if "pii-scan" in chunk.lower():
                ignores[i] = _ignored_types(chunk)
    whole = _ignored_types(text) if seg.unit != "line" else None
    for h in scan_text(text, cfg):
        if seg.unit == "line":
            li = bisect.bisect_right(line_starts, h.start) - 1
            line, ign = seg.line + li, ignores.get(li)
        else:
            line, ign = seg.line, whole
        if _suppressed(ign, h.detector):
            fr.suppressed_inline += 1
            continue
        fr.findings.append(_finding(h, fr.path, line, seg.unit, seg.field, None, None, ("seg", si, h.start, h.end)))


def _scan_cells(fr: FileResult, cells: list[Cell], cfg: ScanConfig) -> None:
    groups: dict[tuple[str | None, str], list[int]] = defaultdict(list)
    for i, c in enumerate(cells):
        groups[(c.sheet, c.column)].append(i)
    col_class: dict[tuple[str | None, str], str | None] = {}
    for key, idxs in groups.items():
        header = cells[idxs[0]].header
        det, sh, n, basis = classify_column([cells[i].value for i in idxs], header, cfg)
        col_class[key] = det
        if len(idxs) >= 2 or det:
            fr.columns.append(ColumnResult(fr.path, key[0], key[1], header, det, sh, n, basis))
    row_ignores: dict[tuple[str | None, int], set[str] | None] = {}
    for c in cells:
        if c.row is not None and "pii-scan" in c.value.lower():
            row_ignores[(c.sheet, c.row)] = _ignored_types(c.value)
    for i, c in enumerate(cells):
        ign = row_ignores.get((c.sheet, c.row)) if c.row is not None else (
            _ignored_types(c.value) if "pii-scan" in c.value.lower() else None)
        unit = "row" if c.row is not None else ("line" if c.line is not None else "json")
        for h in scan_text(c.value, cfg, c.header, col_class.get((c.sheet, c.column)), whole_cell=True):
            if _suppressed(ign, h.detector):
                fr.suppressed_inline += 1
                continue
            fr.findings.append(_finding(h, fr.path, c.line, unit, c.field, c.sheet, c.column, ("cell", i, h.start, h.end)))


def _finding(h, path, line, unit, fld, sheet, column, ref) -> Finding:
    det = BY_ID[h.detector]
    return Finding(h.detector, det.severity, h.confidence, path, line, unit, fld, sheet, column,
                   mask(h.detector, h.value), h.reasons, h.value, "", ref)


def _assign_fingerprints(findings: list[Finding]) -> None:
    """Fingerprints never hash the raw value: detector, file, column or field kind, masked form, occurrence index."""
    seen: dict[tuple, int] = defaultdict(int)
    for f in findings:
        key = (f.detector, f.file, f.sheet or "", f.column or "", f.masked)
        k = seen[key]
        seen[key] += 1
        raw = "|".join(map(str, (*key, k)))
        f.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:20]


# ---------------------------------------------------------------- walking

def _excluded(rel: str, patterns: tuple[str, ...]) -> bool:
    parts = rel.split("/")
    for pat in patterns:
        p = pat.replace("\\", "/").rstrip("/")
        if fnmatch.fnmatch(rel, p) or any(fnmatch.fnmatch(part, p) for part in parts):
            return True
    return False


def iter_files(paths: list[str | os.PathLike], excludes: tuple[str, ...] = ()) -> list[tuple[Path, str]]:
    patterns = DEFAULT_EXCLUDES + tuple(excludes)
    out: list[tuple[Path, str]] = []
    roots = [Path(p) for p in paths]
    for root in roots:
        if root.is_file():
            display = root.name if root.is_absolute() else root.as_posix()
            if not _excluded(display, tuple(excludes)):
                out.append((root, display))
            continue
        if not root.is_dir():
            continue
        prefix = (root.resolve().name + "/") if len(roots) > 1 else ""
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = Path(dirpath).relative_to(root).as_posix()
            rel_dir = "" if rel_dir == "." else rel_dir + "/"
            dirnames[:] = sorted(d for d in dirnames if not _excluded(rel_dir + d, patterns))
            for fn in sorted(filenames):
                rel = rel_dir + fn
                if Path(fn).suffix.lower() in SUPPORTED_EXTS and not _excluded(rel, patterns):
                    out.append((Path(dirpath) / fn, prefix + rel))
    return sorted(out, key=lambda t: t[1])


def load_baseline(path: str | os.PathLike) -> set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {f["fingerprint"] for f in data.get("findings", [])}


def baseline_json(result: ScanResult) -> str:
    items = [{"fingerprint": f.fingerprint, "detector": f.detector, "file": f.file, "masked": f.masked}
             for f in result.findings]
    return json.dumps({"tool": "pii-scan", "version": 1, "findings": items}, indent=2) + "\n"


def scan_documents(docs: list[Document], cfg: ScanConfig, baseline: set[str] | None = None) -> ScanResult:
    files = []
    for doc in docs:
        fr = scan_document(doc, cfg)
        fr.findings = [f for f in fr.findings if f.confidence >= cfg.min_confidence]
        fr.findings.sort(key=lambda f: (f.sheet or "", f.line if f.line is not None else -1, f.field or "", f._ref[1],
                                        f._ref[2], f.detector))
        _assign_fingerprints(fr.findings)
        files.append(fr)
    res = ScanResult(files)
    if baseline:
        for fr in files:
            keep = [f for f in fr.findings if f.fingerprint not in baseline]
            res.baseline_suppressed += len(fr.findings) - len(keep)
            fr.findings = keep
    return res


def scan_paths(paths: list[str | os.PathLike], cfg: ScanConfig | None = None, excludes: tuple[str, ...] = (),
               baseline: set[str] | None = None, max_bytes: int = 20 * 1024 * 1024) -> ScanResult:
    cfg = cfg or ScanConfig()
    docs = (load(p, display, max_bytes) for p, display in iter_files(paths, excludes))
    files = []
    res = ScanResult(files)
    for doc in docs:  # one document in memory at a time
        part = scan_documents([doc], cfg, baseline)
        files.extend(part.files)
        res.baseline_suppressed += part.baseline_suppressed
    return res
