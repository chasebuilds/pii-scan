"""Report writers: text, JSON, SARIF 2.1.0, inventory CSV and the HTML report.

Only masked values ever reach these writers' output, except ``text(reveal=True)`` which is for a terminal.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter, defaultdict

from . import __version__
from .detectors import BY_ID, DETECTORS
from .scanner import ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/chasebuilds/pii-scan"
_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
_SEV_RANK = {"low": 0, "medium": 1, "high": 2}


def summary(result: ScanResult) -> dict:
    by_type = Counter(f.detector for f in result.findings)
    by_sev = Counter(f.severity for f in result.findings)
    return {
        "files_scanned": sum(1 for fr in result.files if not fr.skipped),
        "files_skipped": sum(1 for fr in result.files if fr.skipped),
        "files_with_pii": sum(1 for fr in result.files if fr.findings),
        "findings": len(result.findings),
        "by_type": dict(sorted(by_type.items())),
        "by_severity": {s: by_sev.get(s, 0) for s in ("high", "medium", "low")},
        "suppressed_inline": sum(fr.suppressed_inline for fr in result.files),
        "suppressed_baseline": result.baseline_suppressed,
    }


# ---------------------------------------------------------------- text

def text(result: ScanResult, reveal: bool = False) -> str:
    out = []
    for fr in result.files:
        if fr.skipped:
            out.append(f"{fr.path}: skipped ({fr.skipped})")
            continue
        if not fr.findings:
            continue
        out.append(f"{fr.path}  ({len(fr.findings)} findings)")
        for f in fr.findings:
            loc = ", ".join(x for x in (f"sheet {f.sheet}" if f.sheet else "", f"{f.unit} {f.line}" if f.line else "",
                                         f.field if f.unit not in ("paragraph", "page") and f.field else "") if x)
            shown = f.value if reveal else f.masked
            out.append(f"  {f.severity:<6} {f.detector:<15} {shown:<28} conf {f.confidence:.2f}  {loc}")
    s = summary(result)
    out.append("")
    out.append(f"{s['findings']} findings in {s['files_with_pii']} of {s['files_scanned']} files"
               + (f", {s['files_skipped']} skipped" if s["files_skipped"] else "")
               + (f", {s['suppressed_inline']} suppressed inline" if s["suppressed_inline"] else "")
               + (f", {s['suppressed_baseline']} in baseline" if s["suppressed_baseline"] else ""))
    if s["by_type"]:
        out.append("by type: " + ", ".join(f"{k} {v}" for k, v in s["by_type"].items()))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- json

def to_json(result: ScanResult) -> str:
    doc = {
        "tool": "pii-scan", "version": __version__, "summary": summary(result),
        "findings": [f.to_dict() for f in result.findings],
        "columns": [c.to_dict() for c in result.columns],
        "skipped": [{"file": fr.path, "reason": fr.skipped} for fr in result.files if fr.skipped],
    }
    return json.dumps(doc, indent=2) + "\n"


# ---------------------------------------------------------------- sarif

def rules_table() -> list[dict]:
    return [{"id": d.id, "name": d.name, "severity": d.severity, "base_confidence": d.base, "max_confidence": d.cap,
             "needs_context": any(nc for _, nc in d.patterns), "method": d.method, "citation": d.citation, "token": d.token,
             "note": d.note} for d in DETECTORS]


def to_sarif(result: ScanResult) -> str:
    rules = []
    index = {}
    for i, d in enumerate(DETECTORS):
        index[d.id] = i
        rules.append({
            "id": d.id, "name": d.name.replace(" ", ""),
            "shortDescription": {"text": d.name},
            "fullDescription": {"text": d.method + (f". Source: {d.citation}" if d.citation else "")},
            "defaultConfiguration": {"level": _LEVEL[d.severity]},
            "properties": {"tags": ["privacy", "pii"],
                           "security-severity": {"high": "7.5", "medium": "5.0", "low": "3.0"}[d.severity]},
        })
    results = []
    for f in result.findings:
        loc: dict = {"artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"}}
        if f.line is not None and f.unit in ("line", "row"):
            loc["region"] = {"startLine": f.line}
        res = {
            "ruleId": f.detector, "ruleIndex": index[f.detector], "level": _LEVEL[f.severity],
            "message": {"text": f"{BY_ID[f.detector].name} ({f.masked}), confidence {f.confidence:.2f}"},
            "locations": [{"physicalLocation": loc}],
            "partialFingerprints": {"piiScan/v1": f.fingerprint},
            "properties": {"confidence": f.confidence, "masked": f.masked, "field": f.field, "sheet": f.sheet},
        }
        if f.field and f.unit != "line":
            res["locations"][0]["logicalLocations"] = [{"name": f.field, "kind": "member"}]
        results.append(res)
    doc = {
        "$schema": SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "pii-scan", "version": __version__, "informationUri": INFO_URI, "rules": rules}},
            "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "The scanned root"}}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"


# ---------------------------------------------------------------- inventory csv

INVENTORY_HEADER = ["file", "pii_type", "pii_name", "count", "severity", "max_confidence", "columns", "locations_sample"]


def inventory_rows(result: ScanResult) -> list[list[str]]:
    rows = []
    for fr in result.files:
        if fr.skipped:
            rows.append([fr.path, "skipped", fr.skipped, "0", "", "", "", ""])
            continue
        by: dict[str, list] = defaultdict(list)
        for f in fr.findings:
            by[f.detector].append(f)
        if not by:
            rows.append([fr.path, "none", "", "0", "", "", "", ""])
        for det_id in sorted(by, key=lambda d: (-_SEV_RANK[BY_ID[d].severity], d)):
            fs = by[det_id]
            cols = sorted({(f"{f.sheet}!" if f.sheet else "") + (f.column or "") for f in fs if f.column})
            classified = sorted({(f"{c.sheet}!" if c.sheet else "") + c.column for c in fr.columns if c.detector == det_id})
            cols = sorted(set(cols) | set(classified))
            sample = sorted({f"{f.unit} {f.line}" for f in fs if f.line is not None}, key=lambda s: int(s.split()[-1]))[:5]
            rows.append([fr.path, det_id, BY_ID[det_id].name, str(len(fs)), BY_ID[det_id].severity,
                         f"{max(f.confidence for f in fs):.2f}", "; ".join(cols), "; ".join(sample)])
    return rows


def to_inventory_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(INVENTORY_HEADER)
    w.writerows(inventory_rows(result))
    return buf.getvalue()


# ---------------------------------------------------------------- html

def to_html(result: ScanResult, title: str = "PII scan report") -> str:
    from .html_report import render
    return render(result, summary(result), inventory_rows(result), title)
