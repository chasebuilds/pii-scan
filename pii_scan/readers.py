"""File readers. Everything here is stdlib except PDF, which uses pypdf when installed.

A file becomes a ``Document``: free-text segments (txt, logs, docx paragraphs, pdf pages) and cells
(csv, xlsx, json leaves). Cells carry a column key so whole columns can be classified.
"""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from xml.etree import ElementTree as ET

TEXT_EXTS = {".txt", ".log", ".md", ".text", ".out", ".err", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".xml", ".html",
             ".htm", ".eml", ".sql"}
TABLE_EXTS = {".csv", ".tsv"}
SUPPORTED_EXTS = TEXT_EXTS | TABLE_EXTS | {".json", ".jsonl", ".ndjson", ".xlsx", ".docx", ".pdf"}

NS = {
    "s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "rel": "http://schemas.openxmlformats.org/package/2006/relationships",
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
}
MAX_ZIP_MEMBER = 64 * 1024 * 1024  # refuse zip bombs


@dataclass
class TextSegment:
    text: str
    line: int = 1  # line number where the segment starts (paragraph or page number for docx and pdf)
    field: str | None = None  # "paragraph 3", "page 2"
    unit: str = "line"  # what ``line`` counts: line, paragraph, page


@dataclass
class Cell:
    value: str
    column: str  # grouping key for column classification
    header: str  # header used for semantics
    field: str  # display label
    line: int | None = None
    row: int | None = None
    sheet: str | None = None
    pos: tuple = ()  # where to write a redacted value back: (sheet, row index, col index) or a json key path


@dataclass
class Document:
    path: str
    kind: str
    segments: list[TextSegment] = field(default_factory=list)
    cells: list[Cell] = field(default_factory=list)
    skipped: str | None = None


# ---------------------------------------------------------------- text

def decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192] and not data.startswith((b"\xff\xfe", b"\xfe\xff"))


# ---------------------------------------------------------------- csv

def read_csv_rows(text: str, delimiter: str = ",") -> list[tuple[int, list[str]]]:
    """Rows with the 1-based line number where each row starts."""
    out = []
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    line = 1
    for row in reader:
        out.append((line, row))
        line = reader.line_num + 1
    return out


def _unique_headers(header: list[str]) -> list[str]:
    seen: dict[str, int] = {}
    out = []
    for i, h in enumerate(header):
        h = h.strip() or f"column_{i + 1}"
        seen[h] = seen.get(h, 0) + 1
        out.append(h if seen[h] == 1 else f"{h}#{seen[h]}")
    return out


def table_cells(rows: list[tuple[int, list[str]]], sheet: str | None = None, col_label=None) -> list[Cell]:
    """First non-empty row is the header. ``row`` is the data-row number (csv) or the excel row number (xlsx)."""
    indexed = [(i, n, r) for i, (n, r) in enumerate(rows) if any(c.strip() for c in r)]
    if not indexed:
        return []
    header = _unique_headers(indexed[0][2])
    cells = []
    for data_no, (ri, line, row) in enumerate(indexed[1:], start=1):
        for ci, value in enumerate(row):
            if not value.strip():
                continue
            h = header[ci] if ci < len(header) else f"column_{ci + 1}"
            label = col_label(ci, h) if col_label else h
            cells.append(Cell(value, h, h.split("#")[0], label, line, data_no if sheet is None else line, sheet, (sheet, ri, ci)))
    return cells


# ---------------------------------------------------------------- xlsx (own reader: zipfile + XML)

def col_letters(n: int) -> str:
    s = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def col_index(ref: str) -> int:
    letters = re.match(r"[A-Z]+", ref).group()
    n = 0
    for ch in letters:
        n = n * 26 + ord(ch) - 64
    return n - 1


def _zip_read(z: zipfile.ZipFile, name: str) -> bytes:
    info = z.getinfo(name)
    if info.file_size > MAX_ZIP_MEMBER:
        raise ValueError(f"zip member too large: {name}")
    return z.read(name)


def _resolve_target(base_dir: str, target: str) -> str:
    if target.startswith("/"):
        return target.lstrip("/")
    parts = (base_dir + "/" + target).split("/")
    out: list[str] = []
    for p in parts:
        if p == "..":
            if out:
                out.pop()
        elif p and p != ".":
            out.append(p)
    return "/".join(out)


def read_xlsx(data: bytes) -> dict[str, list[tuple[int, list[str]]]]:
    """Sheet name -> rows (excel row number, cell strings). Values only: formulas give their cached value."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = set(z.namelist())
        shared: list[str] = []
        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(_zip_read(z, "xl/sharedStrings.xml"))
            for si in root.findall("s:si", NS):
                shared.append("".join(t.text or "" for t in si.iter(f"{{{NS['s']}}}t")))
        rels = {}
        if "xl/_rels/workbook.xml.rels" in names:
            for rel in ET.fromstring(_zip_read(z, "xl/_rels/workbook.xml.rels")).findall("rel:Relationship", NS):
                rels[rel.get("Id")] = _resolve_target("xl", rel.get("Target", ""))
        wb = ET.fromstring(_zip_read(z, "xl/workbook.xml"))
        sheets: dict[str, list[tuple[int, list[str]]]] = {}
        for sh in wb.findall("s:sheets/s:sheet", NS):
            target = rels.get(sh.get(f"{{{NS['r']}}}id"))
            if not target or target not in names:
                continue
            root = ET.fromstring(_zip_read(z, target))
            rows = []
            for r_i, row in enumerate(root.iter(f"{{{NS['s']}}}row"), start=1):
                rnum = int(row.get("r", r_i))
                vals: dict[int, str] = {}
                for pos, c in enumerate(row.findall("s:c", NS)):
                    ci = col_index(c.get("r")) if c.get("r") else pos
                    t = c.get("t", "n")
                    if t == "inlineStr":
                        val = "".join(x.text or "" for x in c.iter(f"{{{NS['s']}}}t"))
                    else:
                        ve = c.find("s:v", NS)
                        raw = ve.text if ve is not None and ve.text is not None else ""
                        if t == "s" and raw:
                            val = shared[int(raw)] if int(raw) < len(shared) else ""
                        elif t == "b":
                            val = "TRUE" if raw == "1" else "FALSE" if raw else ""
                        else:
                            val = raw
                    vals[ci] = val
                if vals:
                    rows.append((rnum, [vals.get(i, "") for i in range(max(vals) + 1)]))
            sheets[sh.get("name", target)] = rows
        return sheets


def _xml_text(s: str) -> str:
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def write_xlsx(sheets: dict[str, list[list[str]]]) -> bytes:
    """Minimal values-only workbook with inline strings. Used by the generator and by redact."""
    buf = io.BytesIO()
    names = list(sheets)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        def put(name: str, text: str) -> None:
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text)

        put("[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            + "".join(f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" '
                      'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                      for i in range(len(names)))
            + "</Types>")
        put("_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>')
        put("xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<workbook xmlns="{NS["s"]}" xmlns:r="{NS["r"]}"><sheets>'
            + "".join(f'<sheet name="{_xml_text(n)}" sheetId="{i + 1}" r:id="rId{i + 1}"/>' for i, n in enumerate(names))
            + "</sheets></workbook>")
        put("xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(f'<Relationship Id="rId{i + 1}" '
                      'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                      f'Target="worksheets/sheet{i + 1}.xml"/>' for i in range(len(names)))
            + "</Relationships>")
        for i, n in enumerate(names):
            rows_xml = []
            for r, row in enumerate(sheets[n], start=1):
                cells = "".join(
                    f'<c r="{col_letters(c)}{r}" t="inlineStr"><is><t xml:space="preserve">{_xml_text(str(val))}</t></is></c>'
                    for c, val in enumerate(row) if str(val) != "")
                rows_xml.append(f'<row r="{r}">{cells}</row>')
            put(f"xl/worksheets/sheet{i + 1}.xml",
                f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="{NS["s"]}"><sheetData>'
                + "".join(rows_xml) + "</sheetData></worksheet>")
    return buf.getvalue()


# ---------------------------------------------------------------- docx (own reader)

def _para_text(p: ET.Element) -> str:
    out = []
    for el in p.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "t":
            out.append(el.text or "")
        elif tag == "tab":
            out.append("\t")
        elif tag in ("br", "cr"):
            out.append("\n")
    return "".join(out)


def read_docx(data: bytes) -> list[str]:
    """Body paragraphs in order; each table row becomes one 'cell | cell' paragraph."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        root = ET.fromstring(_zip_read(z, "word/document.xml"))
    body = root.find("w:body", NS)
    paras: list[str] = []
    if body is None:
        return paras
    for child in body:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            paras.append(_para_text(child))
        elif tag == "tbl":
            for tr in child.iter(f"{{{NS['w']}}}tr"):
                cells = [" ".join(_para_text(p) for p in tc.iter(f"{{{NS['w']}}}p")) for tc in tr.findall("w:tc", NS)]
                paras.append(" | ".join(cells))
    return paras


def write_docx(paragraphs: list[str]) -> bytes:
    """Minimal docx used by the generator and tests."""
    buf = io.BytesIO()
    body = "".join(f'<w:p><w:r><w:t xml:space="preserve">{_xml_text(p)}</w:t></w:r></w:p>' for p in paragraphs)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        def put(name: str, text: str) -> None:
            z.writestr(zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0)), text)

        put("[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        put("_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/></Relationships>')
        put("word/document.xml",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{NS["w"]}"><w:body>{body}'
            "</w:body></w:document>")
    return buf.getvalue()


# ---------------------------------------------------------------- json

def json_leaves(obj, path: str = "$", keys: tuple = (), key: str = ""):
    """(path, last key, scalar value, key tuple) for every scalar leaf. List items inherit the parent key."""
    if isinstance(obj, dict):
        for k, val in obj.items():
            yield from json_leaves(val, f"{path}.{k}", (*keys, k), str(k))
    elif isinstance(obj, list):
        for i, val in enumerate(obj):
            yield from json_leaves(val, f"{path}[{i}]", (*keys, i), key)
    else:
        yield path, key, obj, keys


def _scalar(val) -> str | None:
    if val is None or isinstance(val, bool):
        return None
    return str(val)


def json_cells(obj, line: int | None = None, prefix: str = "$") -> list[Cell]:
    cells = []
    for path, key, val, keys in json_leaves(obj, prefix):
        s = _scalar(val)
        if s is None or not s.strip():
            continue
        column = re.sub(r"\[\d+\]", "[]", path)
        cells.append(Cell(s, column, key, path, line, None, None, keys))
    return cells


# ---------------------------------------------------------------- pdf (optional)

def read_pdf(data: bytes) -> list[str] | None:
    try:
        from pypdf import PdfReader  # optional extra
    except ImportError:
        return None
    reader = PdfReader(io.BytesIO(data))
    return [page.extract_text() or "" for page in reader.pages]


# ---------------------------------------------------------------- dispatch

def load(path: Path, display: str, max_bytes: int = 20 * 1024 * 1024) -> Document:
    ext = path.suffix.lower()
    try:
        size = path.stat().st_size
    except OSError as e:
        return Document(display, ext, skipped=f"unreadable: {e.__class__.__name__}")
    if size > max_bytes:
        return Document(display, ext, skipped=f"larger than {max_bytes} bytes")
    data = path.read_bytes()
    doc = Document(display, ext.lstrip(".") or "text")
    try:
        if ext in TABLE_EXTS:
            doc.cells = table_cells(read_csv_rows(decode(data), "\t" if ext == ".tsv" else ","))
        elif ext == ".xlsx":
            doc.kind = "xlsx"
            for sheet, rows in read_xlsx(data).items():
                doc.cells += table_cells(rows, sheet, lambda ci, h: f"{col_letters(ci)} ({h.split('#')[0]})")
        elif ext == ".docx":
            doc.segments = [TextSegment(p, i, f"paragraph {i}", "paragraph")
                            for i, p in enumerate(read_docx(data), start=1) if p.strip()]
        elif ext == ".pdf":
            pages = read_pdf(data)
            if pages is None:
                doc.skipped = "pdf support needs the optional extra: pip install pii-scan[pdf]"
            else:
                doc.segments = [TextSegment(t, i, f"page {i}", "page") for i, t in enumerate(pages, start=1) if t.strip()]
        elif ext == ".json":
            doc.cells = json_cells(json.loads(decode(data)))
        elif ext in (".jsonl", ".ndjson"):
            doc.kind = "jsonl"
            for i, line in enumerate(decode(data).splitlines(), start=1):
                if not line.strip():
                    continue
                try:
                    doc.cells += json_cells(json.loads(line), i, f"[{i}]")
                except json.JSONDecodeError:
                    doc.segments.append(TextSegment(line, i))
        else:
            if looks_binary(data):
                return Document(display, ext, skipped="binary")
            doc.kind = "text"
            doc.segments = [TextSegment(decode(data), 1)]
    except (zipfile.BadZipFile, ET.ParseError, KeyError, ValueError, json.JSONDecodeError) as e:
        doc.skipped = f"could not parse: {e.__class__.__name__}"
    except Exception as e:  # noqa: BLE001  one bad file must not stop a folder scan
        doc.skipped = f"reader error: {e.__class__.__name__}"
    return doc
