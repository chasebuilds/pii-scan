"""Own XLSX and DOCX readers, CSV and JSON cell extraction, and file loading."""

import io
import zipfile

from pii_scan import readers
from pii_scan.readers import col_index, col_letters, read_docx, read_xlsx, write_docx, write_xlsx


def test_column_letters_roundtrip():
    for n in (0, 25, 26, 51, 52, 701, 702):
        assert col_index(col_letters(n) + "7") == n
    assert col_letters(0) == "A" and col_letters(26) == "AA" and col_letters(702) == "AAA"


def test_xlsx_writer_reader_roundtrip():
    data = write_xlsx({"People": [["name", "email"], ["Amara Okafor", "a.okafor@example.com"]], "Empty": []})
    sheets = read_xlsx(data)
    assert sheets["People"] == [(1, ["name", "email"]), (2, ["Amara Okafor", "a.okafor@example.com"])]
    assert sheets["Empty"] == []


def _hand_built_xlsx() -> bytes:
    """A workbook the way Excel writes it: shared strings, numbers, booleans, gaps, a ../ relationship target."""
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/workbook.xml", f'<workbook xmlns="{ns}" xmlns:r="{rns}"><sheets>'
                   '<sheet name="Data" sheetId="1" r:id="rId9"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels",
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId9" Type="x" Target="./worksheets/../worksheets/s1.xml"/></Relationships>')
        z.writestr("xl/sharedStrings.xml", f'<sst xmlns="{ns}"><si><t>phone</t></si><si><r><t>(212) </t></r>'
                   '<r><t>555-0142</t></r></si><si><t>active</t></si></sst>')
        z.writestr("xl/worksheets/s1.xml", f'<worksheet xmlns="{ns}"><sheetData>'
                   '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>2</v></c></row>'
                   '<row r="4"><c r="A4" t="s"><v>1</v></c><c r="B4"><v>42.5</v></c><c r="C4" t="b"><v>1</v></c></row>'
                   '</sheetData></worksheet>')
    return buf.getvalue()


def test_xlsx_shared_strings_rich_text_numbers_booleans_and_gaps():
    sheets = read_xlsx(_hand_built_xlsx())
    assert sheets["Data"] == [(1, ["phone", "", "active"]), (4, ["(212) 555-0142", "42.5", "TRUE"])]


def test_xlsx_cells_carry_excel_row_numbers(tmp_path):
    p = tmp_path / "book.xlsx"
    p.write_bytes(_hand_built_xlsx())
    doc = readers.load(p, "book.xlsx")
    phone = next(c for c in doc.cells if c.header == "phone")
    assert (phone.sheet, phone.row, phone.line, phone.field) == ("Data", 4, 4, "A (phone)")


def test_docx_roundtrip_and_tables():
    w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    body = (f'<w:document xmlns:w="{w}"><w:body>'
            '<w:p><w:r><w:t>Patient:</w:t></w:r><w:r><w:tab/><w:t>Amara Okafor</w:t></w:r></w:p>'
            '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Name</w:t></w:r></w:p></w:tc>'
            '<w:tc><w:p><w:r><w:t>Lucas Brennan</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
            '<w:p><w:r><w:t>line one</w:t><w:br/><w:t>line two</w:t></w:r></w:p></w:body></w:document>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", body)
    assert read_docx(buf.getvalue()) == ["Patient:\tAmara Okafor", "Name | Lucas Brennan", "line one\nline two"]
    assert read_docx(write_docx(["a & b", "<c>"])) == ["a & b", "<c>"]


def test_csv_line_numbers_with_multiline_cell(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text('name,note\nAmara Okafor,"two\nlines"\nLucas Brennan,ok\n', encoding="utf-8")
    doc = readers.load(p, "x.csv")
    lines = {c.value: c.line for c in doc.cells}
    assert lines["Amara Okafor"] == 2 and lines["Lucas Brennan"] == 4


def test_json_leaves_inherit_list_parent_key(tmp_path):
    p = tmp_path / "x.json"
    p.write_text('{"people": [{"email": "a@example.com", "phones": ["(212) 555-0142"]}], "ok": true}', encoding="utf-8")
    doc = readers.load(p, "x.json")
    cols = {c.column: c.header for c in doc.cells}
    assert cols == {"$.people[].email": "email", "$.people[].phones[]": "phones"}


def test_unsupported_and_broken_files_are_skipped(tmp_path):
    bad = tmp_path / "broken.xlsx"
    bad.write_bytes(b"not a zip")
    assert readers.load(bad, "broken.xlsx").skipped.startswith("could not parse")
    binary = tmp_path / "blob.txt"
    binary.write_bytes(b"\x00\x01\x02" * 10)
    assert readers.load(binary, "blob.txt").skipped == "binary"


def test_pdf_skipped_without_pypdf(tmp_path, monkeypatch):
    p = tmp_path / "doc.pdf"
    p.write_bytes(b"%PDF-1.4 minimal")
    monkeypatch.setattr(readers, "read_pdf", lambda data: None)
    assert "pip install" in readers.load(p, "doc.pdf").skipped


def test_utf16_text_is_decoded(tmp_path):
    p = tmp_path / "u.txt"
    p.write_bytes("Email: a.okafor@example.com".encode("utf-16"))
    assert "a.okafor@example.com" in readers.load(p, "u.txt").segments[0].text
