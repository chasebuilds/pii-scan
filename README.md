# pii-scan

Offline discovery of personal data in the files a small business shares or stores: CSV, XLSX, DOCX, PDF text, TXT, JSON and logs. It tells you which files hold card numbers, SSNs, bank details, birth dates, contact details and similar data, where they are, and how sure it is, without printing the values.

It is a companion to [secretscan](https://github.com/chasebuilds/secretscan), which finds credentials. This tool finds personal data.

![HTML report: heatmap of files by PII type](docs/report.png)

*The HTML report on the synthetic demo corpus. Every value in it is masked. More views: [findings list](docs/report-findings.png).*

## What it does

- **One validator per detector.** Luhn plus issuer ranges for cards, SSA structure rules for SSNs, IRS ranges for ITINs, the 3-7-1 checksum for routing numbers, MOD 97 plus country lengths for IBANs, NANP and E.164 rules for phones.
- **Context scoring.** Keywords near the match, column headers, whole-column agreement, and penalties for placeholders (`4111 1111 1111 1111`, `123-45-6789`, "e.g."), role mailboxes and documented test values. Each finding gets a confidence and the reasons behind it.
- **Column classification.** A table column is classified from its header plus a sample of up to 200 values, with the share that validates.
- **Masked by default.** Reports show the type, a masked form and the location. Full values never go into a report file.
- **Redaction.** `pii-scan redact` writes a copy with values replaced by `[SSN]`, `[CARD]` and similar tokens.
- **Outputs.** Text, JSON, SARIF 2.1.0, a data inventory CSV, and a self-contained HTML report.
- **Stdlib only.** Its own XLSX and DOCX readers (zipfile + XML). PDF text needs the optional `pypdf` extra.
- **No network.** Nothing leaves the machine.

## Install

```bash
pip install .            # core, no dependencies
pip install ".[pdf]"     # adds PDF text extraction through pypdf
pip install -e ".[dev]"  # tests and ruff
```

Python 3.11 or newer.

## Quick start

```bash
pii-scan generate demo                     # synthetic corpus in demo/corpus, labels in demo/labels.json
pii-scan scan demo/corpus --include-test-values
pii-scan scan demo/corpus --include-test-values -f html -o report.html
```

The demo corpus is built only from documented test ranges (test card numbers, the SSA advertising block, 555-01xx phones, example.com), which the scanner treats as placeholders unless you pass `--include-test-values`.

Sample text output:

```
clinic/intake_notes_1.txt  (36 findings)
  low    name            E. L.                        conf 0.60  line 2
  medium dob             **/**/****                   conf 0.60  line 3
  high   medical_id      ***8058                      conf 0.60  line 4
  low    phone           ********45                   conf 0.90  line 5
  medium address         **** C*** ...                conf 0.97  line 6
```

## Commands

| command | what it does |
|---|---|
| `pii-scan scan PATH...` | Scan files or folders. `-f text\|json\|sarif\|html\|csv`, `-o FILE`, `-x GLOB` (repeatable), `--min-confidence 0.5`, `--only ssn,card`, `--fail-on high` |
| `pii-scan redact PATH... -o OUT` | Write redacted copies (CSV, TSV, XLSX, TXT/LOG, JSON, JSON Lines). The source is never modified |
| `pii-scan inventory PATH... -o inventory.csv` | Data inventory: per file, which PII types, how many, which columns |
| `pii-scan rules [--format md]` | The detector table below |
| `pii-scan generate OUTDIR` | Synthetic labeled corpus for demos and evaluation |

Other scan options:

- `--reveal` prints full values to the terminal with a warning. It is refused for any report format or `-o` file.
- `--include-test-values` treats documented test values as real hits (useful for demos and DLP canaries).
- `--no-context` turns off context scoring (the ablation used in the evaluation).
- `--write-baseline FILE` records current findings; `--baseline FILE` keeps them quiet on later runs.

Folders like `.git`, `node_modules` and `.venv` are skipped by default. Supported extensions: `.csv .tsv .xlsx .docx .pdf .json .jsonl .ndjson .txt .log .md` and a few other text formats.

### Suppression

- Inline: put `pii-scan: ignore` on the line (or in any cell of a table row) to skip it, or `pii-scan: ignore[email,phone]` to skip only those types.
- Baseline: `pii-scan scan . --write-baseline .pii-scan-baseline.json`, then `pii-scan scan . --baseline .pii-scan-baseline.json`. Fingerprints are built from detector, file, column, masked value and occurrence index, never from a hash of the raw value (a hash of a 9-digit SSN can be brute-forced), so the baseline file holds no personal data beyond what the masked report shows.

## Detectors

| id | detects | severity | method | confidence | source |
|---|---|---|---|---|---|
| `card` | Payment card number (PAN) | high | Luhn check digit plus issuer (IIN) ranges and lengths for Visa, Mastercard, Amex, Discover, Diners, JCB, UnionPay | base 0.80, max 0.97 | ISO/IEC 7812-1; PCI DSS scope |
| `ssn` | US Social Security number | high | SSA structure: area not 000, 666 or 900-999, group not 00, serial not 0000; known advertising numbers rejected. Undashed 9-digit runs need context | base 0.70, max 0.97 | SSA, Social Security Number Randomization |
| `itin` | US Individual Taxpayer Identification Number | high | Starts with 9, digits 4-5 in 50-65, 70-88, 90-92 or 94-99 | base 0.65, max 0.97 | IRS ITIN guidance |
| `aba_routing` | ABA routing transit number | medium | 3-7-1 checksum and Federal Reserve prefix; needs context because 1 in 10 random 9-digit numbers pass | base 0.40, needs context | ABA check digit |
| `bank_account` | Bank account number | high | 6-17 digits, only next to a valid routing number or account keywords; no checksum exists | base 0.35, needs context | none |
| `iban` | IBAN | high | MOD 97-10 check digits plus the registered length for 37 countries | base 0.85, max 0.97 | ISO 13616-1, ISO 7064, SWIFT IBAN Registry |
| `email` | Email address | low | RFC 5322 shape (simplified); role mailboxes such as `support@` score lower | base 0.85, max 0.97 | RFC 5322, RFC 2606 |
| `phone` | Phone number | low | NANP rules (NPA and NXX start 2-9, not N11) or E.164 | base 0.60, max 0.97 | ITU-T E.164, NANP |
| `ipv4` | IPv4 address | low | Loopback, unspecified, multicast, reserved and netmask-like values rejected | base 0.55, **max 0.65** | RFC 791; GDPR recital 30 |
| `ipv6` | IPv6 address | low | Standard library parse; loopback, link-local and multicast rejected | base 0.55, **max 0.65** | RFC 4291 |
| `dob` | Date of birth | medium | A real calendar date, only next to birth keywords or under a birth-date header | base 0.30, needs context | none |
| `passport` | US passport number | high | 9 digits, or a letter and 8 digits, plus a passport keyword or header. Pattern and context only | base 0.30, **max 0.75**, needs context | none |
| `drivers_license` | US driver's license number | medium | Generic state formats plus a license keyword or header. Pattern and context only | base 0.30, **max 0.75**, needs context | none |
| `address` | US postal address | medium | Heuristic: house number, street name, USPS suffix, optional unit, optional city/state/ZIP | base 0.50 (+0.20 with ZIP) | USPS Publication 28 |
| `name` | Person name | low | Only after a label (`Patient:`, `Name:`, `Dear`) or under a header such as `first_name`. No general name detection | base 0.30, max 0.85, needs context | none |
| `medical_id` | Medical record or member ID | high | Only after MRN, member ID, patient ID or policy keywords or headers | base 0.30, needs context | 45 CFR 164.514(b)(2) |

IP addresses are always low-confidence personal data: context cannot tell a home connection from a server. Passport and license numbers have no public check digit, so their confidence is capped. Run `pii-scan rules --format md` for the live table.

### How confidence is computed

Start from the detector's base (the chance a validated match is personal data with no other evidence), then:

| signal | effect |
|---|---|
| positive keyword on the same line, within the window (e.g. `SSN`, `card`, `DOB`) | +0.30 |
| matching column header (e.g. `ssn`, `card_number`, `first_name`) | +0.35 |
| next to a valid routing number (account numbers only) | +0.30 |
| the whole column was classified as this type | +0.10 |
| a non-PII keyword is closer than any positive one (`order`, `invoice`, `part`, `version`) | -0.40 |
| non-PII header (`order_id`, `sku`, `invoice_number`) | -0.40 |
| placeholder wording nearby (`e.g.`, `sample`, `format`) | capped at 0.30 |
| dummy value (one digit repeated, `123456789`, published example IBANs, `jane.doe@`) | capped at 0.15 |
| role mailbox (`support@`, `billing@`) | capped at 0.30 |
| documented test value without `--include-test-values` | capped at 0.25 |

Detectors marked "needs context" are dropped unless a keyword, header or (for accounts) a routing number is present. When two types claim the same span (a bare 9-digit number can be an SSN, a passport or a routing number), the one with the closest keyword wins. The default report threshold is 0.5.

## Outputs

- **Text**: grouped by file, masked, with a summary line.
- **JSON**: findings (masked), column classifications, skipped files, summary.
- **SARIF 2.1.0**: one rule per detector, relative URIs, line regions for text and table rows, `partialFingerprints` for deduplication in code scanning.
- **Inventory CSV**: one row per file and PII type with count, severity, max confidence, columns and sample locations. The shape a privacy team uses for a record of processing.
- **HTML**: a single self-contained file (no external fonts, scripts or images) with a heatmap of files by PII type as inline SVG, a filterable findings list, column classifications and the inventory.

Masking: last 4 digits for cards, accounts and IDs; `***-**-1234` for SSNs; first and last characters of the local part for emails (`m***7@e***.com`); initials for names; everything starred for birth dates.

## Evaluation

`python eval/run_eval.py` generates a labeled synthetic corpus for two seeds, scans it with and without context scoring, and writes [eval/results.md](eval/results.md).

**Read this before the numbers.** The data is synthetic, and one author wrote both the generator and the detectors. The main corpus scores mostly show that the detectors agree with the generator. A few rules were adjusted after looking at development-seed errors, and the held-out seed reuses the same templates with new random values, so it is not an independent test. The hard-case files were written afterwards in formats the detectors were not built for, and no rule was changed to fit them; that row is the most realistic one.

| corpus and model | findings | precision | recall | F1 |
|---|---:|---:|---:|---:|
| main, held-out seed: full model (threshold 0.5) | 2471 | 1.000 | 0.986 | 0.993 |
| main, held-out seed: pattern + validator only | 3328 | 0.656 | 0.871 | 0.749 |
| hard cases: full model | 72 | 0.833 | 0.455 | 0.588 |
| hard cases: pattern + validator only | 144 | 0.417 | 0.455 | 0.435 |

The ablation shows what context scoring buys: with only patterns and validators, precision drops from 1.00 to 0.66 on the main corpus, mostly because label-dependent detectors (names, birth dates, passport, license, member and account numbers) fire on any matching shape. Per-detector precision without context ranges from 0.20 (`medical_id`) and 0.31 (`bank_account`) to 1.00 (`address`, `ipv6`); see the results file.

Column classification on the held-out seed: 165 of 168 columns correct (0.982) with header plus values, 117 of 168 (0.696) from values alone. The three misses are a `contractor` column of names, a header the alias list does not cover.

Hard-case misses are the expected ones: names without a label, PO boxes, a card number split across two lines, dotted European dates, an email written as `name dot surname at example dot com`, and a UK mobile without `+44`. The false positives are phone-shaped ticket references that sit next to the word "call".

## Limits

- **Names and addresses are heuristics.** Names are found only after a label or under a name header; there is no general name detection. Addresses need a house number and a USPS street suffix, so PO boxes, rural routes and non-US formats are missed.
- **US-centric** beyond IBANs and cards: SSN, ITIN, routing, passport, license and address rules are US formats. Phones cover NANP and E.164 with a leading `+`.
- **No OCR and no image scanning.** Scanned PDFs without a text layer, images and screenshots are invisible. PDF text needs the `pypdf` extra; without it PDFs are listed as skipped.
- XLSX is read as stored values: dates formatted in Excel arrive as serial numbers, and 16-digit numbers stored as numbers have already lost digits in Excel. Formulas give their cached value. Redacted XLSX files are rewritten as values-only workbooks (formatting is not kept).
- DOCX: body paragraphs and tables only; headers, footers, comments and tracked changes are not read.
- Context windows stop at line ends, so a label on the line above a value is not seen.
- **Not legal or compliance advice.** The inventory can support GDPR or CCPA data mapping (records of processing, data subject request scoping) as general information only. Whether something is personal data, and what you must do about it, depends on your situation and jurisdiction.

## Data handling

- Reports, baselines and the HTML page contain masked values only. Tests check that no raw value appears in text, JSON, SARIF, HTML or CSV output.
- `--reveal` works only for text printed to a terminal.
- Treat report files as sensitive anyway: file names, column names and the last 4 digits are still information.

## Development

```bash
pip install -e ".[dev,pdf]"
ruff check .
pytest -q
python eval/run_eval.py
```

Test fixtures use only documented test or never-issued ranges: processor test card numbers, the SSA advertising block 987-65-4320 to 987-65-4329, structurally invalid SSNs, 555-0100 to 555-0199 phones, RFC 5737 and RFC 3849 documentation IPs, and example.com emails.

## Related projects

- [k-anon](https://github.com/chasebuilds/k-anon): dataset de-identification with k-anonymity, l-diversity and re-identification risk

## License

MIT, see [LICENSE](LICENSE).
