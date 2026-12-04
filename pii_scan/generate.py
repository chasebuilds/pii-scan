"""Synthetic corpus generator with ground-truth labels.

Every value is fake. Where a validator needs a structurally valid value, the generator uses documented test
ranges so no real identifier can appear:

* cards: published payment-processor test PANs (``detectors.TEST_PANS``);
* SSNs: only the SSA advertising block 987-65-4320..4329 (never issued; 4321 skipped as a cliche);
* phones: NANP 555-0100..0199 (reserved for fiction) and Ofcom drama numbers +44 20 7946 0xxx;
* IPs: documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32;
* emails: example.com only;
* IBANs: random BBANs for fictional bank codes with computed MOD 97 check digits.

ITINs, routing numbers, account, passport, license and member numbers are random structurally valid strings.
Scanning the corpus for evaluation needs ``--include-test-values`` because these test ranges are otherwise
treated as placeholders.

Hard negatives (unlabeled on purpose): Luhn-valid order ids, phone-shaped part numbers, dates that are not
birth dates, version strings, role mailboxes, template placeholders and invalid 9xx tax ids.
"""

from __future__ import annotations

import datetime as dt
import json
import random
from collections import defaultdict
from pathlib import Path

from .detectors import TEST_PANS, is_dummy
from .readers import write_docx, write_xlsx
from .validators import card_valid, iban_check_digits, luhn_ok

FIRST = """Amara Lucas Priya Mateo Hana Omar Sofia Daniel Mei Tomas Aisha Noah Elena Kofi Grace Ravi Lena Diego Yuki
Samuel Nadia Felix Imani Owen Zara Leo Ines Marcus Talia Ezra Freya Joaquin Anika Rowan Selma Hugo""".split()
LAST = """Okafor Brennan Varga Lindqvist Moreau Takahashi Castillo Novak Adeyemi Halloran Petrov Nakamura Fischer
Mendoza Osei Kowalski Delgado Haddad Sorensen Ibarra Whitlock Achterberg Quintero Marsh Rahimi Ferraro Lindgren
Abernathy Kaur Duval Strand Okonkwo Vance Pellegrini""".split()
STREETS = "Maple Cedar Juniper Willow Harbor Orchard Lakeview Birch Summit Meadow Ridge Aspen Elm Hollow Granite".split()
SUFFIXES = "Street Avenue Road Lane Drive Court Way Place Terrace".split()
CITIES = "Fairhaven Riverton Millbrook Oakdale Brookfield Lakewood Ashford Glenview Westbury Clearwater".split()
STATES = "OH IN IL WA OR CO AZ NM MN WI MI PA NY VT ME".split()
COMPANIES = "Northwind Supply,Bluepeak Outfitters,Harbor Lane Bakery,Kettle and Spoon,Brightline Dental".split(",")
CONDITIONS = "seasonal allergies,a sprained ankle,a routine physical,lower back pain,a follow-up visit".split(",")

GOOD_PANS = sorted(p for p in TEST_PANS if card_valid(p) and not is_dummy("card", p))
SSA_EXAMPLES = [f"98765432{i}" for i in range(10) if i != 1]
IBAN_SHAPES = {"DE": (18, False), "FR": (23, False), "NL": (14, True), "ES": (20, False), "IT": (23, True),
               "BE": (12, False), "AT": (16, False), "GB": (18, True), "PL": (24, False), "IE": (18, True)}
_ITIN_GROUPS = list(range(70, 89))
_ABA_PREFIXES = list(range(1, 13)) + list(range(21, 33)) + list(range(61, 73))


class Labels:
    def __init__(self) -> None:
        self.pii: dict[str, list[dict]] = defaultdict(list)
        self.columns: dict[str, list[dict]] = defaultdict(list)

    def add(self, file: str, kind: str, value: str) -> str:
        self.pii[file].append({"type": kind, "value": value})
        return value

    def col(self, file: str, column: str, expected: str | None, sheet: str | None = None) -> None:
        self.columns[file].append({"sheet": sheet, "column": column, "expected": expected})


class Fake:
    def __init__(self, seed: int) -> None:
        self.r = random.Random(seed)

    def first(self) -> str:
        return self.r.choice(FIRST)

    def last(self) -> str:
        return self.r.choice(LAST)

    def full(self) -> str:
        return f"{self.first()} {self.last()}"

    def email(self, first: str, last: str) -> str:
        style = self.r.randrange(3)
        local = (f"{first[0]}.{last}" if style == 0 else f"{first}.{last}{self.r.randrange(2, 99)}" if style == 1
                 else f"{first}{last[0]}{self.r.randrange(10, 999)}")
        return local.lower() + "@example.com"

    def phone(self) -> str:
        line = f"01{self.r.randrange(0, 100):02d}"
        npa = self.r.choice(["212", "312", "415", "503", "614", "720", "802", "919"])
        if self.r.random() < 0.12:
            return f"+44 20 7946 0{self.r.randrange(0, 1000):03d}"
        fmt = self.r.randrange(4)
        return [f"({npa}) 555-{line}", f"{npa}-555-{line}", f"{npa}.555.{line}", f"+1 {npa} 555 {line}"][fmt]

    def card(self) -> str:
        p = self.r.choice(GOOD_PANS)
        if self.r.random() < 0.35 or len(p) in (13, 19):
            return p
        sep = self.r.choice([" ", "-"])
        if len(p) == 16:
            return sep.join(p[i:i + 4] for i in range(0, 16, 4))
        if len(p) == 15:
            return f"{p[:4]}{sep}{p[4:10]}{sep}{p[10:]}"
        return f"{p[:4]}{sep}{p[4:10]}{sep}{p[10:]}" if len(p) == 14 else p

    def ssn(self, dashed: bool = True) -> str:
        d = self.r.choice(SSA_EXAMPLES)
        return f"{d[:3]}-{d[3:5]}-{d[5:]}" if dashed else d

    def itin(self) -> str:
        return f"9{self.r.randrange(0, 100):02d}-{self.r.choice(_ITIN_GROUPS)}-{self.r.randrange(1000, 10000)}"

    def bad_tax_id(self) -> str:
        """9xx with a group outside every ITIN range: neither a valid SSN nor a valid ITIN."""
        return f"9{self.r.randrange(0, 100):02d}-{self.r.randrange(10, 50)}-{self.r.randrange(1000, 10000)}"

    def aba(self) -> str:
        while True:
            head = f"{self.r.choice(_ABA_PREFIXES):02d}" + "".join(str(self.r.randrange(10)) for _ in range(6))
            n = [int(c) for c in head]
            partial = 3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5])
            out = head + str((10 - partial % 10) % 10)
            if not is_dummy("aba_routing", out):
                return out

    def digits(self, n: int) -> str:
        while True:
            s = str(self.r.randrange(1, 10)) + "".join(str(self.r.randrange(10)) for _ in range(n - 1))
            if not is_dummy("bank_account", s):
                return s

    def iban(self) -> str:
        cc = self.r.choice(sorted(IBAN_SHAPES))
        n, letters = IBAN_SHAPES[cc]
        bank = "".join(self.r.choice("QXZ") for _ in range(4)) if letters else ""
        bban = bank + "".join(str(self.r.randrange(10)) for _ in range(n - len(bank)))
        s = cc + iban_check_digits(cc, bban) + bban
        return " ".join(s[i:i + 4] for i in range(0, len(s), 4)) if self.r.random() < 0.6 else s

    def ipv4(self) -> str:
        net = self.r.choice(["192.0.2", "198.51.100", "203.0.113"])
        return f"{net}.{self.r.randrange(1, 255)}"

    def ipv6(self) -> str:
        groups = [f"{self.r.randrange(1, 0xffff):x}" for _ in range(4)]
        return "2001:db8:" + ":".join(groups[:3]) + "::" + groups[3]

    def date(self, y0: int, y1: int) -> dt.date:
        start = dt.date(y0, 1, 1).toordinal()
        return dt.date.fromordinal(self.r.randrange(start, dt.date(y1, 12, 28).toordinal()))

    def fmt_date(self, d: dt.date) -> str:
        style = self.r.randrange(3)
        return [d.isoformat(), f"{d.month:02d}/{d.day:02d}/{d.year}", d.strftime("%B ") + f"{d.day}, {d.year}"][style]

    def dob(self) -> str:
        return self.fmt_date(self.date(1950, 2004))

    def other_date(self) -> str:
        return self.date(2019, 2025).isoformat() if self.r.random() < 0.6 else self.fmt_date(self.date(1980, 2025))

    def passport(self) -> str:
        return self.digits(9) if self.r.random() < 0.6 else self.r.choice("ACEHKMNPRT") + self.digits(8)

    def dl(self) -> str:
        return self.r.choice("BDFGHJKLMSTW") + self.digits(self.r.choice([7, 8, 12]))

    def mrn(self) -> str:
        return self.digits(8) if self.r.random() < 0.5 else "MRN-" + self.digits(7)

    def member_id(self) -> str:
        return self.r.choice(["HPX", "BCA", "UMR", "KZ"]) + "-" + self.digits(9)

    def street(self) -> str:
        unit = f", Apt {self.r.randrange(1, 40)}" if self.r.random() < 0.25 else ""
        return f"{self.r.randrange(10, 9999)} {self.r.choice(STREETS)} {self.r.choice(SUFFIXES)}{unit}"

    def city_line(self) -> tuple[str, str, str]:
        return self.r.choice(CITIES), self.r.choice(STATES), f"{self.r.randrange(10000, 99999):05d}"

    def full_address(self) -> str:
        c, s, z = self.city_line()
        return f"{self.street()}, {c}, {s} {z}"

    def luhn_order_id(self) -> str:
        """16 digits that pass Luhn but start with 1, 7, 8 or 9, so no card brand owns the prefix."""
        while True:
            s = self.r.choice("1789") + "".join(str(self.r.randrange(10)) for _ in range(15))
            if luhn_ok(s):
                return s

    def part_number(self) -> str:
        """Phone-shaped part number: a valid NANP shape but not a 555-01xx test number."""
        r = self.r
        return f"{r.randrange(2, 10)}{r.randrange(10)}{r.randrange(2, 10)}-{r.randrange(200, 999)}-{r.randrange(1000, 9999)}"


# ---------------------------------------------------------------- file builders

def _csv(rows: list[list[str]]) -> str:
    import csv
    import io
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    return buf.getvalue()


def crm_csv(f: Fake, L: Labels, name: str, n: int = 30) -> str:
    header = ["customer_id", "first_name", "last_name", "email", "phone", "street_address", "city", "state", "zip",
              "signup_date", "card_number", "order_id", "notes"]
    expected = [None, "name", "name", "email", "phone", "address", None, None, None, None, "card", None, None]
    for h, e in zip(header, expected, strict=True):
        L.col(name, h, e)
    rows = [header]
    for i in range(n):
        fi, la = f.first(), f.last()
        c, s, z = f.city_line()
        note = ""
        roll = f.r.random()
        if roll < 0.15:
            note = f"Prefers text at {L.add(name, 'phone', f.phone())}"
        elif roll < 0.3:
            note = f"Asked about part {f.part_number()} restock"
        elif roll < 0.4:
            note = "Paid with card on file, receipt sent"
        rows.append([f"C{10000 + i}", L.add(name, "name", fi), L.add(name, "name", la), L.add(name, "email", f.email(fi, la)),
                     L.add(name, "phone", f.phone()), L.add(name, "address", f.street()), c, s, z, f.other_date(),
                     L.add(name, "card", f.card()), f.luhn_order_id(), note])
    return _csv(rows)


def customers_xlsx(f: Fake, L: Labels, name: str, n: int = 25) -> bytes:
    header = ["Full Name", "Email Address", "Mobile", "Date of Birth", "IBAN", "Last Login IP", "Company", "Product SKU",
              "Renewal Date"]
    expected = ["name", "email", "phone", "dob", "iban", "ipv4", None, None, None]
    for h, e in zip(header, expected, strict=True):
        L.col(name, h, e, "Customers")
    rows = [header]
    for _ in range(n):
        fi, la = f.first(), f.last()
        rows.append([L.add(name, "name", f"{fi} {la}"), L.add(name, "email", f.email(fi, la)), L.add(name, "phone", f.phone()),
                     L.add(name, "dob", f.dob()), L.add(name, "iban", f.iban()), L.add(name, "ipv4", f.ipv4()),
                     f.r.choice(COMPANIES), f.part_number(), f.other_date()])
    return write_xlsx({"Customers": rows})


def hr_xlsx(f: Fake, L: Labels, name: str, n: int = 20) -> bytes:
    header = ["employee_id", "full_name", "ssn", "date_of_birth", "hire_date", "home_address", "routing_number",
              "account_number", "passport_number", "drivers_license", "personal_email", "mobile"]
    expected = [None, "name", "ssn", "dob", None, "address", "aba_routing", "bank_account", "passport", "drivers_license",
                "email", "phone"]
    for h, e in zip(header, expected, strict=True):
        L.col(name, h, e, "Staff")
    rows = [header]
    for i in range(n):
        fi, la = f.first(), f.last()
        rows.append([f"E{2000 + i}", L.add(name, "name", f"{fi} {la}"), L.add(name, "ssn", f.ssn()), L.add(name, "dob", f.dob()),
                     f.other_date(), L.add(name, "address", f.full_address()), L.add(name, "aba_routing", f.aba()),
                     L.add(name, "bank_account", f.digits(f.r.choice([8, 10, 12]))),
                     L.add(name, "passport", f.passport()) if f.r.random() < 0.6 else "",
                     L.add(name, "drivers_license", f.dl()), L.add(name, "email", f.email(fi, la)),
                     L.add(name, "phone", f.phone())])
    c_header = ["contractor", "tax_id", "rate", "start_date"]
    for h, e in zip(c_header, ["name", "itin", None, None], strict=True):
        L.col(name, h, e, "Contractors")
    crow = [c_header]
    for _ in range(max(6, n // 3)):
        tax = L.add(name, "itin", f.itin()) if f.r.random() < 0.8 else f.bad_tax_id()
        crow.append([L.add(name, "name", f.full()), tax, f"{f.r.randrange(30, 120)}.00", f.other_date()])
    return write_xlsx({"Staff": rows, "Contractors": crow})


def support_log(f: Fake, L: Labels, name: str, n: int = 80) -> str:
    lines = []
    t = dt.datetime(2025, 3, 4, 8, 0, 0)
    for _ in range(n):
        t += dt.timedelta(seconds=f.r.randrange(5, 400))
        ts = t.strftime("%Y-%m-%dT%H:%M:%SZ")
        fi, la = f.first(), f.last()
        roll = f.r.random()
        if roll < 0.25:
            lines.append(f"{ts} INFO login ok user={L.add(name, 'email', f.email(fi, la))} "
                         f"client_ip={L.add(name, 'ipv4', f.ipv4())}")
        elif roll < 0.33:
            lines.append(f"{ts} INFO login ok client_ip={L.add(name, 'ipv6', f.ipv6())} session={f.r.randrange(10**6, 10**7)}")
        elif roll < 0.43:
            lines.append(f"{ts} WARN ticket=TCK-{f.r.randrange(10000, 99999)} caller phone {L.add(name, 'phone', f.phone())} "
                         "asked for a callback")
        elif roll < 0.48:
            lines.append(f"{ts} WARN agent pasted payment card {L.add(name, 'card', f.card())} into chat, flagged for review")
        elif roll < 0.56:
            lines.append(f"{ts} INFO service started version {f.r.randrange(1, 12)}.{f.r.randrange(0, 9)}."
                         f"{f.r.randrange(0, 20)}.{f.r.randrange(1, 200)} build {f.r.randrange(100, 999)}")
        elif roll < 0.64:
            lines.append(f"{ts} INFO inventory sync part {f.part_number()} qty {f.r.randrange(1, 50)}")
        elif roll < 0.70:
            lines.append(f"{ts} INFO order {f.luhn_order_id()} status=shipped")
        elif roll < 0.75:
            lines.append(f"{ts} INFO mail relay to support@example.com queued id={f.r.randrange(10**8, 10**9)}")
        elif roll < 0.80:
            lines.append(f"{ts} DEBUG device mac 00:1a:2b:{f.r.randrange(16, 255):02x}:4d:5e heartbeat")
        elif roll < 0.85:
            lines.append(f"{ts} INFO password reset requested for {L.add(name, 'email', f.email(fi, la))}")
        else:
            lines.append(f"{ts} INFO healthcheck ok latency_ms={f.r.randrange(3, 90)}")
    return "\n".join(lines) + "\n"


def invoices_json(f: Fake, L: Labels, name: str, n: int = 15) -> str:
    cols = {"$[].invoice_number": None, "$[].invoice_date": None, "$[].order_number": None, "$[].bill_to.name": "name",
            "$[].bill_to.email": "email", "$[].bill_to.phone": "phone", "$[].bill_to.address": "address",
            "$[].items[].sku": None, "$[].items[].qty": None, "$[].items[].price": None, "$[].payment.method": None}
    out = []
    for i in range(n):
        fi, la = f.first(), f.last()
        if f.r.random() < 0.5:
            pay = {"method": "card", "card_number": L.add(name, "card", f.card())}
            cols["$[].payment.card_number"] = "card"
        else:
            pay = {"method": "wire", "iban": L.add(name, "iban", f.iban())}
            cols["$[].payment.iban"] = "iban"
        order = f.luhn_order_id() if f.r.random() < 0.7 else f.r.choice(GOOD_PANS)  # structurally valid but an order id
        out.append({
            "invoice_number": f"INV-2025-{i + 400:05d}", "invoice_date": f.other_date(), "order_number": order,
            "bill_to": {"name": L.add(name, "name", f"{fi} {la}"), "email": L.add(name, "email", f.email(fi, la)),
                        "phone": L.add(name, "phone", f.phone()), "address": L.add(name, "address", f.full_address())},
            "items": [{"sku": f.part_number(), "qty": f.r.randrange(1, 6), "price": round(f.r.uniform(4, 300), 2)}
                      for _ in range(f.r.randrange(1, 3))],
            "payment": pay,
        })
    for c, e in cols.items():
        L.col(name, c, e)
    return json.dumps(out, indent=2) + "\n"


def events_jsonl(f: Fake, L: Labels, name: str, n: int = 40) -> str:
    lines = []
    for i in range(n):
        fi, la = f.first(), f.last()
        lines.append(json.dumps({"seq": i + 1, "event": f.r.choice(["login", "view", "checkout"]),
                                 "user_email": L.add(name, "email", f.email(fi, la)), "ip": L.add(name, "ipv4", f.ipv4()),
                                 "app_version": f"{f.r.randrange(1, 9)}.{f.r.randrange(0, 9)}.{f.r.randrange(0, 9)}"}))
    for c, e in {"[].user_email": "email", "[].ip": "ipv4", "[].event": None, "[].app_version": None, "[].seq": None}.items():
        L.col(name, c, e)
    return "\n".join(lines) + "\n"


def intake_notes(f: Fake, L: Labels, name: str, n: int = 6) -> str:
    blocks = []
    for _ in range(n):
        visit = f.other_date()
        blocks.append("\n".join([
            "Intake note",
            f"Patient: {L.add(name, 'name', f.full())}",
            f"DOB: {L.add(name, 'dob', f.dob())}",
            f"MRN: {L.add(name, 'medical_id', f.mrn())}",
            f"Phone: {L.add(name, 'phone', f.phone())}",
            f"Address: {L.add(name, 'address', f.full_address())}",
            f"Insurance member ID: {L.add(name, 'medical_id', f.member_id())}",
            f"Visit date: {visit}",
            f"Reason: {f.r.choice(CONDITIONS)}. Spoke with {L.add(name, 'name', f.full())} about the next appointment.",
            "",
        ]))
    return "\n".join(blocks)


def hr_notes(f: Fake, L: Labels, name: str, n: int = 5) -> str:
    paras = []
    for _ in range(n):
        paras.append(
            f"Employee: {L.add(name, 'name', f.full())} asked to update direct deposit. Routing number "
            f"{L.add(name, 'aba_routing', f.aba())}, account number {L.add(name, 'bank_account', f.digits(10))}. "
            f"SSN on file {L.add(name, 'ssn', f.ssn(dashed=f.r.random() < 0.6))}. Passport number "
            f"{L.add(name, 'passport', f.passport())} for the conference trip. Driver's license "
            f"{L.add(name, 'drivers_license', f.dl())}. Hired {f.other_date()}, ticket {f.digits(9)} closed.\n")
    return "\n".join(paras)


def hr_letter(f: Fake, L: Labels, name: str) -> bytes:
    person = f.full()
    return write_docx([
        f.r.choice(COMPANIES),
        f"Dear {L.add(name, 'name', person)},",
        "This letter confirms your benefits enrollment for the coming plan year.",
        f"We have your mailing address as {L.add(name, 'address', f.full_address())} and your phone as "
        f"{L.add(name, 'phone', f.phone())}.",
        f"Your SSN {L.add(name, 'ssn', f.ssn())} and date of birth {L.add(name, 'dob', f.dob())} were verified.",
        f"Health plan member ID {L.add(name, 'medical_id', f.member_id())} takes effect on {f.other_date()}.",
        f"Questions? Write to benefits@example.com or call {L.add(name, 'phone', f.phone())}.",
        f"Name | {L.add(name, 'name', f.full())}",
    ])


def _label(L: Labels, file: str, kind: str, value: str) -> str:
    """Label a value that appears in the text in a form the detectors cannot see; adds nothing to the text."""
    L.add(file, kind, value)
    return ""


def hard_cases(f: Fake, L: Labels, name: str, n: int = 4) -> str:
    """Formats the detectors were not built around. Written after tuning stopped; misses here are expected."""
    out = []
    for _ in range(n):
        fi, la = f.first(), f.last()
        d = f.date(1950, 2004)
        pan = f.r.choice([p for p in GOOD_PANS if len(p) == 16])
        c, s, z = f.city_line()
        spaced_phone = f"{f.r.choice(['614', '503'])} 555 01{f.r.randrange(10, 99)}"
        out += [
            f"Reach {L.add(name, 'name', f'{fi} {la}')} at the front desk after lunch.",
            f"Mail goes to {L.add(name, 'address', f'PO Box {f.r.randrange(100, 9999)}')}, {c}, {s} {z}.",
            f"Her number is {L.add(name, 'phone', spaced_phone)} after six.",
            f"ssn {L.add(name, 'ssn', f.ssn(dashed=False))} confirmed by phone.",
            f"Card {pan[:4]} {pan[4:8]}\n{pan[8:12]} {pan[12:]} was split across two lines." + _label(L, name, "card", pan),
            f"Born {L.add(name, 'dob', f'{d.day:02d}.{d.month:02d}.{d.year}')} in a small town.",
            f"Write to {fi.lower()} dot {la.lower()} at example dot com for the forms."
            + _label(L, name, "email", f"{fi.lower()}.{la.lower()}@example.com"),
            f"UK mobile {L.add(name, 'phone', f'07700 900{f.r.randrange(100, 999)}')} for weekend shifts.",
            f"Acct {L.add(name, 'bank_account', f.digits(11))} at the credit union.",
            f"Login from {L.add(name, 'ipv4', f.ipv4())}:8080 at 09:14.",
            f"Patient ID {L.add(name, 'medical_id', 'P-' + f.digits(7))} transferred.",
            f"Call reference {f.r.choice(['212', '415'])}-555-01{f.r.randrange(10, 99)} in the ticket system.",
            f"Lot {f.r.randrange(2019, 2025)}{f.r.randrange(1, 12):02d}{f.r.randrange(1, 28):02d} expires {f.other_date()}.",
            "",
        ]
    return "\n".join(out)


TEMPLATE = """Customer intake form (template, fill in before sending)
Name: ____________   Email: jane.doe@example.com (example)
SSN format: 123-45-6789
Card number e.g. 4111 1111 1111 1111
Phone: 555-555-5555
Sample IBAN: GB82 WEST 1234 5698 7654 32
Version 10.4.2.1 of this form. Netmask 255.255.255.0, gateway 127.0.0.1.
Contact support@example.com or billing@example.com with questions.
"""


def generate(outdir: str | Path, seed: int = 7, sets: int = 3) -> dict:
    """Write a corpus to ``outdir/corpus`` and ground truth to ``outdir/labels.json``. Returns a summary."""
    out = Path(outdir)
    corpus = out / "corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    f = Fake(seed)
    L = Labels()
    files: dict[str, str | bytes] = {}
    for i in range(1, sets + 1):
        files[f"crm/crm_export_{i}.csv"] = crm_csv(f, L, f"crm/crm_export_{i}.csv")
        files[f"crm/customers_{i}.xlsx"] = customers_xlsx(f, L, f"crm/customers_{i}.xlsx")
        files[f"hr/hr_roster_{i}.xlsx"] = hr_xlsx(f, L, f"hr/hr_roster_{i}.xlsx")
        files[f"hr/hr_notes_{i}.txt"] = hr_notes(f, L, f"hr/hr_notes_{i}.txt")
        files[f"hr/benefits_letter_{i}.docx"] = hr_letter(f, L, f"hr/benefits_letter_{i}.docx")
        files[f"support/support_{i}.log"] = support_log(f, L, f"support/support_{i}.log")
        files[f"finance/invoices_{i}.json"] = invoices_json(f, L, f"finance/invoices_{i}.json")
        files[f"web/events_{i}.jsonl"] = events_jsonl(f, L, f"web/events_{i}.jsonl")
        files[f"clinic/intake_notes_{i}.txt"] = intake_notes(f, L, f"clinic/intake_notes_{i}.txt")
    for i in range(1, sets + 1):
        files[f"misc/hard_cases_{i}.txt"] = hard_cases(f, L, f"misc/hard_cases_{i}.txt")
    files["templates/form_template.txt"] = TEMPLATE
    for rel, data in files.items():
        p = corpus / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            p.write_bytes(data)
        else:
            p.write_text(data, encoding="utf-8", newline="")
    labels = {"seed": seed, "sets": sets,
              "files": {rel: {"pii": L.pii.get(rel, []), "columns": L.columns.get(rel, [])} for rel in sorted(files)}}
    (out / "labels.json").write_text(json.dumps(labels, indent=1) + "\n", encoding="utf-8")
    return {"files": len(files), "labeled_values": sum(len(x) for x in L.pii.values()),
            "labeled_columns": sum(len(x) for x in L.columns.values())}
