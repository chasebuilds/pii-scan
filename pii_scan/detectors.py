"""Detector table and the context-scoring engine.

Every detector has: a candidate pattern, a structural validator, a severity, a base confidence (the chance a
validated match is real personal data with no other evidence), keyword lists, header aliases and a citation
when a public standard exists. ``score`` turns a candidate into a calibrated confidence with reasons.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from . import validators as v

SEVERITIES = ("low", "medium", "high")

# ---------------------------------------------------------------- documented test and dummy values

# Published payment-processor test card numbers (Stripe, Adyen, Braintree, PayPal docs). Never issued to anyone.
TEST_PANS = frozenset("""
4242424242424242 4000056655665556 4111111111111111 4012888888881881 4222222222222 5555555555554444
2223003122003222 5200828282828210 5105105105105100 378282246310005 371449635398431 378734493671000
6011111111111117 6011000990139424 3056930009020004 36227206271667 3566002020360505 6200000000000005
30569309025904 38520000023237 4917610000000000003
""".split())

# Widely copied example values that show up in templates and documentation.
DUMMY_VALUES = frozenset({
    "4111111111111111", "123456789", "111111111", "999999999", "1234567890",
    "GB82WEST12345698765432", "DE89370400440532013000", "GB29NWBK60161331926819",
})
DUMMY_EMAIL_LOCALS = frozenset({
    "test", "example", "user", "username", "foo", "bar", "john.doe", "jane.doe", "johndoe", "janedoe",
    "someone", "name", "email", "your.name", "yourname", "firstname.lastname", "first.last",
})
ROLE_EMAIL_LOCALS = frozenset({
    "support", "info", "sales", "noreply", "no-reply", "donotreply", "admin", "billing", "help", "contact",
    "hello", "team", "office", "hr", "benefits", "payroll", "accounts", "careers", "jobs", "privacy", "security",
    "webmaster", "postmaster",
})
DUMMY_NAMES = frozenset({"john doe", "jane doe", "john smith", "jane smith", "joe bloggs", "test user", "john q public"})
TEST_EMAIL_DOMAINS = ("example.com", "example.org", "example.net")
TEST_EMAIL_TLDS = (".example", ".test", ".invalid", ".localhost")
_PRIVATE_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def _numeric_dummy(value: str) -> bool:
    d = v.digits(value)
    if len(d) < 6:
        return False
    if max(d.count(c) for c in set(d)) / len(d) >= 0.8:
        return True
    return d in "01234567890123456789" or d in "98765432109876543210"


def is_dummy(det_id: str, value: str) -> bool:
    if det_id == "email":
        return value.split("@")[0].lower() in DUMMY_EMAIL_LOCALS
    if det_id == "name":
        return " ".join(value.lower().replace(".", "").split()) in DUMMY_NAMES
    if det_id in ("iban",):
        return re.sub(r"\s", "", value).upper() in DUMMY_VALUES
    if det_id in ("address", "dob", "ipv4", "ipv6"):
        return False
    return v.digits(value) in DUMMY_VALUES or _numeric_dummy(value)


def _phone_test(value: str) -> bool:
    d = v.digits(value)
    if len(d) == 11 and d[0] == "1":
        d = d[1:]
    if len(d) == 10 and d[3:6] == "555" and 100 <= int(d[6:]) <= 199:
        return True  # NANP 555-0100..0199 reserved for fiction
    return d.startswith("442079460") or d.startswith("447700900")  # Ofcom drama ranges


def _ip_test(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in _DOC_NETS)


def _email_test(value: str) -> bool:
    dom = value.rsplit("@", 1)[-1].lower()
    return dom in TEST_EMAIL_DOMAINS or any(dom.endswith("." + d) for d in TEST_EMAIL_DOMAINS) or dom.endswith(TEST_EMAIL_TLDS)


TEST_VALUE_CHECKS: dict[str, Callable[[str], bool]] = {
    "card": lambda s: v.digits(s) in TEST_PANS,
    "ssn": v.ssn_is_reserved_example,
    "itin": v.ssn_is_reserved_example,  # the SSA advertising block is also ITIN-shaped
    "phone": _phone_test,
    "ipv4": _ip_test,
    "ipv6": _ip_test,
    "email": _email_test,
}

# ---------------------------------------------------------------- address helpers (USPS Pub 28 suffixes, subset)

STREET_SUFFIXES = (
    "Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Ter|"
    "Circle|Cir|Parkway|Pkwy|Highway|Hwy|Trail|Trl|Square|Sq|Loop|Pike|Row|Run|Alley|Path"
)
_ADDRESS_RE = re.compile(
    r"(?<![\w-])(?P<v>\d{1,6}[ \t]+(?:[NSEW]\.?[ \t]+)?(?:[A-Z][a-z]+[ \t]+){1,3}(?:" + STREET_SUFFIXES + r")\.?"
    r"(?:,?[ \t]+(?:Apt|Suite|Ste|Unit|#)\.?[ \t]*[A-Za-z0-9-]+)?"
    r"(?:,?[ \t]+(?P<city>[A-Z][a-z]+(?:[ \t][A-Z][a-z]+)?),?[ \t]+(?P<state>[A-Z]{2})[ \t]+(?P<zip>\d{5}(?:-\d{4})?))?)(?![\w])"
)


def address_valid(value: str) -> bool:
    m = _ADDRESS_RE.fullmatch(value.strip())
    if not m:
        return False
    return m["state"] is None or v.us_state_valid(m["state"])


def _address_bonus(value: str) -> tuple[float, str] | None:
    m = _ADDRESS_RE.fullmatch(value.strip())
    if m and m["zip"]:
        return 0.2, "city/state/ZIP present"
    return None


def _name_refine(value: str) -> tuple[int, int] | None:
    """Trim leading and trailing stopwords ("Dear", "Patient") from a capitalized run."""
    spans = [(m.start(), m.end()) for m in re.finditer(r"\S+", value)]
    while spans and value[spans[0][0]:spans[0][1]].rstrip(".,:").lower() in v.NAME_STOPWORDS:
        spans.pop(0)
    while spans and value[spans[-1][0]:spans[-1][1]].rstrip(".,:").lower() in v.NAME_STOPWORDS:
        spans.pop()
    if len(spans) < 2:
        return None
    return spans[0][0], spans[-1][1]


# ---------------------------------------------------------------- detector table

@dataclass(frozen=True)
class Detector:
    id: str
    name: str
    severity: str
    token: str
    patterns: tuple[tuple[re.Pattern[str], bool], ...]  # (pattern with optional group "v", needs_context)
    validate: Callable[[str], bool]
    base: float
    method: str
    citation: str = ""
    keywords: tuple[str, ...] = ()
    negatives: tuple[str, ...] = ()
    headers: tuple[str, ...] = ()
    cell_validate: Callable[[str], bool] | None = None
    strong: bool = False  # structural check is strong enough to classify a column from values alone
    window: int = 40
    before_only: bool = False
    cap: float = 0.97
    bonus: Callable[[str], tuple[float, str] | None] | None = None
    refine: Callable[[str], tuple[int, int] | None] | None = None
    note: str = ""
    _kw: re.Pattern[str] | None = field(default=None, compare=False, repr=False)
    _neg: re.Pattern[str] | None = field(default=None, compare=False, repr=False)


def _P(rx: str, needs_context: bool = False) -> tuple[re.Pattern[str], bool]:
    return re.compile(rx), needs_context


_D = r"(?<![\w.-])"  # left boundary for numbers (no digit, letter, dot or dash before)
_E = r"(?![\w-]|\.\d)"  # right boundary

_CARD_RX = (
    _D + r"(?P<v>\d{4}([ -])\d{4}\2\d{4}\2\d{4}(?:\2\d{3})?|\d{4}([ -])\d{6}\3\d{4,5}|\d{13,19})" + _E
)

DETECTORS: tuple[Detector, ...] = (
    Detector(
        "card", "Payment card number (PAN)", "high", "[CARD]", (_P(_CARD_RX),), v.card_valid, 0.80,
        "Luhn check digit plus issuer (IIN) ranges and lengths for Visa, Mastercard, Amex, Discover, Diners, JCB, UnionPay",
        "ISO/IEC 7812-1 (IIN and Luhn check digit); PCI DSS scope",
        keywords=("card", "credit", "debit", "visa", "mastercard", "amex", "discover", "cc", "pan", "payment", "paid with",
                  "card number", "exp", "expiry", "cvv"),
        negatives=("order", "invoice", "tracking", "ref", "reference", "ticket", "sku", "serial", "transaction id",
                   "confirmation"),
        headers=("card_number", "card_no", "credit_card", "cc_number", "cc", "pan", "card", "payment_card"),
        strong=True,
    ),
    Detector(
        "ssn", "US Social Security number", "high", "[SSN]",
        (_P(_D + r"(?P<v>\d{3}([- ])\d{2}\2\d{4})" + _E), _P(_D + r"(?P<v>\d{9})" + _E, True)),
        v.ssn_valid, 0.70,
        "SSA structure: area not 000, 666 or 900-999, group not 00, serial not 0000; known advertising numbers rejected. "
        "Undashed 9-digit runs need context",
        "SSA, Social Security Number Randomization (ssa.gov/employer/randomization.html)",
        keywords=("ssn", "social security", "soc sec", "ss#", "ss no", "ssn#", "social"),
        negatives=("phone", "tel", "order", "part", "invoice", "zip", "routing", "account"),
        headers=("ssn", "social_security_number", "social_security", "ss_number", "soc_sec", "tax_id", "tin"),
        cell_validate=lambda s: bool(re.fullmatch(r"\d{3}-?\d{2}-?\d{4}", s)) and v.ssn_valid(s),
        strong=True,
    ),
    Detector(
        "itin", "US Individual Taxpayer Identification Number", "high", "[ITIN]",
        (_P(_D + r"(?P<v>9\d{2}([- ])\d{2}\2\d{4})" + _E), _P(_D + r"(?P<v>9\d{8})" + _E, True)),
        v.itin_valid, 0.65,
        "IRS structure: starts with 9, digits 4-5 in 50-65, 70-88, 90-92 or 94-99",
        "IRS, Individual Taxpayer Identification Number (irs.gov/itin)",
        keywords=("itin", "taxpayer", "tax id", "tin", "irs", "w-7"),
        negatives=("phone", "tel", "order", "part", "invoice"),
        headers=("itin", "tax_id", "tin", "taxpayer_id"),
        cell_validate=lambda s: bool(re.fullmatch(r"\d{3}-?\d{2}-?\d{4}", s)) and v.itin_valid(s),
        strong=True,
    ),
    Detector(
        "aba_routing", "ABA routing transit number", "medium", "[ROUTING]",
        (_P(_D + r"(?P<v>\d{9})" + _E, True),), v.aba_valid, 0.40,
        "3-7-1 weighted checksum and Federal Reserve prefix; needs context because 1 in 10 random 9-digit numbers pass",
        "ABA routing number check digit (weights 3, 7, 1)",
        keywords=("routing", "aba", "rtn", "transit", "routing number", "routing no"),
        negatives=("order", "invoice", "phone", "ssn", "part"),
        headers=("routing_number", "routing", "aba", "aba_routing", "rtn", "routing_no", "transit_number"),
        cell_validate=lambda s: bool(re.fullmatch(r"\d{9}", s)) and v.aba_valid(s),
        strong=True,
    ),
    Detector(
        "bank_account", "Bank account number", "high", "[ACCOUNT]",
        (_P(_D + r"(?P<v>\d{6,17})" + _E, True),),
        lambda s: 6 <= len(v.digits(s)) <= 17, 0.35,
        "6-17 digits reported only next to a valid routing number or account keywords; no checksum exists",
        "",
        keywords=("account number", "acct", "account no", "account #", "a/c", "checking", "savings", "bank account", "account"),
        negatives=("order", "invoice", "phone", "tel", "ticket", "ssn", "member"),
        headers=("account_number", "bank_account", "acct", "acct_no", "account_no", "checking_account", "bank_account_number"),
        cell_validate=lambda s: bool(re.fullmatch(r"\d{6,17}", s)),
        window=30,
    ),
    Detector(
        "iban", "International Bank Account Number", "high", "[IBAN]",
        (_P(r"(?<![A-Z0-9])(?P<v>[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)(?![A-Z0-9])"),),
        v.iban_valid, 0.85,
        "ISO 7064 MOD 97-10 check digits plus the registered length for 37 countries",
        "ISO 13616-1 (IBAN), ISO 7064 (MOD 97-10), SWIFT IBAN Registry",
        keywords=("iban", "bank", "account", "transfer", "sepa", "wire", "payee"),
        negatives=("order", "invoice no", "tracking", "sku"),
        headers=("iban", "iban_number", "bank_iban"),
        strong=True,
    ),
    Detector(
        "email", "Email address", "low", "[EMAIL]",
        (_P(r"(?<![\w.+-])(?P<v>[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24})(?![\w-])"),),
        v.email_valid, 0.85,
        "RFC 5322 shape (simplified); role mailboxes such as support@ score lower",
        "RFC 5322; RFC 2606 reserves example.com, example.org and example.net",
        keywords=("email", "e-mail", "mail", "contact", "from", "to", "reply"),
        headers=("email", "email_address", "e_mail", "contact_email", "work_email", "personal_email"),
        strong=True,
    ),
    Detector(
        "phone", "Phone number", "low", "[PHONE]",
        (
            _P(r"(?<![\w+-])(?P<v>(?:\+?1[ .-]?)?(?:\(\d{3}\)\s?|\d{3}[ .-])\d{3}[ .-]\d{4})(?![\w-])"),
            _P(r"(?<![\w+])(?P<v>\+[1-9]\d{0,2}(?:[ .-]?\d{1,4}){2,5})(?![\w-])"),
        ),
        v.phone_valid, 0.60,
        "NANP rules (NPA and NXX start 2-9, not N11) or E.164 (+country code, 8-15 digits)",
        "ITU-T E.164; North American Numbering Plan",
        keywords=("phone", "tel", "telephone", "mobile", "cell", "call", "fax", "contact", "sms", "text me", "reach"),
        negatives=("part", "sku", "model", "serial", "item", "pn", "p/n", "order", "invoice", "ref", "ticket", "case",
                   "lot", "batch", "catalog"),
        headers=("phone", "phone_number", "mobile", "cell", "telephone", "tel", "contact_phone", "work_phone", "home_phone",
                 "mobile_number"),
        strong=True,
    ),
    Detector(
        "ipv4", "IPv4 address", "low", "[IP]",
        (_P(r"(?<![\w.])(?P<v>(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))(?![\w.])"),),
        v.ipv4_valid, 0.55,
        "Dotted quad; loopback, unspecified, multicast, reserved and netmask-like values rejected. Low confidence by design",
        "RFC 791; GDPR recital 30 treats online identifiers such as IPs as possible personal data",
        keywords=("ip", "client", "remote", "addr", "src", "source", "from", "login", "user", "visitor", "x-forwarded-for"),
        negatives=("version", "ver", "v", "build", "release", "firmware", "netmask", "mask", "gateway", "dns", "oid"),
        headers=("ip", "ip_address", "client_ip", "remote_addr", "src_ip", "source_ip", "user_ip", "last_login_ip"),
        strong=True, cap=0.65,
        note="IP addresses are flagged as low-confidence personal data; context cannot tell a home IP from a server.",
    ),
    Detector(
        "ipv6", "IPv6 address", "low", "[IP]",
        (_P(r"(?<![\w:.])(?P<v>(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?)(?![\w:])"),),
        v.ipv6_valid, 0.55,
        "Parsed with the standard library; loopback, link-local and multicast rejected. Low confidence by design",
        "RFC 4291",
        keywords=("ip", "client", "remote", "addr", "src", "source", "from", "login", "user", "ipv6"),
        negatives=("version", "build", "mac", "gateway", "dns"),
        headers=("ip", "ip_address", "client_ip", "remote_addr", "src_ip", "source_ip", "ipv6"),
        strong=True, cap=0.65,
    ),
    Detector(
        "dob", "Date of birth", "medium", "[DOB]",
        (
            _P(r"(?<![\w/-])(?P<v>(?:19|20)\d{2}-\d{1,2}-\d{1,2}|\d{1,2}/\d{1,2}/(?:19|20)\d{2})(?![\w/-])", True),
            _P(r"(?<!\w)(?P<v>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.? \d{1,2}, (?:19|20)\d{2}"
               r"|\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.? (?:19|20)\d{2})(?!\w)", True),
        ),
        v.dob_valid, 0.30,
        "A real calendar date (1900 or later) reported only next to birth keywords or under a birth-date header",
        "",
        keywords=("dob", "d.o.b", "date of birth", "birth", "born", "birthday", "birthdate", "birth date"),
        negatives=("invoice", "due", "shipped", "ship", "order", "created", "updated", "issued", "expires", "expiry", "visit",
                   "appointment", "hired", "hire", "start", "signup", "signed", "paid", "renewal"),
        headers=("dob", "date_of_birth", "birth_date", "birthdate", "birthday"),
        cell_validate=v.dob_valid, window=32,
    ),
    Detector(
        "passport", "US passport number", "high", "[PASSPORT]",
        (_P(_D + r"(?P<v>[A-Z]?\d{8,9})" + _E, True),),
        lambda s: bool(re.fullmatch(r"\d{9}|[A-Z]\d{8}", s)) and not _numeric_dummy(s), 0.30,
        "Pattern (9 digits, or a letter and 8 digits) plus a passport keyword or header. No public check digit: low confidence",
        "",
        keywords=("passport", "passport no", "passport number", "passport #"),
        negatives=("order", "invoice", "phone", "routing", "account", "ticket"),
        headers=("passport", "passport_number", "passport_no"),
        cell_validate=lambda s: bool(re.fullmatch(r"\d{9}|[A-Z]\d{8}", s)),
        cap=0.75, window=30,
        note="Pattern and context only, so confidence stays low.",
    ),
    Detector(
        "drivers_license", "US driver's license number", "medium", "[DL]",
        (_P(_D + r"(?P<v>[A-Z]{1,2}\d{5,13}|\d{7,13})" + _E, True),),
        lambda s: not _numeric_dummy(s), 0.30,
        "Generic state formats (letters then digits, or 7-13 digits) plus a license keyword or header. Low confidence",
        "",
        keywords=("driver's license", "drivers license", "driver license", "driver lic", "dl", "dl#", "dl no", "dln",
                  "license no", "license number", "lic no", "lic#"),
        negatives=("order", "invoice", "phone", "software", "product", "key", "routing", "account", "ticket", "case"),
        headers=("drivers_license", "driver_license", "dl_number", "license_number", "dl", "drivers_license_number", "dln"),
        cell_validate=lambda s: bool(re.fullmatch(r"[A-Z]{0,2}\d{5,13}", s)),
        cap=0.75, window=30,
        note="State formats vary; pattern and context only, so confidence stays low.",
    ),
    Detector(
        "address", "US postal address", "medium", "[ADDRESS]",
        (_P(_ADDRESS_RE.pattern),),
        address_valid, 0.50,
        "Heuristic: house number, capitalized street name, USPS suffix, optional unit, optional city/state/ZIP",
        "USPS Publication 28 (street suffixes, state codes)",
        keywords=("address", "addr", "street", "ship to", "mailing", "residence", "lives at", "billing", "home"),
        negatives=("suite of", "office park"),
        headers=("address", "street", "street_address", "address_line1", "address1", "mailing_address", "home_address",
                 "billing_address", "shipping_address"),
        bonus=_address_bonus,
        note="Heuristic; PO boxes, rural routes and non-US formats are missed.",
    ),
    Detector(
        "name", "Person name (context only)", "low", "[NAME]",
        (_P(r"(?<![\w'-])(?P<v>" + v.NAME_TOKEN + r"(?:[ \t]+[A-Z]\.)?(?:[ \t]+" + v.NAME_TOKEN + r"){1,2})(?![\w'-])", True),),
        v.name_valid, 0.30,
        "Only after a label (Patient:, Name:, Employee:, Dear) or under a name header such as first_name. "
        "No general name detection",
        "",
        keywords=("name", "patient", "employee", "customer", "contact", "attn", "attention", "dear", "client", "member",
                  "tenant", "applicant", "signed", "cardholder", "full name", "emergency contact", "guardian", "insured"),
        negatives=("company", "product", "vendor", "street", "team", "project", "department"),
        headers=("first_name", "last_name", "full_name", "name", "customer_name", "employee_name", "patient_name",
                 "contact_name", "given_name", "surname", "family_name", "middle_name", "cardholder", "cardholder_name",
                 "first", "last"),
        cell_validate=v.name_valid, window=24, before_only=True, refine=_name_refine, cap=0.85,
        note="Never general name detection: needs a label or header.",
    ),
    Detector(
        "medical_id", "Medical record or member ID", "high", "[MEDICAL_ID]",
        (_P(r"(?<![\w-])(?P<v>[A-Z]{0,4}-?\d{5,12})(?![\w-])", True),),
        lambda s: bool(re.search(r"\d{5}", s)) and not _numeric_dummy(s), 0.30,
        "Alphanumeric ID reported only after MRN, member ID, patient ID or policy keywords or headers",
        "45 CFR 164.514(b)(2) lists medical record and health plan beneficiary numbers as HIPAA identifiers",
        keywords=("mrn", "medical record", "member id", "member #", "member no", "patient id", "policy no", "policy number",
                  "subscriber id", "health plan", "insurance id", "chart"),
        negatives=("order", "invoice", "phone", "routing", "ticket"),
        headers=("mrn", "medical_record_number", "member_id", "patient_id", "policy_number", "subscriber_id", "insurance_id",
                 "health_plan_id"),
        cell_validate=lambda s: bool(re.fullmatch(r"[A-Z]{0,4}-?\d{5,12}", s)),
        window=24,
    ),
)

BY_ID = {d.id: d for d in DETECTORS}
PRIORITY = {d.id: i for i, d in enumerate(DETECTORS)}


def _kw_regex(words: tuple[str, ...]) -> re.Pattern[str] | None:
    if not words:
        return None
    parts = sorted((re.escape(w).replace(r"\ ", r"[\s_\-]*") for w in words), key=len, reverse=True)
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(parts) + r")(?![a-z0-9])")


for _d in DETECTORS:
    object.__setattr__(_d, "_kw", _kw_regex(_d.keywords))
    object.__setattr__(_d, "_neg", _kw_regex(_d.negatives))

PLACEHOLDER_RE = re.compile(
    r"(?<![\w@.])(?:example|sample|dummy|fake|placeholder|e\.g\.|for instance|format|xxx+|redacted|"
    r"test (?:card|number|data|value|account)s?)(?!\w|\.\w)"
)

# ---------------------------------------------------------------- headers

NEGATIVE_HEADER_TOKENS = frozenset("""
order invoice sku part product item ticket tracking transaction txn ref reference version amount price qty quantity
total company vendor business file host server model serial case lot batch catalog
""".split())


def header_tokens(header: str | None) -> list[str]:
    if not header:
        return []
    s = re.sub(r"([a-z])([A-Z])", r"\1_\2", header)
    return [t for t in re.split(r"[^a-z0-9]+", s.lower()) if t]


def _contains(seq: list[str], sub: list[str]) -> bool:
    n = len(sub)
    return any(seq[i:i + n] == sub for i in range(len(seq) - n + 1))


def header_info(header: str | None) -> tuple[frozenset[str], bool]:
    """(detector ids the header points at, header looks like a non-personal identifier)."""
    toks = header_tokens(header)
    if not toks:
        return frozenset(), False
    negative = any(t in NEGATIVE_HEADER_TOKENS for t in toks)
    hits = set()
    for d in DETECTORS:
        for alias in d.headers:
            if _contains(toks, alias.split("_")):
                hits.add(d.id)
                break
    return frozenset(hits), negative


# ---------------------------------------------------------------- scoring

@dataclass
class ScanConfig:
    context: bool = True  # keyword windows, header semantics, column agreement, placeholder penalties
    include_test_values: bool = False  # treat documented test values (test PANs, 555-01xx, example.com) as real
    min_confidence: float = 0.5
    detectors: frozenset[str] | None = None  # restrict to these ids

    def enabled(self, det: Detector) -> bool:
        return self.detectors is None or det.id in self.detectors


@dataclass
class Hit:
    detector: str
    start: int
    end: int
    value: str
    confidence: float
    reasons: list[str]
    kw_dist: int | None = None  # distance to the supporting keyword, used to break ties between types


def _nearest(rx: re.Pattern[str] | None, text: str, start: int, end: int, window: int, before_only: bool) -> int | None:
    """Distance in characters to the closest keyword on the same line; keywords after the value count 10 extra."""
    if rx is None:
        return None
    best = None
    before = text[max(0, start - window):start].lower().rsplit("\n", 1)[-1]
    for m in rx.finditer(before):
        dist = len(before) - m.end()
        best = dist if best is None else min(best, dist)
    if not before_only:
        after = text[end:end + window].lower().split("\n", 1)[0]
        for m in rx.finditer(after):
            best = m.start() + 10 if best is None else min(best, m.start() + 10)
    return best


def is_valid(det: Detector, value: str, cfg: ScanConfig) -> bool:
    if det.validate(value):
        return True
    check = TEST_VALUE_CHECKS.get(det.id)
    return bool(cfg.include_test_values and check and check(value))


def score(det: Detector, value: str, text: str, start: int, end: int, cfg: ScanConfig, needs_context: bool,
          header: str | None = None, column_class: str | None = None) -> tuple[float, list[str], int | None] | None:
    """Confidence for one validated candidate, or None when it needs context and has none."""
    conf = det.base
    reasons = [f"validated: {det.id}"]
    if det.bonus and (b := det.bonus(value)):
        conf += b[0]
        reasons.append(b[1])
    ceiling = det.cap
    test_check = TEST_VALUE_CHECKS.get(det.id)
    if test_check and test_check(value) and not cfg.include_test_values:
        ceiling = min(ceiling, 0.25)
        reasons.append("documented test value")
    if not cfg.context:
        return round(min(max(conf, 0.01), ceiling), 3), reasons, None

    hdr_types, hdr_negative = header_info(header)
    pos = _nearest(det._kw, text, start, end, det.window, det.before_only)
    neg = _nearest(det._neg, text, start, end, det.window, det.before_only)
    has_header = det.id in hdr_types and not hdr_negative
    near_routing = False
    if det.id == "bank_account":
        lo, hi = max(0, start - 60), min(len(text), end + 60)
        for m in re.finditer(r"(?<!\d)\d{9}(?!\d)", text[lo:hi]):
            if lo + m.start() != start and v.aba_valid(m.group()):
                near_routing = True
                break
    if needs_context and pos is None and not has_header and not near_routing:
        return None

    if pos is not None and (neg is None or pos <= neg):
        conf += 0.30
        reasons.append("keyword nearby")
    elif neg is not None:
        conf -= 0.40
        reasons.append("non-PII keyword nearby")
    if has_header:
        conf += 0.35
        reasons.append(f"header '{header}'")
    elif hdr_negative:
        conf -= 0.40
        reasons.append(f"non-PII header '{header}'")
    if near_routing:
        conf += 0.30
        reasons.append("next to a valid routing number")
    if column_class == det.id:
        conf += 0.10
        reasons.append("column classified as this type")
    if is_dummy(det.id, value):
        ceiling = min(ceiling, 0.15)
        reasons.append("dummy or placeholder value")
    before = text[max(0, start - 30):start].lower().rsplit("\n", 1)[-1]
    after = text[end:end + 30].lower().split("\n", 1)[0]
    if PLACEHOLDER_RE.search(before) or PLACEHOLDER_RE.search(after):
        ceiling = min(ceiling, 0.3)
        reasons.append("placeholder wording nearby")
    if det.id == "email" and value.split("@")[0].lower() in ROLE_EMAIL_LOCALS:
        ceiling = min(ceiling, 0.3)
        reasons.append("role mailbox, not a person")
    if det.id == "ipv4" and any(ipaddress.ip_address(value) in n for n in _PRIVATE_V4):
        conf -= 0.10
        reasons.append("private address range")
    return round(min(max(conf, 0.01), ceiling), 3), reasons, (pos if pos is not None and (neg is None or pos <= neg) else None)


def _candidates(text: str, cfg: ScanConfig):
    for det in DETECTORS:
        if not cfg.enabled(det):
            continue
        for rx, needs_ctx in det.patterns:
            for m in rx.finditer(text):
                s, e = (m.start("v"), m.end("v")) if "v" in rx.groupindex else (m.start(), m.end())
                if det.refine:
                    r = det.refine(text[s:e])
                    if r is None:
                        continue
                    s, e = s + r[0], s + r[1]
                yield det, s, e, needs_ctx


def resolve(hits: list[Hit]) -> list[Hit]:
    """Keep the strongest hit for any overlapping span.

    Two types competing for the exact same span (a bare 9-digit number can be an SSN, a passport or a routing
    number) are settled by the closest keyword first, then by confidence.
    """
    best: dict[tuple[int, int], Hit] = {}
    for h in hits:
        cur = best.get((h.start, h.end))
        rank = lambda x: (x.kw_dist is None, x.kw_dist if x.kw_dist is not None else 0, -x.confidence, PRIORITY[x.detector])
        if cur is None or rank(h) < rank(cur):
            best[(h.start, h.end)] = h
    chosen: list[Hit] = []
    for h in sorted(best.values(), key=lambda h: (-h.confidence, -(h.end - h.start), PRIORITY[h.detector], h.start)):
        if all(h.end <= c.start or h.start >= c.end for c in chosen):
            chosen.append(h)
    return sorted(chosen, key=lambda h: (h.start, h.end))


def scan_text(text: str, cfg: ScanConfig, header: str | None = None, column_class: str | None = None,
              whole_cell: bool = False) -> list[Hit]:
    """All candidates in ``text`` with confidences (no threshold applied); overlaps resolved."""
    hits: list[Hit] = []
    if whole_cell and cfg.context:
        hdr_types, hdr_negative = header_info(header)
        value = text.strip()
        off = text.find(value) if value else 0
        for det_id in sorted(hdr_types):
            det = BY_ID[det_id]
            if hdr_negative or not cfg.enabled(det) or not value:
                continue
            if det.cell_validate:
                chk = TEST_VALUE_CHECKS.get(det.id)
                ok = det.cell_validate(value) or bool(cfg.include_test_values and chk and chk(value))
            else:
                ok = is_valid(det, value, cfg)
            if ok:
                sc = score(det, value, text, off, off + len(value), cfg, False, header, column_class)
                if sc:
                    hits.append(Hit(det.id, off, off + len(value), value, *sc))
    for det, s, e, needs_ctx in _candidates(text, cfg):
        value = text[s:e]
        if not is_valid(det, value, cfg):
            continue
        sc = score(det, value, text, s, e, cfg, needs_ctx, header, column_class)
        if sc:
            hits.append(Hit(det.id, s, e, value, *sc))
    return resolve(hits)


def value_matches(det: Detector, value: str, cfg: ScanConfig) -> bool:
    """Does a whole cell value look like this detector's type (used for column classification)?"""
    value = value.strip()
    if not value:
        return False
    if det.cell_validate:
        return det.cell_validate(value) or (cfg.include_test_values and is_valid(det, value, cfg)
                                            and any(rx.fullmatch(value) for rx, _ in det.patterns))
    for rx, _ in det.patterns:
        m = rx.fullmatch(value)
        if m and is_valid(det, value, cfg):
            return True
    return False
