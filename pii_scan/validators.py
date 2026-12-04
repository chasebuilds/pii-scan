"""Pure structural validators. Each takes the matched text and returns True when it is structurally valid.

No validator here proves a value belongs to a real person. They only reject strings that cannot be
the identifier they look like (bad check digit, impossible range, unknown country length).
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import re

__all__ = [
    "digits", "luhn_ok", "card_brand", "card_valid", "ssn_valid", "itin_valid", "aba_valid", "iban_valid",
    "nanp_valid", "e164_valid", "phone_valid", "ipv4_valid", "ipv6_valid", "parse_date", "dob_valid",
    "email_valid", "name_valid", "us_state_valid",
]


def digits(s: str) -> str:
    return "".join(c for c in s if c.isdigit())


# ---------------------------------------------------------------- payment cards (ISO/IEC 7812)

def luhn_ok(number: str) -> bool:
    d = digits(number)
    if not d:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# (brand, list of (low, high) prefix ranges compared on the same number of leading digits, allowed lengths)
_CARD_BRANDS: list[tuple[str, list[tuple[int, int]], set[int]]] = [
    ("amex", [(34, 34), (37, 37)], {15}),
    ("visa", [(4, 4)], {13, 16, 19}),
    ("mastercard", [(51, 55), (2221, 2720)], {16}),
    ("discover", [(6011, 6011), (644, 649), (65, 65), (622126, 622925)], {16, 17, 18, 19}),
    ("diners", [(300, 305), (36, 36), (38, 39)], {14, 15, 16, 17, 18, 19}),
    ("jcb", [(3528, 3589)], {16, 17, 18, 19}),
    ("unionpay", [(62, 62)], {16, 17, 18, 19}),
]


def card_brand(number: str) -> str | None:
    d = digits(number)
    for brand, ranges, lengths in _CARD_BRANDS:
        if len(d) not in lengths:
            continue
        for lo, hi in ranges:
            width = len(str(lo))
            if lo <= int(d[:width]) <= hi:
                return brand
    return None


def card_valid(number: str) -> bool:
    d = digits(number)
    return 13 <= len(d) <= 19 and card_brand(d) is not None and luhn_ok(d)


# ---------------------------------------------------------------- SSN and ITIN

# Numbers the SSA voided after they were printed in advertising (sample cards and ads). They are public
# examples, not anyone's live number, and are rejected outright. The 987-65-4320..4329 block that the SSA
# reserves for advertising already fails the area rule (9xx).
ADVERTISING_SSNS = frozenset({"078051120", "219099999", "457555462"})


def ssn_valid(value: str) -> bool:
    """SSA structure: area not 000, 666 or 900-999; group not 00; serial not 0000; not an advertising number."""
    d = digits(value)
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    if area in ("000", "666") or area[0] == "9":
        return False
    if group == "00" or serial == "0000":
        return False
    return d not in ADVERTISING_SSNS


def ssn_is_reserved_example(value: str) -> bool:
    """The SSA advertising block 987-65-4320 through 987-65-4329."""
    d = digits(value)
    return len(d) == 9 and d.startswith("98765432")


_ITIN_GROUPS = set(range(50, 66)) | set(range(70, 89)) | set(range(90, 93)) | set(range(94, 100))


def itin_valid(value: str) -> bool:
    """IRS ITIN structure: 9 digits, starts with 9, digits 4-5 in 50-65, 70-88, 90-92 or 94-99."""
    d = digits(value)
    return len(d) == 9 and d[0] == "9" and int(d[3:5]) in _ITIN_GROUPS


# ---------------------------------------------------------------- ABA routing

_ABA_PREFIXES = set(range(1, 13)) | set(range(21, 33)) | set(range(61, 73)) | {80}


def aba_valid(value: str) -> bool:
    """9 digits, valid Federal Reserve prefix, and the 3-7-1 weighted checksum."""
    d = digits(value)
    if len(d) != 9 or int(d[:2]) not in _ABA_PREFIXES:
        return False
    n = [int(c) for c in d]
    total = 3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5] + n[8])
    return total % 10 == 0


# ---------------------------------------------------------------- IBAN (ISO 13616, ISO 7064 MOD 97-10)

IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "BR": 29, "CH": 21, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22,
    "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MT": 31, "NL": 18, "NO": 15, "PL": 28,
    "PT": 25, "RO": 24, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "TR": 26,
}


def iban_mod97(iban: str) -> int:
    s = iban[4:] + iban[:4]
    return int("".join(str(int(c, 36)) for c in s)) % 97


def iban_valid(value: str) -> bool:
    s = re.sub(r"\s+", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", s):
        return False
    if IBAN_LENGTHS.get(s[:2]) != len(s):
        return False
    return iban_mod97(s) == 1


def iban_check_digits(country: str, bban: str) -> str:
    """Compute the two check digits for a country code and BBAN (used by the generator and tests)."""
    s = bban + country + "00"
    rem = int("".join(str(int(c, 36)) for c in s)) % 97
    return f"{98 - rem:02d}"


# ---------------------------------------------------------------- phones (NANP, E.164)

def nanp_valid(value: str) -> bool:
    """NANP: optional leading 1, NPA and NXX both start 2-9 and are not N11."""
    d = digits(value)
    if len(d) == 11 and d[0] == "1":
        d = d[1:]
    if len(d) != 10:
        return False
    npa, nxx = d[:3], d[3:6]
    if npa[0] in "01" or nxx[0] in "01":
        return False
    return not (npa[1:] == "11" or nxx[1:] == "11")


def e164_valid(value: str) -> bool:
    """E.164: a leading +, country code not starting with 0, 8 to 15 digits in total."""
    s = value.strip()
    if not s.startswith("+"):
        return False
    d = digits(s)
    if not 8 <= len(d) <= 15 or d[0] == "0":
        return False
    return nanp_valid(d) if d[0] == "1" else True


def phone_valid(value: str) -> bool:
    return e164_valid(value) if value.strip().startswith("+") else nanp_valid(value)


# ---------------------------------------------------------------- IP addresses

def ipv4_valid(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        return False
    return str(ip) != "255.255.255.255" and not value.startswith("255.")


def ipv6_valid(value: str) -> bool:
    try:
        ip = ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local)


# ---------------------------------------------------------------- dates

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}


def parse_date(value: str) -> _dt.date | None:
    s = value.strip().rstrip(".,")
    try:
        if m := re.fullmatch(r"(\d{4})-(\d{1,2})-(\d{1,2})", s):
            return _dt.date(int(m[1]), int(m[2]), int(m[3]))
        if m := re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{4})", s):
            return _dt.date(int(m[3]), int(m[1]), int(m[2]))
        if m := re.fullmatch(r"([A-Za-z]{3,9})\.? (\d{1,2}),? (\d{4})", s):
            mon = _MONTHS.get(m[1][:3].lower())
            return _dt.date(int(m[3]), mon, int(m[2])) if mon else None
        if m := re.fullmatch(r"(\d{1,2}) ([A-Za-z]{3,9})\.? (\d{4})", s):
            mon = _MONTHS.get(m[2][:3].lower())
            return _dt.date(int(m[3]), mon, int(m[1])) if mon else None
    except ValueError:
        return None
    return None


# Fixed so results do not drift with the wall clock (determinism); a birth date after this is rejected.
DOB_MAX_YEAR = 2026


def dob_valid(value: str) -> bool:
    d = parse_date(value)
    return d is not None and 1900 <= d.year <= DOB_MAX_YEAR


# ---------------------------------------------------------------- email

def email_valid(value: str) -> bool:
    if value.count("@") != 1:
        return False
    local, domain = value.split("@")
    if not 1 <= len(local) <= 64 or local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    labels = domain.lower().split(".")
    if len(labels) < 2 or not re.fullmatch(r"[a-z]{2,24}", labels[-1]):
        return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", lab) for lab in labels)


# ---------------------------------------------------------------- names and addresses (heuristic)

NAME_STOPWORDS = frozenset("""
dear patient name employee customer contact attn attention signed client member tenant applicant mr mrs ms mx dr
hello hi the a an and or of to for from by with re subject note notes date dob ssn phone email address street
unknown none null test sample user admin team support sales billing manager director department office company
inc llc ltd corp group service services account order invoice ticket total amount status new old
january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday
""".split())

US_STATES = frozenset("""
AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK
OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC PR GU VI AS MP
""".split())


def us_state_valid(code: str) -> bool:
    return code.upper() in US_STATES


# Okafor, O'Brien, McAllister, Lund-Haugen
NAME_TOKEN = r"[A-Z](?:[a-z]+(?:[A-Z][a-z]+)?|'[A-Z][a-z]+)(?:-[A-Z][a-z]+)?"


def name_valid(value: str) -> bool:
    """A personal-name shape: 1 to 4 capitalized alphabetic tokens (middle initial allowed), none a stopword."""
    tokens = value.replace(",", " ").split()
    if not 1 <= len(tokens) <= 4:
        return False
    for t in tokens:
        if re.fullmatch(r"[A-Z]\.?", t):
            continue
        if not re.fullmatch(NAME_TOKEN, t) or len(t) > 24:
            return False
        if t.lower() in NAME_STOPWORDS:
            return False
    return any(len(t.rstrip(".")) > 1 for t in tokens)
