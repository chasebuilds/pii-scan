"""Masked forms for display. A masked string never contains the full value."""

from __future__ import annotations

import re

from .validators import digits


def _last4(value: str) -> str:
    d = digits(value)
    tail = d[-4:] if len(d) > 6 else d[-2:]
    return "*" * max(len(d) - len(tail), 3) + tail


def _star_all(value: str) -> str:
    return re.sub(r"[A-Za-z0-9]", "*", value)


def mask(detector: str, value: str) -> str:
    value = value.strip()
    if detector in ("card", "bank_account", "aba_routing", "passport", "drivers_license", "medical_id"):
        return _last4(value)
    if detector in ("ssn", "itin"):
        return "***-**-" + digits(value)[-4:]
    if detector == "iban":
        s = re.sub(r"\s", "", value).upper()
        return s[:2] + "**" + "*" * (len(s) - 8) + s[-4:]
    if detector == "email":
        local, _, domain = value.partition("@")
        head = local[0] + "***" + (local[-1] if len(local) > 1 else "")
        labels = domain.split(".")
        return f"{head}@{labels[0][:1]}***.{labels[-1]}"
    if detector == "phone":
        d = digits(value)
        return ("+" if value.startswith("+") else "") + "*" * (len(d) - 2) + d[-2:]
    if detector == "ipv4":
        return value.split(".")[0] + ".*.*.*"
    if detector == "ipv6":
        return value.split(":")[0] + ":*:*"
    if detector == "name":
        return " ".join(t[0] + "." for t in value.split())
    if detector == "address":
        toks = value.split()
        return "*" * len(toks[0]) + " " + toks[1][0] + "*** ..." if len(toks) > 1 else "***"
    return _star_all(value)  # dob and anything else
