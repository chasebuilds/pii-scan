"""Shared fixtures. Every value used in tests is synthetic or from a documented test range:

* card numbers: published processor test PANs (4242..., 5555 5555 5555 4444, 378282246310005);
* SSNs: the SSA advertising block 987-65-4320..4329, or structurally invalid values (area 000/666/9xx,
  group 00, serial 0000); 078-05-1120 appears only as the voided advertising number the validator rejects;
* phones: 555-0100..0199 and Ofcom drama numbers; IPs: RFC 5737 / RFC 3849 documentation ranges;
* emails: example.com only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pii_scan.detectors import ScanConfig
from pii_scan.generate import generate


@pytest.fixture(scope="session")
def corpus(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("gen")
    generate(out, seed=11, sets=1)
    return out


@pytest.fixture(scope="session")
def labels(corpus) -> dict:
    return json.loads((corpus / "labels.json").read_text(encoding="utf-8"))


@pytest.fixture
def cfg() -> ScanConfig:
    return ScanConfig(include_test_values=True)
