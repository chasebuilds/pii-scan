"""Context rules: keywords, negatives, placeholders, test values, headers, tie-breaks."""

from pii_scan.detectors import ScanConfig, header_info, scan_text


def hits(text, cfg=None, **kw):
    cfg = cfg or ScanConfig(include_test_values=True)
    return [(h.detector, h.value, h.confidence) for h in scan_text(text, cfg, **kw)]


def best(text, det, cfg=None, **kw):
    found = [c for d, _, c in hits(text, cfg, **kw) if d == det]
    return max(found) if found else None


def test_card_keyword_raises_and_order_context_lowers():
    with_kw = best("Customer card 5555 5555 5555 4444 on file", "card")
    plain = best("Value 5555 5555 5555 4444 on file", "card")
    order = best("Order 5555555555554444 shipped", "card")
    assert with_kw > plain > order
    assert order < 0.5 <= plain


def test_negative_keyword_must_be_closer_than_positive():
    # "card" is right before the number, "order" further away: the card keyword wins
    assert best("order notes: paid by card 4242 4242 4242 4242", "card") >= 0.9


def test_placeholder_wording_and_dummy_values_cap_confidence():
    assert best("Card number e.g. 5555 5555 5555 4444", "card") <= 0.3
    assert best("Card: 4111 1111 1111 1111", "card") <= 0.15  # dominated by one digit
    assert best("SSN: 987-65-4321", "ssn") <= 0.15  # sequential digits


def test_documented_test_values_capped_unless_included():
    strict = ScanConfig()
    assert best("Card: 4242 4242 4242 4242", "card", strict) <= 0.25
    assert best("email m.okafor@example.com", "email", strict) <= 0.25
    assert best("Card: 4242 4242 4242 4242", "card") >= 0.9


def test_undashed_ssn_needs_keyword():
    assert best("SSN 987654320 on file", "ssn") is not None
    assert best("reference 987654320 on file", "ssn") is None


def test_ssa_block_rejected_without_test_flag():
    assert best("SSN: 987-65-4320", "ssn", ScanConfig()) is None


def test_name_requires_label_before_it():
    assert best("Patient: Amara Okafor", "name") >= 0.5
    assert best("Dear Lucas Brennan, thanks", "name") >= 0.5
    assert best("We met Amara Okafor at noon", "name") is None
    assert best("Amara Okafor is the patient", "name") is None  # label must come first


def test_name_trims_leading_stopwords():
    assert ("name", "Lucas Brennan") in [(d, v) for d, v, _ in hits("Dear Lucas Brennan,")]


def test_dob_needs_birth_context():
    assert best("DOB: 03/02/1984", "dob") >= 0.5
    assert best("Invoice date 2024-03-11", "dob") is None
    assert best("born 2 March 1984 in town", "dob") >= 0.5


def test_bank_account_next_to_routing_number():
    found = hits("Routing 011000015 then 4839201745")
    assert ("aba_routing", "011000015") in [(d, v) for d, v, _ in found]
    assert best("Routing 011000015 then 4839201745", "bank_account") >= 0.5
    assert best("Reference 4839201745", "bank_account") is None


def test_closest_keyword_decides_between_types_for_same_span():
    text = "SSN on file 987654320. Passport number 512345678 for travel"
    found = {v: d for d, v, _ in hits(text)}
    assert found["987654320"] == "ssn"
    assert found["512345678"] == "passport"


def test_keyword_window_stops_at_line_end():
    text = "MRN: 00482913\nPhone: (212) 555-0142"
    assert best(text, "medical_id") >= 0.5  # the "phone" on the next line is not a negative here


def test_ip_is_low_confidence_and_versions_are_not_ips():
    assert best("client_ip=203.0.113.45", "ipv4") <= 0.65
    assert best("service version 10.4.2.1", "ipv4") is None or best("service version 10.4.2.1", "ipv4") < 0.5
    assert best("gateway 127.0.0.1", "ipv4") is None


def test_role_mailbox_is_not_a_person():
    assert best("email support@example.com", "email") <= 0.3
    assert best("email m.okafor@example.com", "email") >= 0.9


def test_part_numbers_shaped_like_phones():
    assert best("Part no 412-883-2041 in stock", "phone") < 0.5
    assert best("Call me at 412-883-2041", "phone") >= 0.5


def test_passport_and_license_stay_low_confidence():
    assert best("Passport number 512345678", "passport") <= 0.75
    assert best("Driver's license D48291037", "drivers_license") <= 0.75


def test_header_semantics():
    assert header_info("First Name")[0] == {"name"}
    assert header_info("customerEmail")[0] == {"email"}
    assert header_info("order_id") == (frozenset(), True)
    assert "ssn" in header_info("tax_id")[0] and "itin" in header_info("tax_id")[0]


def test_whole_cell_under_header():
    assert best("Amara", "name", header="first_name", whole_cell=True) >= 0.5
    assert best("Amara", "name") is None
    assert best("1984-03-02", "dob", header="date_of_birth", whole_cell=True) >= 0.5


def test_negative_header_lowers_structurally_valid_value():
    assert best("5555555555554444", "card", header="order_number", whole_cell=True) < 0.5


def test_no_context_mode_reports_raw_shapes():
    bare = ScanConfig(context=False, include_test_values=True, min_confidence=0.0)
    assert best("We met Amara Okafor at noon", "name", bare) is not None
    assert best("Invoice date 2024-03-11", "dob", bare) is not None
