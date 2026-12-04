"""Validators against hand-computed cases."""

import pytest

from pii_scan import validators as v
from pii_scan.detectors import address_valid


class TestLuhnAndCards:
    def test_luhn_classic_example(self):
        # From the right, undoubled 3+7+9+7+9+7 = 42; doubled 1,8,3,2,9 -> 2,7,6,4,9 = 28; total 70
        assert v.luhn_ok("79927398713")
        assert not v.luhn_ok("79927398710")

    def test_luhn_ignores_separators(self):
        assert v.luhn_ok("4242 4242 4242 4242")
        assert v.luhn_ok("4242-4242-4242-4242")

    @pytest.mark.parametrize("pan,brand", [
        ("4242424242424242", "visa"),
        ("5555555555554444", "mastercard"),
        ("2223003122003222", "mastercard"),  # 2-series range 2221-2720
        ("378282246310005", "amex"),
        ("6011111111111117", "discover"),
        ("3566002020360505", "jcb"),
        ("36227206271667", "diners"),
        ("6200000000000005", "unionpay"),
    ])
    def test_brands_on_published_test_pans(self, pan, brand):
        assert v.card_brand(pan) == brand
        assert v.card_valid(pan)

    def test_luhn_valid_but_unknown_iin(self):
        # Rightmost 8 is not doubled; the leading 1 sits in a doubled position -> 2; total 10
        assert v.luhn_ok("1000000000000008")
        assert v.card_brand("1000000000000008") is None
        assert not v.card_valid("1000000000000008")

    def test_wrong_length_for_brand(self):
        assert not v.card_valid("37828224631000")  # amex prefix but 14 digits
        assert not v.card_valid("424242424242424")  # visa prefix, 15 digits

    def test_bad_check_digit(self):
        assert not v.card_valid("4242424242424241")


class TestSSN:
    def test_advertising_numbers_rejected(self, monkeypatch):
        assert not v.ssn_valid("078-05-1120")  # voided Woolworth wallet number
        monkeypatch.setattr(v, "ADVERTISING_SSNS", frozenset())
        assert v.ssn_valid("078-05-1120")  # structurally fine once the list is gone

    @pytest.mark.parametrize("bad", ["000-12-3456", "666-12-3456", "900-12-3456", "999-12-3456",
                                     "123-00-4567", "123-45-0000", "12-345-678", "1234567890"])
    def test_ssa_structure_rules(self, bad):
        assert not v.ssn_valid(bad)

    def test_reserved_example_block(self):
        assert v.ssn_is_reserved_example("987-65-4320")
        assert v.ssn_is_reserved_example("987654329")
        assert not v.ssn_is_reserved_example("987-65-4310")
        assert not v.ssn_valid("987-65-4320")  # area 9xx


class TestITIN:
    @pytest.mark.parametrize("good", ["912-50-1234", "912-65-1234", "912-70-1234", "912-88-1234", "912-90-1234",
                                      "912-92-1234", "912-94-1234", "912-99-1234"])
    def test_group_ranges(self, good):
        assert v.itin_valid(good)

    @pytest.mark.parametrize("bad", ["912-49-1234", "912-66-1234", "912-69-1234", "912-89-1234", "912-93-1234",
                                     "666-70-1234", "91270123"])
    def test_rejects(self, bad):
        assert not v.itin_valid(bad)


class TestABA:
    def test_checksum_hand_computed(self):
        # 0 1 1 0 0 0 0 1 5: 3*(0+0+0) + 7*(1+0+1) + (1+0+5) = 20 -> divisible by 10
        assert v.aba_valid("011000015")
        assert not v.aba_valid("011000016")

    def test_prefix_ranges(self):
        # 13xxxxxxx is not a Federal Reserve prefix even when the checksum passes
        # 1 3 0 0 0 0 0 0 x: 3*1 + 7*3 + 0 = 24 -> x = 6
        assert not v.aba_valid("130000006")

    def test_length(self):
        assert not v.aba_valid("01100001")


class TestIBAN:
    def test_published_example(self):
        assert v.iban_valid("GB82 WEST 1234 5698 7654 32")
        assert v.iban_valid("GB82WEST12345698765432")

    def test_mutation_fails(self):
        assert not v.iban_valid("GB82WEST12345698765433")

    def test_country_length(self):
        assert not v.iban_valid("GB82WEST1234569876543")  # 21 chars, GB needs 22
        assert not v.iban_valid("XX82WEST12345698765432")  # unknown country

    def test_check_digits_roundtrip(self):
        bban = "370400440532013000"
        cd = v.iban_check_digits("DE", bban)
        assert cd == "89"  # the well-known DE89 3704 0044 0532 0130 00 example
        assert v.iban_valid("DE" + cd + bban)


class TestPhones:
    @pytest.mark.parametrize("good", ["(212) 555-0142", "212-555-0142", "212.555.0142", "+1 212 555 0142", "12125550142"])
    def test_nanp_valid(self, good):
        assert v.phone_valid(good)

    @pytest.mark.parametrize("bad", ["(112) 555-0142", "212-155-0142", "911-555-0142", "212-411-0142", "555-0142"])
    def test_nanp_invalid(self, bad):
        assert not v.phone_valid(bad)

    def test_e164(self):
        assert v.e164_valid("+44 20 7946 0123")
        assert not v.e164_valid("+0 20 7946 0123")
        assert not v.e164_valid("+44 123")
        assert not v.e164_valid("+1 112 555 0142")  # +1 still follows NANP


class TestIP:
    def test_ipv4(self):
        assert v.ipv4_valid("203.0.113.5")
        for bad in ("127.0.0.1", "0.0.0.0", "256.1.1.1", "255.255.255.0", "224.0.0.1", "169.254.1.1"):
            assert not v.ipv4_valid(bad)

    def test_ipv6(self):
        assert v.ipv6_valid("2001:db8::1")
        for bad in ("::1", "::", "fe80::1", "ff02::1", "12:34:56"):
            assert not v.ipv6_valid(bad)


class TestDates:
    @pytest.mark.parametrize("s", ["1984-03-02", "03/02/1984", "March 2, 1984", "Mar. 2, 1984", "2 March 1984"])
    def test_formats_parse_to_same_day(self, s):
        assert v.parse_date(s).isoformat() == "1984-03-02"

    def test_impossible_dates(self):
        assert v.parse_date("1984-02-30") is None
        assert v.parse_date("13/01/1984") is None

    def test_dob_year_window(self):
        assert v.dob_valid("1900-01-01")
        assert not v.dob_valid("1899-12-31")
        assert not v.dob_valid("2030-01-01")


class TestEmailNameAddress:
    def test_email(self):
        assert v.email_valid("m.okafor7@example.com")
        for bad in ("a@b", "a..b@example.com", ".a@example.com", "a@example.c0m", "a@@example.com"):
            assert not v.email_valid(bad)

    def test_name_shape(self):
        assert v.name_valid("Amara Okafor")
        assert v.name_valid("Amara J. Okafor")
        assert v.name_valid("Lucas O'Brien")
        assert not v.name_valid("Customer Service")
        assert not v.name_valid("amara okafor")
        assert not v.name_valid("Amara 2nd")

    def test_address_heuristic(self):
        assert address_valid("742 Maple Street")
        assert address_valid("742 Maple Street, Apt 3, Fairhaven, OH 43001")
        assert not address_valid("742 Maple Street, Fairhaven, ZZ 43001")  # unknown state
        assert not address_valid("Maple Street")
