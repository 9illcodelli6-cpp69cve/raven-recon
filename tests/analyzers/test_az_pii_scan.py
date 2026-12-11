"""Personal-data scanner: validation, labelled context, masking, bulk exposure and bounds.

Every personal value below is synthetic: check digits are computed here, names
and domains are invented, and no value is copied from a real record.
"""
import json
import re
import time

import pytest

from raven.analyzers import pii_scan as mod
from raven.analyzers.base import Signal
from raven.analyzers.pii_scan import (
    BulkExposure,
    PiiMatch,
    PiiReport,
    PiiTypeSummary,
    iban_valid,
    luhn_valid,
    scan_pii,
)

SALT = b"unit-test-salt"
DOMAIN = "quillfern-labs" + ".io"
EMAIL = "jordan.rivera" + "@" + DOMAIN


# --------------------------------------------------------------------------- generators

def luhn_complete(prefix):
    for digit in "0123456789":
        if luhn_valid(prefix + digit):
            return prefix + digit
    raise AssertionError("no check digit")


def make_iban(country, bban):
    numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in bban + country + "00")
    return f"{country}{98 - int(numeric) % 97:02d}{bban}"


def make_dni(number):
    return f"{number:08d}" + "TRWAGMYFPDXBNJZSQVHLCKE"[number % 23]


def make_nie(prefix, number):
    return prefix + f"{number:07d}" + "TRWAGMYFPDXBNJZSQVHLCKE"[int(str("XYZ".index(prefix)) + f"{number:07d}") % 23]


def make_cpf(base9):
    digits = base9
    for size in (9, 10):
        total = sum(int(digits[i]) * (size + 1 - i) for i in range(size))
        digits += str((total * 10) % 11 % 10)
    return digits


def make_bsn(base8):
    for digit in "0123456789":
        candidate = base8 + digit
        if (sum(int(candidate[i]) * (9 - i) for i in range(8)) - int(digit)) % 11 == 0:
            return candidate
    return make_bsn(str(int(base8) + 1).zfill(8))


def make_pesel(base10):
    weights = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    total = sum(int(d) * w for d, w in zip(base10, weights))
    return base10 + str((10 - total % 10) % 10)


def make_cf(base15):
    odd = dict(zip("0123456789", (1, 0, 5, 7, 9, 13, 15, 17, 19, 21)))
    odd.update(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                   (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14,
                    16, 10, 22, 25, 24, 23)))
    total = 0
    for index, char in enumerate(base15):
        if index % 2 == 0:
            total += odd[char]
        else:
            total += int(char) if char.isdigit() else ord(char) - 65
    return base15 + chr(65 + total % 26)


VISA = luhn_complete("453201511283036")
MASTERCARD = luhn_complete("542523343010990")
AMEX = luhn_complete("37144963539843"[:13] + "7")
IBAN_DE = make_iban("DE", "500105175407324931")
IBAN_GB = make_iban("GB", "QFLB20041538290671")
IL_ID = luhn_complete("03974251")
SIN = luhn_complete("13049287")
BSN = make_bsn("27394816")
PESEL = make_pesel("9203271482")
CPF = make_cpf("529982247")
DNI = make_dni(53422871)
NIE = make_nie("Y", 4071386)
CF = make_cf("BNCLRA88D52F205")
SSN = "536-22-4471"
NINO = "CE" + "483915" + "D"
PHONE_INTL = "+972" + "548123477"
PHONE_US = "(415) 238-9911"
PASSWORD = "Tr0ub4dor" + "&3xyz-Quill"
BCRYPT = "$2b$" + "12$" + "Qz7" * 17 + "ab"
PUBLIC_IP = "81.2.69.142"
PUBLIC_IP6 = "2a02:6b8::feed:ff"
TOTP_SEED = "JBSWY3DP" + "EHPK3PXQ"


def output(report):
    """Everything the report can emit, as one string."""
    return "\n".join([
        json.dumps(report.to_dict(), sort_keys=True, ensure_ascii=False),
        report.impact_statement(),
        json.dumps([s.to_dict() for s in report.to_signals()], sort_keys=True, ensure_ascii=False),
        json.dumps(report.data_categories(), sort_keys=True),
        repr(report),
    ])


def assert_no_leak(report, *raw_values, window=6):
    text = output(report)
    for raw in raw_values:
        forms = {raw, raw.lower(), raw.upper(), re.sub(r"[^0-9A-Za-z]", "", raw)}
        digits = re.sub(r"[^0-9]", "", raw)
        if len(digits) >= 6:
            forms.add(digits)
        for form in forms:
            if len(form) >= 4:
                assert form not in text, f"raw value leaked: {form[:3]}..."
        if len(raw) >= 8:
            for start in range(len(raw) - window + 1):
                piece = raw[start:start + window]
                if piece.strip() == piece and any(c.isalnum() for c in piece):
                    assert piece not in text, f"fragment of a raw value leaked at offset {start}"


def scan(text, **kwargs):
    kwargs.setdefault("salt", SALT)
    return scan_pii(text, **kwargs)


def body(obj):
    return json.dumps(obj)


# --------------------------------------------------------------------------- checksum helpers

def test_luhn_valid_accepts_generated_and_rejects_altered():
    assert luhn_valid(VISA)
    altered = VISA[:-1] + str((int(VISA[-1]) + 1) % 10)
    assert not luhn_valid(altered)


@pytest.mark.parametrize("value", ["", "abc", "4532 0151", "١٢٣", "12.5"])
def test_luhn_valid_rejects_non_ascii_digit_input(value):
    assert luhn_valid(value) is False


def test_iban_valid_checks_length_and_mod97():
    assert iban_valid(IBAN_DE) and iban_valid(IBAN_GB)
    assert not iban_valid(IBAN_DE[:-1])
    assert not iban_valid(IBAN_DE[:-1] + str((int(IBAN_DE[-1]) + 1) % 10))
    assert not iban_valid("ZZ" + IBAN_DE[2:])
    assert not iban_valid(IBAN_DE.lower())


def test_internal_checksums_agree_with_independent_generators():
    assert mod._cf_valid(CF) and mod._cpf_valid(CPF) and mod._bsn_valid(BSN)
    assert mod._pesel_valid(PESEL) and mod._il_id_valid(IL_ID) and mod._sin_valid(SIN)
    assert mod._dni_valid(DNI[:8], DNI[8])


# --------------------------------------------------------------------------- email

def test_email_is_reported_masked_with_position():
    report = scan(f"Reach {EMAIL} for details")
    summary = report.get("email")
    assert summary.count == 1 and summary.distinct == 1
    assert summary.samples == ("j***@q***.io",)
    assert report.matches[0].location == "1:7"
    assert report.mode == "text"
    assert_no_leak(report, EMAIL)


def test_email_role_example_and_asset_addresses_are_filtered():
    text = " ".join([
        "support@" + DOMAIN, "no-reply@" + DOMAIN, "someone@example.com",
        "dev@corp.test", "logo@2x.png", "a" * 32 + "@ingest.mail-relay.dev",
    ])
    report = scan(text)
    assert report.get("email") is None
    assert report.ignored == {
        "email.asset_or_machine": 2, "email.example_domain": 2, "email.role_address": 2,
    }


def test_email_distinct_count_is_case_insensitive():
    report = scan(f"{EMAIL} {EMAIL.upper()} other.person@{DOMAIN}")
    assert report.get("email").count == 3
    assert report.get("email").distinct == 2


def test_email_long_tld_is_not_shown_in_full():
    address = "pat.lee" + "@" + "studio-nine" + ".ventures"
    report = scan(address)
    assert report.get("email").samples == ("p***@s***.v***",)
    assert_no_leak(report, address)


@pytest.mark.parametrize("text", ["user@localhost", "pkg@1.2.3", "a..b@" + DOMAIN, "@" + DOMAIN, "x@y"])
def test_email_shapes_that_are_not_addresses(text):
    assert scan(text).get("email") is None


# --------------------------------------------------------------------------- phone

def test_phone_international_form_keeps_last_two_digits_only():
    report = scan(f"call {PHONE_INTL} today")
    summary = report.get("phone")
    assert summary.count == 1
    assert summary.samples == ("+" + "*" * 10 + "77",)
    assert_no_leak(report, PHONE_INTL)


def test_phone_nanp_separated_form_and_filters():
    report = scan(f"office {PHONE_US}, film 212-555-0147, free 800-438-2291")
    assert report.get("phone").count == 1
    assert report.get("phone").samples == ("********11",)
    assert report.ignored == {"phone.fictional": 1, "phone.toll_free": 1}


def test_phone_bare_digits_need_a_label():
    national = "0548123477"
    assert scan(f"ref {national} done").get("phone") is None
    labelled = scan(body({"mobile": national, "phone_number": 548123477, "phone_model": "X200"}))
    assert labelled.get("phone").count == 2
    assert labelled.get("phone").paths == ("$.mobile", "$.phone_number")
    assert_no_leak(labelled, national)


def test_phone_label_in_text():
    report = scan("Phone: 054-812-3477\nFax number = 03 561 2290")
    assert report.get("phone").count == 2
    assert [m.location for m in report.matches] == ["1:8", "2:14"]


@pytest.mark.parametrize("text", ["+1234", "x = y+12345678901234567890", "+1 111 111 1111 1111 1111 22"])
def test_phone_rejects_too_short_or_too_long(text):
    assert scan(text).get("phone") is None


# --------------------------------------------------------------------------- payment cards

def test_card_luhn_and_brand_required():
    report = scan(f"pan {VISA} stored")
    summary = report.get("payment_card")
    assert summary.count == 1 and summary.samples == ("visa card, 16 digits",)
    assert summary.notes == ("visa",)
    invalid = VISA[:-1] + str((int(VISA[-1]) + 1) % 10)
    assert scan(f"pan {invalid} stored").get("payment_card") is None
    assert_no_leak(report, VISA)


@pytest.mark.parametrize("prefix,brand", [
    ("542523343010990", "mastercard"), ("222300004840001", "mastercard"),
    ("37449635398431"[:14], "amex"), ("3056930902590", "diners"),
    ("353011133330000", "jcb"), ("601100099013942", "discover"),
    ("625094100000123", "unionpay"),
])
def test_card_brands_by_iin_range(prefix, brand):
    number = luhn_complete(prefix)
    if len(set(number)) <= 3:
        pytest.skip("generated number looks like a test number")
    report = scan(f"value {number} end")
    kind = "payment_card" if report.get("payment_card") else "payment_card_test"
    assert report.get(kind).notes[0] in (brand, "test card")
    assert brand in report.get(kind).samples[0]


def test_card_published_test_numbers_are_flagged_not_counted():
    report = scan("4111 1111 1111 1111 and 5555555555554444")
    assert report.get("payment_card") is None
    test = report.get("payment_card_test")
    assert test.count == 2 and test.notes == ("test card",)
    assert report.total == 0 and report.data_categories() == {}
    assert "test card" in test.samples[0]


def test_card_grouped_formats_and_trailing_digits():
    grouped = " ".join(VISA[i:i + 4] for i in range(0, 16, 4))
    dashed = "-".join(MASTERCARD[i:i + 4] for i in range(0, 16, 4))
    report = scan(f"a {grouped} 123\nb {dashed}")
    assert report.get("payment_card").count == 2
    assert report.get("payment_card").confidence == 0.85
    assert_no_leak(report, grouped, dashed)


def test_card_not_reported_under_id_like_key_but_reported_under_card_key():
    visa19 = luhn_complete("453201511283036721")
    report = scan(body({"order_id": VISA, "trace": {"sequence": VISA}}))
    assert report.get("payment_card") is None
    labelled = scan(body({"card_number": visa19, "pan": int(VISA)}))
    assert labelled.get("payment_card").count == 2
    assert labelled.get("payment_card").confidence == 0.95


def test_card_unusual_length_needs_label():
    visa13 = luhn_complete("453201511283")
    assert scan(f"n {visa13} m").get("payment_card") is None
    assert scan(body({"ccNumber": visa13})).get("payment_card").count == 1


def test_card_security_code_only_under_label():
    report = scan(body({"cvv": "947", "code": "947"}))
    assert report.get("card_security_code").count == 1
    assert report.get("card_security_code").samples == ("card security code …[redacted 3 chars]",)


@pytest.mark.parametrize("text", [
    "1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6", "1.4532015112830366", "v4532015112830366x",
    "1700000000000", "0000 0000 0000 0000",
])
def test_card_like_noise_is_ignored(text):
    assert scan(text).get("payment_card") is None


# --------------------------------------------------------------------------- IBAN

def test_iban_compact_and_spaced_forms():
    spaced = " ".join(IBAN_DE[i:i + 4] for i in range(0, len(IBAN_DE), 4))
    report = scan(f"pay to {IBAN_GB} or {spaced} BIC QFLBDEFF")
    summary = report.get("iban")
    assert summary.count == 2 and summary.distinct == 2
    assert summary.samples == ("IBAN GB, 22 characters", "IBAN DE, 22 characters")
    assert report.get("payment_card") is None
    assert_no_leak(report, IBAN_GB, IBAN_DE, spaced)


def test_iban_rejects_bad_checksum_length_and_country():
    bad_check = IBAN_DE[:2] + f"{(int(IBAN_DE[2:4]) + 1) % 97:02d}" + IBAN_DE[4:]
    text = f"{bad_check} {IBAN_DE}9 {IBAN_DE[:-1]} XX{IBAN_DE[2:]}"
    assert scan(text).get("iban") is None


def test_iban_documentation_example_is_ignored():
    example = "GB82" + "WEST" + "12345698765432"
    report = scan(f"e.g. {example}")
    assert report.get("iban") is None
    assert report.ignored == {"iban.documentation_example": 1}


# --------------------------------------------------------------------------- national identifiers

def test_ssn_dashed_is_low_confidence_and_structure_checked():
    report = scan(f"ssn {SSN}; bad 000-12-3456 666-12-3456 912-12-3456 123-00-4567 123-45-0000")
    summary = report.get("us_ssn")
    assert summary.count == 1 and summary.confidence == 0.3
    assert summary.samples == ("US Social Security number, 9 characters",)
    signal = next(s for s in report.to_signals() if s.kind == "pii.us-ssn")
    assert signal.severity == "low"
    assert_no_leak(report, SSN)


def test_ssn_label_raises_confidence_and_accepts_bare_digits():
    report = scan(body({"ssn": SSN, "social_security_number": SSN.replace("-", "")}))
    assert report.get("us_ssn").count == 2 and report.get("us_ssn").distinct == 1
    assert report.get("us_ssn").confidence == 0.8


def test_israeli_id_needs_label_and_valid_check_digit():
    wrong = IL_ID[:-1] + str((int(IL_ID[-1]) + 1) % 10)
    assert scan(f"number {IL_ID} here").types == ()
    report = scan(body({"teudat_zehut": IL_ID, "israeli_id": wrong, "zehut": int(IL_ID)}))
    assert report.get("il_id").count == 2 and report.get("il_id").distinct == 1
    assert_no_leak(report, IL_ID)


def test_spanish_dni_and_nie_letter_check():
    wrong = DNI[:8] + ("A" if DNI[8] != "A" else "B")
    report = scan(f"dni {DNI} nie {NIE} bad {wrong}")
    assert report.get("es_dni").count == 1 and report.get("es_nie").count == 1
    assert_no_leak(report, DNI, NIE)


def test_italian_codice_fiscale_structure_and_check_character():
    wrong = CF[:15] + ("A" if CF[15] != "A" else "B")
    report = scan(f"cf {CF} / {wrong}")
    assert report.get("it_codice_fiscale").count == 1
    assert report.get("it_codice_fiscale").confidence == 0.85
    assert_no_leak(report, CF)


def test_uk_nino_structure_rules():
    spaced = "CE 48 39 15 D"
    report = scan(f"{NINO} {spaced} GB123456A DA123456A CE483915E")
    summary = report.get("uk_nino")
    assert summary.count == 2 and summary.distinct == 1 and summary.confidence == 0.4
    assert summary.notes == ("structure rules only, no checksum exists",)


def test_labelled_only_numeric_identifiers():
    data = {"sin": SIN, "bsn": BSN, "pesel": PESEL, "cpf": CPF}
    assert scan(" ".join(data.values())).types == ()
    report = scan(body(data))
    assert report.counts() == {"ca_sin": 1, "br_cpf": 1, "nl_bsn": 1, "pl_pesel": 1}
    assert_no_leak(report, SIN, BSN, PESEL, CPF)


def test_labelled_identifiers_reject_wrong_check_digits():
    def bump(value):
        return value[:-1] + str((int(value[-1]) + 1) % 10)
    data = {"sin": bump(SIN), "bsn": bump(BSN), "pesel": bump(PESEL), "cpf": bump(CPF)}
    assert scan(body(data)).types == ()


def test_cpf_punctuated_form_is_detected_without_label():
    formatted = f"{CPF[:3]}.{CPF[3:6]}.{CPF[6:9]}-{CPF[9:]}"
    report = scan(f"doc {formatted} ok")
    assert report.get("br_cpf").count == 1
    assert_no_leak(report, formatted)


def test_generic_national_id_key_reports_checksum_note():
    report = scan(body({"national_id": IL_ID, "id_number": "48213", "idNumber": DNI}))
    assert report.get("national_id").count == 1
    assert report.get("national_id").notes[0].startswith("checksum consistent with Luhn")
    assert report.get("es_dni").count == 1
    assert_no_leak(report, IL_ID)


def test_documentation_identifiers_are_ignored():
    report = scan("dni 12345678Z cf RSSMRA85T10A562S ssn 123-45-6789")
    assert report.types == ()
    assert set(report.ignored) == {
        "es_dni.documentation_example", "it_codice_fiscale.documentation_example",
        "us_ssn.documentation_example",
    }


# --------------------------------------------------------------------------- labelled context

@pytest.mark.parametrize("value,fmt", [
    ("1991-07-23", "YYYY-MM-DD"), ("1991-07-23T00:00:00Z", "YYYY-MM-DD"),
    ("23/07/1991", "DD/MM/YYYY or MM/DD/YYYY"), ("19910723", "YYYYMMDD"),
    ("23 July 1991", "day month year"), ("Jul 23, 1991", "month day year"),
])
def test_date_of_birth_formats_under_label(value, fmt):
    report = scan(body({"user": {"dateOfBirth": value}}))
    summary = report.get("date_of_birth")
    assert summary.count == 1 and summary.samples == (f"date of birth, format {fmt}",)
    assert summary.paths == ("$.user.dateOfBirth",)
    assert_no_leak(report, value)


def test_date_without_birth_label_is_not_reported():
    report = scan(body({"created": "1991-07-23", "birth_place": "1991-07-23", "dob_verified": "1991-07-23"}))
    assert report.types == ()
    assert scan("released 1991-07-23").types == ()


@pytest.mark.parametrize("value", ["1991-13-01", "1991-02-30", "1791-07-23", "soon", "31/31/1991"])
def test_date_of_birth_rejects_impossible_dates(value):
    assert scan(body({"dob": value})).get("date_of_birth") is None


def test_date_of_birth_label_in_text_and_year_only():
    report = scan("Date of birth: 23 July 1991. Next line")
    assert report.get("date_of_birth").count == 1
    year = scan(body({"birth_year": 1991}))
    assert year.get("date_of_birth").samples == ("date of birth, year only",)


def test_postal_address_only_in_labelled_json_keys():
    street = "48 Juniper Lane"
    data = {
        "address": {"line1": street, "city": "Harborview", "postcode": "HV4 2QT"},
        "street": street, "email_address": "n/a text", "ip_address": "none here",
        "city": "Harborview", "notes": street,
    }
    report = scan(body(data))
    assert report.get("postal_address").count == 3
    assert report.get("postal_address").samples[0] == "postal address, 15 characters"
    assert report.get("postcode").count == 1
    assert "$.notes" not in report.get("postal_address").paths
    assert_no_leak(report, street, "Harborview", "HV4 2QT")
    assert scan(f"street: {street}").get("postal_address") is None


def test_public_ip_addresses_reported_private_ignored():
    text = f"client {PUBLIC_IP} via 10.1.2.3, 192.168.1.9, 127.0.0.1, 203.0.113.7, 8.8.8.8"
    report = scan(text)
    summary = report.get("ip_address")
    assert summary.count == 1 and summary.samples == ("81.*.*.*",) and summary.confidence == 0.4
    assert report.ignored == {"ip_address.non_public": 4, "ip_address.public_resolver": 1}
    assert_no_leak(report, PUBLIC_IP)


def test_ipv6_public_reported_documentation_range_ignored():
    report = scan(f"addr {PUBLIC_IP6} doc 2001:db8::1 time 2024:01:02 mac 2a:1b:3c:4d:5e:6f")
    assert report.get("ip_address").count == 1
    assert report.get("ip_address").samples == ("2a02:*",)
    assert report.ignored == {"ip_address.non_public": 1}
    assert_no_leak(report, PUBLIC_IP6)


def test_ip_version_strings_are_not_addresses_and_label_raises_confidence():
    assert scan("server version 81.2.69.142 and Chrome/81.2.69.142 v81.2.69.142").types == ()
    report = scan(body({"last_login_ip": PUBLIC_IP, "build_version": PUBLIC_IP}))
    assert report.get("ip_address").count == 1 and report.get("ip_address").confidence == 0.7


def test_geolocation_pair_in_json_object():
    report = scan(body({"home": {"lat": 32.08531, "lng": 34.78184}, "shop": {"lat": 32.1, "lng": 34.8}}))
    summary = report.get("geolocation")
    assert summary.count == 1 and summary.paths == ("$.home",)
    assert summary.samples == ("coordinate pair, 5 decimal places",)
    assert_no_leak(report, "32.08531", "34.78184")


def test_geolocation_geojson_list_string_and_text_forms():
    data = {"location": {"coordinates": [34.78184, 32.08531]}, "gps": "32.08531, 34.78184",
            "polygon": {"coordinates": [[34.78184, 32.08531], [34.79184, 32.09531]]}}
    assert scan(body(data)).get("geolocation").count == 2
    text = scan('marker({latitude: "32.08531", longitude: "34.78184"})')
    assert text.get("geolocation").count == 1


@pytest.mark.parametrize("pair", [(0.0, 0.0), (132.08531, 34.78184), (32.08, 34.78)])
def test_geolocation_rejects_null_island_out_of_range_and_coarse(pair):
    assert scan(body({"lat": pair[0], "lng": pair[1]})).get("geolocation") is None


def test_passport_and_driver_licence_need_label():
    passport, licence = "QF" + "4829173", "D" + "4410-7723-9051"
    assert scan(f"doc {passport} / {licence}").types == ()
    report = scan(body({"passport_number": passport, "driversLicenseNumber": licence,
                        "passport_expiry": "2031-04-01", "passport_country": "NL"}))
    assert report.counts() == {"passport_number": 1, "driver_licence_number": 1}
    assert report.get("passport_number").samples == ("passport number, 9 characters",)
    assert_no_leak(report, passport, licence)


# --------------------------------------------------------------------------- credentials

def test_credentials_in_labelled_keys_are_reported_as_credential_exposure():
    answer = "Maplewood Primary"
    data = {"password": PASSWORD, "password_hash": BCRYPT, "otp": 482913,
            "security_answer": answer, "totp_secret": TOTP_SEED}
    report = scan(body(data))
    assert report.counts() == {"password": 1, "password_hash": 1, "otp_secret": 2, "security_answer": 1}
    assert report.data_categories() == {
        "credentials": ["password", "password_hash", "otp_secret", "security_answer"]}
    assert report.get("password").samples == (f"password value …[redacted {len(PASSWORD)} chars]",)
    assert report.get("password_hash").notes == ("bcrypt",)
    assert all(m.fingerprint == "" for m in report.matches)
    assert_no_leak(report, PASSWORD, BCRYPT, answer, "482913", TOTP_SEED)


def test_hash_shaped_value_under_password_key_is_called_a_hash():
    digest = "9f" * 16
    report = scan(body({"password": digest, "pwd": "c4" * 32}))
    assert report.get("password") is None
    assert report.get("password_hash").count == 2
    assert "MD5-shaped" in report.get("password_hash").samples[0]
    assert_no_leak(report, digest)


@pytest.mark.parametrize("key,value", [
    ("password", "********"), ("password", "[redacted]"), ("password", None), ("password", True),
    ("password", ""), ("password", "Password must be at least 8 characters"),
    ("password_changed_at", "2025-01-01"), ("password_policy", "strong-only"),
    ("has_password", "yes-indeed"), ("otp_enabled", "enabled"), ("password_hint", "pet name"),
])
def test_credential_keys_that_hold_no_secret(key, value):
    report = scan(body({key: value}))
    assert report.data_categories().get("credentials") is None


def test_text_mode_credentials_need_a_quoted_value():
    report = scan('cfg = {password: "' + PASSWORD + '", pwd: userInput, password: e.target.value}')
    assert report.get("password").count == 1
    assert report.get("password").confidence == 0.55
    assert_no_leak(report, PASSWORD)


def test_reset_token_key_is_a_credential_secret():
    token = "rt" + "-" + "9c1e7a4405b2"
    report = scan(body({"password_reset_token": token, "verification_code": "771204"}))
    assert report.get("otp_secret").count == 2
    assert_no_leak(report, token, "771204")


# --------------------------------------------------------------------------- hints and categories

def test_category_hints_from_json_keys_never_include_values():
    data = {"diagnosis": "kx-finding-7Q", "salary": 71250, "religion": "undisclosed-x",
            "first_name": "Jordan", "blood_type": None, "health_check": "ok", "allergies": []}
    report = scan(body(data))
    assert report.category_hints == {
        "financial": {"salary": 1}, "health": {"diagnosis": 1},
        "identity": {"first_name": 1}, "special_category": {"religion": 1},
    }
    assert report.data_categories() == {
        "identity": ["key:first_name"], "financial": ["key:salary"],
        "special_category_hints": ["key:diagnosis", "key:religion"],
    }
    assert_no_leak(report, "kx-finding-7Q", "71250", "undisclosed-x", "Jordan")
    assert any(s.kind == "pii.category-hint" and s.severity == "info" for s in report.to_signals())


def test_data_categories_cover_all_groups_in_fixed_order():
    data = {"email": EMAIL, "dob": "1991-07-23", "iban": IBAN_DE, "password": PASSWORD,
            "ip": PUBLIC_IP, "diagnosis": "x-ray"}
    assert list(scan(body(data)).data_categories()) == list(mod.CATEGORIES)


# --------------------------------------------------------------------------- JSON structure

def test_json_paths_are_concrete_in_matches_and_generic_in_summaries():
    data = {"data": {"users": [{"contact": {"email": EMAIL}}, {"contact": {"email": "x.y@" + DOMAIN}}]}}
    report = scan(body(data))
    assert [m.location for m in report.matches] == [
        "$.data.users[0].contact.email", "$.data.users[1].contact.email"]
    assert report.paths() == {"email": ["$.data.users[*].contact.email"]}
    assert report.mode == "json"


def test_unsafe_object_keys_are_hidden_and_scanned_as_values():
    other = "casey.north" + "@" + DOMAIN
    data = {"by_email": {EMAIL: {"plan": "pro"}, other: {"plan": "free"}}, "user 12345678": {"a": 1}}
    report = scan(body(data))
    assert report.get("email").count == 2
    assert report.get("email").paths == ("$.by_email.{key}~key",)
    assert_no_leak(report, EMAIL, other, "12345678")


def test_bulk_exposure_counts_records_and_distinct_values():
    users = [{"id": i, "email": f"member{i}.q@{DOMAIN}", "phone": "+97254812%04d" % i,
              "team_lead": EMAIL, "password_hash": BCRYPT} for i in range(12)]
    report = scan(body({"data": {"users": users}}))
    bulk = {b.pii_type: b for b in report.bulk}
    assert bulk["email"] == BulkExposure("email", "$.data.users", 12, 13,
                                         ("$.data.users[*].email", "$.data.users[*].team_lead"))
    assert bulk["phone"].records == 12 and bulk["phone"].distinct == 12
    assert bulk["password_hash"].distinct == 1
    assert report.records_exposed == 12
    signal = next(s for s in report.to_signals() if s.kind == "pii.bulk-exposure")
    assert "records exposed: 12" in signal.title and signal.severity == "high"
    assert signal.location == "$.data.users"
    assert_no_leak(report, EMAIL, BCRYPT, *(f"member{i}.q@{DOMAIN}" for i in range(3)))


def test_bulk_exposure_needs_enough_records():
    users = [{"email": f"member{i}.q@{DOMAIN}"} for i in range(mod.BULK_MIN_RECORDS - 1)]
    report = scan(body(users))
    assert report.bulk == () and report.records_exposed == 0
    assert report.get("email").count == mod.BULK_MIN_RECORDS - 1


def test_bulk_exposure_uses_outermost_array_with_enough_elements():
    inner = [{"users": [{"email": f"m{i}.q@{DOMAIN}", "aliases": [f"a{i}.q@{DOMAIN}", f"b{i}.q@{DOMAIN}"]}
                        for i in range(7)]}]
    report = scan(body(inner))
    assert [(b.array_path, b.records, b.distinct) for b in report.bulk] == [("$[*].users", 7, 21)]


def test_bulk_exposure_for_id_keyed_maps_and_scalar_arrays():
    as_map = {"users": {f"-Nq{i}x8Zt{i * 7}": {"email": f"m{i}.q@{DOMAIN}", "n": i} for i in range(9)}}
    report = scan(body(as_map))
    assert [(b.array_path, b.records) for b in report.bulk] == [("$.users", 9)]
    assert report.matches[0].location == "$.users{0}.email"
    assert "-Nq1x8Zt7" not in output(report)
    flat = scan(body({"recipients": [f"m{i}.q@{DOMAIN}" for i in range(6)]}))
    assert [(b.array_path, b.records) for b in flat.bulk] == [("$.recipients", 6)]


def test_ndjson_and_xssi_prefixed_json_are_walked():
    lines = "\n".join(json.dumps({"email": f"m{i}.q@{DOMAIN}"}) for i in range(6))
    report = scan(lines)
    assert report.mode == "ndjson" and report.bulk[0].array_path == "$"
    prefixed = scan(")]}',\n" + body({"email": EMAIL}))
    assert prefixed.mode == "json" and prefixed.paths() == {"email": ["$.email"]}


def test_json_string_leaf_with_several_values():
    report = scan(body({"note": f"cc {EMAIL}, call {PHONE_INTL}, card {VISA}"}))
    assert report.counts() == {"email": 1, "phone": 1, "payment_card": 1}
    assert all(m.location == "$.note" for m in report.matches)
    assert report.get("email").confidence == 0.85
    assert scan(body({"contact": EMAIL})).get("email").confidence == 0.95


def test_object_with_dissimilar_children_is_not_treated_as_a_map():
    data = {"user": {"email": EMAIL}, "plan": {"tier": "pro"}, "limits": {"seats": 5},
            "flags": {"beta": True}, "theme": {"dark": False}}
    report = scan(body(data))
    assert report.matches[0].location == "$.user.email" and report.bulk == ()


def test_seeded_synthetic_records_never_leak_in_any_shape():
    import random
    import string
    rng = random.Random(20260)

    def word(size, alphabet=string.ascii_lowercase):
        return "".join(rng.choice(alphabet) for _ in range(size))

    for round_number in range(60):
        email = f"{word(8)}.{word(6)}@{word(9)}.{rng.choice(['io', 'dev', 'org'])}"
        phone = "+" + str(rng.randint(2, 9)) + "".join(rng.choice(string.digits) for _ in range(11))
        card = luhn_complete(rng.choice(["4", "52", "2230"]).ljust(15, str(rng.randint(3, 9)))[:9]
                             + "".join(rng.choice("123456789") for _ in range(6)))
        secret = word(14, string.ascii_letters + string.digits + "!#%-_")
        street = f"{rng.randint(11, 999)} {word(7).title()} Road"
        record = {"email": email, "phone": phone, "cardNumber": card, "password": secret,
                  "address": {"street": street}}
        raws = [email, phone, card, secret, street]
        shapes = [
            body({"data": [record] * 6}),
            body({"note": " | ".join(raws), "items": raws}),
            "\n".join(json.dumps(record) for _ in range(5)),
            f"<p>{email} {phone} card {card}</p><script>c={{\"password\":\"{secret}\","
            f"\"street\":\"{street}\"}}</script>",
            body({email: record, phone: {"k": 1}}),
        ]
        report = scan(shapes[round_number % len(shapes)], source=f"https://h.dev/u?e={email}")
        assert report.total >= 3
        assert_no_leak(report, *raws)


# --------------------------------------------------------------------------- caps and bounds

def test_depth_cap_marks_report_truncated():
    nested = {"email": EMAIL}
    for _ in range(mod.MAX_JSON_DEPTH + 5):
        nested = {"n": nested}
    report = scan(body(nested))
    assert report.truncated and report.get("email") is None
    shallow = {"email": EMAIL}
    for _ in range(mod.MAX_JSON_DEPTH - 2):
        shallow = {"n": shallow}
    assert scan(body(shallow)).get("email").count == 1


def test_node_cap_marks_report_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_JSON_NODES", 50)
    report = scan(body([{"email": f"m{i}.q@{DOMAIN}"} for i in range(200)]))
    assert report.truncated and 0 < report.get("email").count < 200


def test_count_cap_marks_type_truncated_and_statement_says_at_least(monkeypatch):
    monkeypatch.setattr(mod, "MAX_COUNTED_PER_TYPE", 25)
    report = scan(" ".join(f"m{i}.q@{DOMAIN}" for i in range(60)))
    summary = report.get("email")
    assert summary.count == 25 and summary.truncated and report.truncated
    assert "at least 25 email addresses" in report.impact_statement()


def test_max_matches_per_type_limits_detail_not_counts():
    text = " ".join(f"m{i}.q@{DOMAIN}" for i in range(40))
    report = scan(text, max_matches_per_type=3)
    assert len(report.matches) == 3 and report.get("email").count == 40
    assert report.get("email").distinct == 40
    assert scan(text, max_matches_per_type=0).matches == ()
    assert len(scan(text).matches) == 40


@pytest.mark.parametrize("value", [True, "5", 2.5, None])
def test_max_matches_per_type_must_be_an_int(value):
    with pytest.raises(TypeError):
        scan_pii("x", max_matches_per_type=value)


def test_input_longer_than_limit_is_cut_and_flagged(monkeypatch):
    monkeypatch.setattr(mod, "MAX_INPUT_CHARS", 64)
    report = scan(f"{EMAIL} " + "z" * 100 + f" late.person@{DOMAIN}")
    assert report.truncated and report.get("email").count == 1


# --------------------------------------------------------------------------- salt and fingerprints

def test_fingerprints_are_short_hex_and_stable_for_one_salt():
    first, second = scan(f"{EMAIL} and {EMAIL}"), scan(f"{EMAIL} and {EMAIL}")
    prints = [m.fingerprint for m in first.matches]
    assert prints[0] == prints[1] and re.fullmatch(r"[0-9a-f]{12}", prints[0])
    assert first.to_dict() == second.to_dict()


def test_different_salts_give_unrelated_fingerprints():
    one = scan(EMAIL, salt=b"salt-one").matches[0].fingerprint
    two = scan(EMAIL, salt=b"salt-two").matches[0].fingerprint
    assert one != two
    assert scan(EMAIL, salt="salt-one").matches[0].fingerprint == one


def test_default_salt_is_random_per_call_and_only_changes_fingerprints():
    def stripped(report):
        data = report.to_dict()
        for match in data["matches"]:
            match["fingerprint"] = ""
        return data
    text = f"{EMAIL} {PHONE_INTL} {IBAN_DE}"
    first, second = scan_pii(text), scan_pii(text)
    assert [m.fingerprint for m in first.matches] != [m.fingerprint for m in second.matches]
    assert stripped(first) == stripped(second)


def test_salt_is_never_part_of_the_output():
    salt = "correlation-salt-7f3a91"
    report = scan(body({"email": EMAIL}), salt=salt)
    assert salt not in output(report) and salt.encode().hex() not in output(report)


@pytest.mark.parametrize("salt,error", [(b"", ValueError), ("", ValueError), (12, TypeError), ([1], TypeError)])
def test_unusable_salt_raises_documented_error(salt, error):
    with pytest.raises(error):
        scan_pii("x", salt=salt)


def test_fingerprint_is_not_a_plain_hash_of_the_value():
    import hashlib
    fingerprint = scan(EMAIL).matches[0].fingerprint
    for digest in (hashlib.sha256, hashlib.sha1, hashlib.md5):
        assert not digest(EMAIL.encode()).hexdigest().startswith(fingerprint)


# --------------------------------------------------------------------------- report surface

def test_source_label_loses_query_fragment_and_userinfo():
    key = "sk" + "-" + "7741aa90"
    report = scan(EMAIL, source=f"https://ops:{key}@api.fictional-host.dev/v1/users?email={EMAIL}&t={key}#frag")
    assert report.source == "https://api.fictional-host.dev/v1/users"
    assert key not in output(report)
    assert_no_leak(report, EMAIL)


def test_impact_statement_is_two_or_three_neutral_sentences():
    users = [{"email": f"member{i}.q@{DOMAIN}", "dob": "1991-07-%02d" % (i + 1), "diagnosis": "d"}
             for i in range(8)]
    statement = scan(body({"users": users}), source="GET /api/users").impact_statement()
    assert statement.startswith("The captured response from GET /api/users contained personal data in 2 categories")
    assert "8 email addresses" in statement and "8 dates of birth" in statement
    assert "repeats across 8 elements of the array at $.users" in statement
    assert "health data (diagnosis)" in statement
    assert len(re.findall(r"\.(?: |$)", statement)) == 3
    single = scan(EMAIL).impact_statement()
    assert "1 category: contact (1 email address)" in single
    assert len(re.findall(r"\.(?: |$)", single)) == 2
    for text in (statement, single):
        assert not re.search(r"vulnerab|critical|attacker|hacked", text, re.I)


def test_impact_statement_when_nothing_or_only_hints_found():
    empty = scan("plain words only").impact_statement()
    assert empty.startswith("No personal data values were detected")
    assert len(re.findall(r"\.(?: |$)", empty)) == 2
    hinted = scan(body({"salary": 5})).impact_statement()
    assert "although key names suggest financial data (salary)" in hinted


def test_signals_are_factual_sorted_and_masked():
    data = {"users": [{"email": f"member{i}.q@{DOMAIN}", "card_number": VISA} for i in range(6)]}
    report = scan(body(data), source="GET /users")
    signals = report.to_signals()
    assert signals and all(isinstance(s, Signal) and s.analyzer == "pii_scan" for s in signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    by_kind = {s.kind: s for s in signals}
    assert by_kind["pii.payment-card"].severity == "high"
    assert by_kind["pii.email"].severity == "medium"
    assert by_kind["pii.email"].title == "Email address observed in response (6 values, 6 distinct)"
    assert by_kind["pii.email"].location == "$.users[*].email"
    assert by_kind["pii.payment-card"].evidence == "visa card, 16 digits"
    assert all("vulnerab" not in s.title.lower() for s in signals)
    assert all(s.detail["source"] == "GET /users" for s in signals)


def test_to_dict_is_json_serialisable_and_complete():
    report = scan(body({"email": EMAIL, "salary": 1}))
    data = json.loads(json.dumps(report.to_dict()))
    assert set(data) == {
        "analyzer", "source", "mode", "scanned_chars", "truncated", "total", "records_exposed",
        "types", "matches", "bulk", "category_hints", "ignored", "data_categories",
        "impact_statement",
    }
    assert data["types"][0]["type"] == "email" and data["matches"][0]["masked"] == "j***@q***.io"
    assert isinstance(report, PiiReport) and isinstance(report.matches[0], PiiMatch)
    assert isinstance(report.types[0], PiiTypeSummary)
    assert report.counts() == {"email": 1} and report.distinct_counts() == {"email": 1}
    assert report.samples() == {"email": ["j***@q***.io"]}


def test_types_are_listed_in_fixed_order_regardless_of_input_order():
    forward = scan(f"{PUBLIC_IP} {IBAN_DE} {EMAIL}")
    backward = scan(f"{EMAIL} {IBAN_DE} {PUBLIC_IP}")
    assert list(forward.counts()) == list(backward.counts()) == ["email", "iban", "ip_address"]
    assert [m.location for m in forward.matches] == ["1:1", "1:13", "1:36"]


# --------------------------------------------------------------------------- hostile and malformed input

@pytest.mark.parametrize("value", [None, "", "   \n\t", b"", bytearray()])
def test_empty_input_gives_empty_report(value):
    report = scan(value)
    assert report.types == () and report.matches == () and report.mode == "empty"
    assert report.total == 0 and report.to_signals() == []
    assert report.impact_statement().startswith("No personal data values")


def test_bytes_input_with_invalid_utf8_is_scanned():
    report = scan(b"\xff\xfe broken " + EMAIL.encode() + b" \x00\x80 tail")
    assert report.get("email").count == 1


@pytest.mark.parametrize("text", [
    "[" * 50_000, "{" * 50_000, '{"a":' * 20_000, '{"a": [1, 2', "[1, 2,, 3]", '{"n": ' + "9" * 5000 + "}",
    '{"k": "\\ud800"}', '{"k": NaN, "j": -Infinity}', "\x00" * 1000, "\ud800 lone surrogate",
    '{"email": {"email": {"email": []}}}', "[[[[[[]]]]]]", '{"": ""}', "<!DOCTYPE x [<!ENTITY a 'b'>]>",
])
def test_malformed_and_hostile_bodies_never_raise(text):
    report = scan(text)
    assert isinstance(report.to_dict(), dict)
    assert report.total == 0


def test_non_string_input_is_coerced_not_crashed():
    assert scan(12345).types == ()
    assert scan({"email": EMAIL}).get("email").count == 1


def test_unicode_digits_do_not_reach_checksum_code():
    arabic = "".join(chr(0x0660 + int(d)) for d in VISA)
    assert scan(f"n {arabic} m").types == ()
    assert scan(body({"card_number": arabic, "ssn": arabic[:9]})).types == ()


def test_key_flood_is_capped(monkeypatch):
    monkeypatch.setattr(mod, "_MAX_DISTINCT_KEYS", 10)
    data = {f"field{i}": "v" for i in range(40)}
    data["email"] = EMAIL
    report = scan(body(data))
    assert report.truncated and report.get("email").count == 1


@pytest.mark.parametrize("unit", [
    "@", "a@", "1", "1 ", ":", "1.", "+1", "A", '"dob":', "DE00 ", "4532 ", "a.b@c.d-", "2a02:",
    "lat: 1.5 ", "password: 'x' ", "123-45-", "CE 12 ", "x@y." + "z" * 30 + " ",
])
def test_one_megabyte_hostile_input_finishes_quickly(unit):
    text = unit * (1_000_000 // len(unit))
    started = time.perf_counter()
    report = scan(text)
    assert time.perf_counter() - started < 2.0
    assert isinstance(report, PiiReport)


def test_large_json_document_finishes_quickly_and_reports_bulk():
    users = [{"id": i, "email": f"member{i}.q@{DOMAIN}", "phone": "+9725481%05d" % i,
              "profile": {"dob": "1991-07-23", "tags": ["a", "b"]}} for i in range(9000)]
    text = body({"users": users})
    assert len(text) > 1_000_000
    started = time.perf_counter()
    report = scan(text)
    assert time.perf_counter() - started < 2.0
    assert report.records_exposed == 9000 and report.get("email").distinct == 9000


# --------------------------------------------------------------------------- whole-report leak check

def test_no_raw_value_appears_anywhere_in_a_mixed_json_report():
    street = "48 Juniper Lane"
    answer = "Maplewood Primary"
    passport = "QF" + "4829173"
    records = [{
        "email": EMAIL, "phone": PHONE_INTL, "dob": "1991-07-23", "ssn": SSN,
        "teudat_zehut": IL_ID, "dni": DNI, "codice_fiscale": CF, "nino": NINO, "sin": SIN,
        "cpf": CPF, "bsn": BSN, "pesel": PESEL, "passport_number": passport,
        "card": {"card_number": VISA, "cvv": "947"}, "iban": IBAN_DE,
        "address": {"street": street, "zip": "90417"}, "password": PASSWORD,
        "password_hash": BCRYPT, "security_answer": answer, "last_ip": PUBLIC_IP,
        "home": {"lat": 32.08531, "lng": 34.78184}, "diagnosis": "kx-finding-7Q",
    } for _ in range(6)]
    report = scan(body({"result": records}), source="GET /export")
    assert len(report.types) >= 20
    assert set(report.data_categories()) == set(mod.CATEGORIES)
    assert_no_leak(report, EMAIL, PHONE_INTL, "1991-07-23", SSN, IL_ID, DNI, CF, NINO, SIN, CPF, BSN,
                   PESEL, passport, VISA, IBAN_DE, street, "90417", PASSWORD, BCRYPT, answer,
                   PUBLIC_IP, "32.08531", "34.78184", "kx-finding-7Q")
    for match in report.matches:
        assert match.masked and match.location.startswith("$.result[")


def test_no_raw_value_appears_anywhere_in_a_text_report():
    grouped = " ".join(VISA[i:i + 4] for i in range(0, 16, 4))
    text = (f"<p>Contact {EMAIL} or {PHONE_US} / {PHONE_INTL}</p>\n"
            f"<p>SSN: {SSN} DNI {DNI} NINO {NINO} CF {CF}</p>\n"
            f"<script>var u = {{\"password\": \"{PASSWORD}\", \"dob\": \"1991-07-23\"}};</script>\n"
            f"card {grouped} iban {IBAN_GB} from {PUBLIC_IP} / {PUBLIC_IP6}\n")
    report = scan(text)
    assert set(report.counts()) >= {
        "email", "phone", "us_ssn", "es_dni", "uk_nino", "it_codice_fiscale", "password",
        "date_of_birth", "payment_card", "iban", "ip_address"}
    assert_no_leak(report, EMAIL, PHONE_US, PHONE_INTL, SSN, DNI, NINO, CF, PASSWORD, "1991-07-23",
                   grouped, VISA, IBAN_GB, PUBLIC_IP, PUBLIC_IP6)


# --------------------------------------------------------------------------- module hygiene

def test_public_names_exist_and_module_is_offline():
    for name in mod.__all__:
        assert hasattr(mod, name), name
    source = open(mod.__file__, encoding="utf-8").read()
    for forbidden in ("import socket", "import subprocess", "urllib.request", "requests",
                      "eval(", "exec(", "pickle", "open("):
        assert forbidden not in source, forbidden
    assert "Stop at the minimum needed to prove exposure" in mod.__doc__
    assert "Do not retain other people's data" in mod.__doc__
    assert "Redact evidence before reporting" in mod.__doc__


def test_iban_length_table_and_type_registry_are_consistent():
    assert all(len(code) == 2 and code.isupper() and 15 <= size <= 31
               for code, size in mod.IBAN_LENGTHS.items())
    categories = {spec[0] for spec in mod.PII_TYPES.values()}
    assert categories <= set(mod.CATEGORIES) | {"test_data"}
    assert all(spec[3] in ("info", "low", "medium", "high") for spec in mod.PII_TYPES.values())
