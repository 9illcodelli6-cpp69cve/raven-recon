"""Personal-data detector for response bodies RAVEN has already captured.

Purpose
    ``scan_pii`` tells the researcher *what kind* of personal data a captured
    response exposes and *how much*, so the impact section of a data-exposure
    finding can be written precisely without copying anybody's data around. It
    reports a type, a count, a location, a masked sample and a salted, truncated
    fingerprint per match. It never returns, stores or logs a raw personal value.

Handling note (read before using the output in a report)
    * Stop at the minimum needed to prove exposure. One response that shows the
      data types and the record count is evidence; paging through the rest of a
      data set is not.
    * Do not retain other people's data. Keep the masked report, not the body.
      If the captured body must be kept for the vendor, keep it only as long as
      the programme requires and delete it afterwards.
    * Redact evidence before reporting. Screenshots and response excerpts need
      the same masking this module applies; ``impact_statement()`` and
      ``to_dict()`` are safe to paste, the original body is not.

What is detected
    Validation is used instead of a bare pattern wherever a checksum exists.

    * Email addresses (role addresses, example domains and asset names such as
      ``logo@2x.png`` are counted under ``ignored`` instead of being reported).
    * Phone numbers: ``+`` international form, separated NANP national form, and
      any plausible number under a phone-labelled key.
    * Payment card numbers: Luhn check plus IIN brand and length. Published test
      numbers are reported separately as ``payment_card_test`` ("test card").
    * IBAN: mod-97 check and an exact-length table for the listed countries.
    * National identifiers. Without a label: US SSN (dashed, structure rules
      only, low confidence), Spanish DNI/NIE (letter check), Italian codice
      fiscale (structure and check character), UK National Insurance number
      (structure only), Brazilian CPF in its punctuated form (check digits).
      Only under a matching key or label: Israeli ID and Canadian SIN (Luhn),
      Dutch BSN (11-test), Polish PESEL (checksum and date), bare CPF.
    * Only in labelled context: dates of birth, passport and driver-licence
      numbers, postal addresses and postcodes (JSON-style keys), coordinate
      pairs, card security codes, and authentication secrets (password,
      password hash, one-time code or reset secret, security answer).
    * Public IPv4/IPv6 addresses as low-grade personal data. Private, reserved
      and documentation ranges are ignored.
    * JSON key names that suggest health, financial, special-category or naming
      data are returned as category hints (key names and counts, never values).

    JSON bodies (also newline-delimited JSON) are walked with depth and node
    caps so every match carries a JSON path. When one type appears in at least
    ``BULK_MIN_RECORDS`` elements of the same array (or of an object used as an
    id-keyed map) a ``BulkExposure`` records "records exposed: N" together with
    the number of distinct values.

Masking and fingerprints
    * Email ``j***@e***.com``; phone last two digits; card brand and length;
      IBAN country and length; identifiers, addresses, passports and dates as
      kind and length or format only; IP first group only; credentials as
      length only (``redact`` with nothing kept).
    * A fingerprint is ``HMAC-SHA256(salt, type + value)`` cut to
      ``FINGERPRINT_CHARS`` hex characters. It exists to count distinct values
      inside one run. With ``salt=None`` a random salt is generated per call and
      discarded, so fingerprints from different calls cannot be compared and
      cannot be brute-forced. Supply a salt only to correlate several responses
      of one run, treat it as a secret and discard it with the run. The salt is
      never part of the output. Fingerprints of credential types are never
      emitted at all.

Limits
    * A match is a review priority, not proof that a value belongs to a real
      person or that an account is affected. Counts describe one response.
    * Checksums reduce false positives; they do not prove a number was issued.
      The Israeli ID and Canadian SIN checks are the same algorithm, so those
      two are told apart by the label only.
    * Names, free-text addresses, and labels written in other alphabets are not
      detected. Codice fiscale values altered for homonyms are not recognised.
    * A JSON object key that is a plain identifier is printed in paths as it is.
      Keys that contain ``@``, several digits or unusual characters are printed
      as ``{key}``; a username used as an object key is not recognised as such.
    * Text mode (HTML, JavaScript, CSV) has no structure, so it reports counts
      and ``line:col`` positions but no bulk exposure. JSON embedded in a string
      or in HTML is scanned as text. URL-encoded values are not decoded.
    * "Records" for bulk exposure are the elements of the outermost array on a
      path that has enough elements carrying the type; with nested arrays this
      can undercount, and the distinct-value count is the safer number to quote.
    * Only the first ``MAX_INPUT_CHARS`` characters are scanned; a longer JSON
      body no longer parses after the cut and is scanned as text. At most
      ``MAX_COUNTED_PER_TYPE`` matches are counted per type and
      ``max_matches_per_type`` are kept in detail; ``truncated`` says when a cap
      was reached, in which case counts are lower bounds.
    * Output is deterministic except for fingerprints when no salt is supplied.
"""
from __future__ import annotations

import functools
import hmac
import ipaddress
import json
import os
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Any, Optional, Union

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "BULK_MIN_RECORDS",
    "BulkExposure",
    "CATEGORIES",
    "FINGERPRINT_CHARS",
    "IBAN_LENGTHS",
    "MAX_COUNTED_PER_TYPE",
    "MAX_JSON_DEPTH",
    "MAX_JSON_NODES",
    "PII_TYPES",
    "PiiMatch",
    "PiiReport",
    "PiiTypeSummary",
    "iban_valid",
    "luhn_valid",
    "scan_pii",
]

ANALYZER = "pii_scan"

FINGERPRINT_CHARS = 12
MAX_COUNTED_PER_TYPE = 20_000
MAX_JSON_DEPTH = 48
MAX_JSON_NODES = 150_000
BULK_MIN_RECORDS = 5

_MAX_CANDIDATES = 20_000        # regex candidates examined per detector and text
_MAX_PAIR_CANDIDATES = 60_000   # "key: value" separators examined in text mode
_MAX_DISTINCT_KEYS = 20_000     # distinct key names classified per call
_MAX_SAMPLES = 5
_MAX_PATHS = 10
_MAX_HINT_KEYS = 40
_MAX_BULK_LEVELS = 6
_MAX_BULK_GROUPS = 2_000
_GEO_MIN_DECIMALS = 4
_SALT_BYTES = 16

CATEGORIES = (
    "contact", "identity", "financial", "credentials", "location",
    "special_category_hints",
)

# type -> (category, singular label, plural label, base review priority)
PII_TYPES: dict[str, tuple[str, str, str, str]] = {
    "email": ("contact", "email address", "email addresses", "low"),
    "phone": ("contact", "phone number", "phone numbers", "low"),
    "postal_address": ("contact", "postal address", "postal addresses", "low"),
    "postcode": ("contact", "postcode", "postcodes", "info"),
    "date_of_birth": ("identity", "date of birth", "dates of birth", "low"),
    "us_ssn": ("identity", "US Social Security number", "US Social Security numbers", "medium"),
    "il_id": ("identity", "Israeli ID number", "Israeli ID numbers", "medium"),
    "es_dni": ("identity", "Spanish DNI number", "Spanish DNI numbers", "medium"),
    "es_nie": ("identity", "Spanish NIE number", "Spanish NIE numbers", "medium"),
    "it_codice_fiscale": ("identity", "Italian fiscal code", "Italian fiscal codes", "medium"),
    "uk_nino": ("identity", "UK National Insurance number", "UK National Insurance numbers", "medium"),
    "ca_sin": ("identity", "Canadian Social Insurance Number", "Canadian Social Insurance Numbers", "medium"),
    "br_cpf": ("identity", "Brazilian CPF number", "Brazilian CPF numbers", "medium"),
    "nl_bsn": ("identity", "Dutch BSN", "Dutch BSNs", "medium"),
    "pl_pesel": ("identity", "Polish PESEL number", "Polish PESEL numbers", "medium"),
    "national_id": ("identity", "national identifier", "national identifiers", "medium"),
    "passport_number": ("identity", "passport number", "passport numbers", "medium"),
    "driver_licence_number": ("identity", "driver licence number", "driver licence numbers", "medium"),
    "payment_card": ("financial", "payment card number", "payment card numbers", "high"),
    "card_security_code": ("financial", "card security code", "card security codes", "high"),
    "iban": ("financial", "IBAN", "IBANs", "medium"),
    "password": ("credentials", "password value", "password values", "high"),
    "password_hash": ("credentials", "password hash", "password hashes", "medium"),
    "otp_secret": ("credentials", "one-time code or reset secret", "one-time codes or reset secrets", "medium"),
    "security_answer": ("credentials", "security answer", "security answers", "medium"),
    "ip_address": ("location", "public IP address", "public IP addresses", "info"),
    "geolocation": ("location", "coordinate pair", "coordinate pairs", "low"),
    "payment_card_test": ("test_data", "test card number", "test card numbers", "info"),
}
_TYPE_ORDER = {name: index for index, name in enumerate(PII_TYPES)}
_NO_FINGERPRINT = frozenset(n for n, spec in PII_TYPES.items() if spec[0] == "credentials")

_REFERENCE = "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"

# IBAN total length per country (SWIFT IBAN registry); only entries known for certain.
IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24,
    "DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GI": 23,
    "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IS": 26, "IT": 27, "LI": 21,
    "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28,
    "PT": 25, "RO": 24, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TR": 26,
}
# Registry and documentation examples; valid by checksum but nobody's account.
_IBAN_EXAMPLES = frozenset({
    "GB82WEST12345698765432", "DE89370400440532013000", "NL91ABNA0417164300",
    "FR1420041010050500013M02606", "ES9121000418450200051332",
    "IT60X0542811101000000123456", "BE68539007547034", "CH9300762011623852957",
    "AT611904300234573201",
})

# Card numbers published by payment providers for sandbox use.
_TEST_CARDS = frozenset({
    "4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556",
    "4222222222222", "5555555555554444", "5105105105105100", "2223003122003222",
    "5200828282828210", "378282246310005", "371449635398431", "378734493671000",
    "6011111111111117", "6011000990139424", "30569309025904", "38520000023237",
    "3530111333300000", "3566002020360505", "6200000000000005",
})
_MAESTRO_PREFIXES = frozenset({5018, 5020, 5038, 5893, 6304, 6759, 6761, 6762, 6763})
# (brand, length) pairs accepted without a label; other lengths need a card key.
_UNLABELLED_CARD_SHAPES = frozenset({
    ("visa", 16), ("mastercard", 16), ("amex", 15), ("diners", 14),
    ("jcb", 16), ("discover", 16), ("unionpay", 16),
})

_ROLE_LOCALS = frozenset({
    "abuse", "accounts", "admin", "administrator", "billing", "careers", "contact",
    "customerservice", "enquiries", "feedback", "hello", "help", "helpdesk",
    "hostmaster", "hr", "info", "inquiries", "jobs", "legal", "mail", "marketing",
    "news", "newsletter", "notifications", "office", "postmaster", "press",
    "privacy", "root", "sales", "security", "service", "support", "team",
    "webmaster",
})
_ROLE_PREFIXES = ("noreply", "no-reply", "no_reply", "donotreply", "do-not-reply",
                  "do_not_reply", "mailer-daemon", "bounce")
_EXAMPLE_DOMAINS = frozenset({
    "example.com", "example.org", "example.net", "example.edu", "test.com",
    "domain.com", "yourdomain.com", "yourcompany.com", "mydomain.com",
    "company.com", "email.tld", "domain.tld",
})
_EXAMPLE_TLDS = frozenset({"example", "test", "invalid", "localhost", "local"})
_ASSET_TLDS = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "bmp", "css", "js",
    "mjs", "ts", "json", "map", "html", "htm", "woff", "ttf", "eot", "otf", "mp3",
    "mp4", "pdf", "zip", "gz", "txt", "xml", "md", "py", "go", "rb", "php",
})

_PUBLIC_RESOLVERS = frozenset({"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"})
_V4_SPECIAL = tuple(ipaddress.ip_network(net) for net in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
))
_V6_GLOBAL = ipaddress.ip_network("2000::/3")
_V6_SPECIAL = tuple(ipaddress.ip_network(net) for net in (
    "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
))

_A = re.ASCII

_INTERESTING_RE = re.compile(r"[0-9@]")
_DIGIT_RUN_RE = re.compile(r"[0-9]+")
_NON_DIGIT_RE = re.compile(r"[^0-9]")
_SEPARATOR_RE = re.compile(r"[ .\-/]")

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,8}"
    r"[A-Za-z]{2,24}(?![A-Za-z0-9\-])", _A)
_PHONE_INTL_RE = re.compile(
    r"(?<![\w+])\+[1-9][0-9]{0,3}(?:[ .\-]?\([0-9]{1,4}\))?(?:[ .\-]?[0-9]){5,13}"
    r"(?![ .\-]?[0-9])", _A)
_PHONE_NANP_RE = re.compile(
    r"(?<![\w.+\-(/])(?:1[\-. ])?(?:\((?P<a1>[2-9][0-9]{2})\) ?|(?P<a2>[2-9][0-9]{2})[\-. ])"
    r"(?P<ex>[2-9][0-9]{2})[\-. ](?P<ln>[0-9]{4})(?![\w]|[\-.][0-9])", _A)
_CARD_RE = re.compile(r"(?<![\w.+\-])[0-9](?:[ \-]?[0-9]){11,18}(?![\w]|[.\-][0-9])", _A)
_IBAN_START_RE = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2})[0-9]{2}(?=[ ]?[A-Z0-9])", _A)
_SSN_RE = re.compile(
    r"(?<![\w\-])(?!000|666|9)[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?![\w]|-[0-9])", _A)
_DNI_RE = re.compile(r"(?<![\w])([0-9]{8})[ \-]?([A-HJ-NP-TV-Z])(?![\w])", _A)
_NIE_RE = re.compile(r"(?<![\w])([XYZ])[ \-]?([0-9]{7})[ \-]?([A-HJ-NP-TV-Z])(?![\w])", _A)
_CF_RE = re.compile(
    r"(?<![\w])[A-Z]{6}[0-9]{2}[A-EHLMPRST][0-9]{2}[A-Z][0-9]{3}[A-Z](?![\w])", _A)
_NINO_RE = re.compile(
    r"(?<![\w])(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]"
    r" ?[0-9]{2} ?[0-9]{2} ?[0-9]{2} ?[A-D](?![\w])", _A)
_CPF_RE = re.compile(
    r"(?<![\w.\-])[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}(?![\w]|[.\-][0-9])", _A)
_IPV4_RE = re.compile(
    r"(?<![\w.\-])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9A-Za-z_]|\.[0-9])", _A)
_IPV6_RE = re.compile(r"(?<![\w:.])[23][0-9A-Fa-f]{3}:[0-9A-Fa-f:]{2,34}(?![\w:])", _A)
_VERSION_CONTEXT_RE = re.compile(
    r"(?<![A-Za-z])(?:version|ver|release|build|firmware|v)[\s:=\"']{0,3}$", re.I)
_GEO_TEXT_RE = re.compile(
    r"(?<![A-Za-z])lat(?:itude)?[\"']?\s{0,3}[:=]\s{0,3}[\"']?(-?[0-9]{1,2}\.[0-9]{1,12})"
    r"[\"']?\s{0,3}[,;&]?\s{0,3}[\"']?(?:lng|long|lon|longitude)[\"']?\s{0,3}[:=]\s{0,3}"
    r"[\"']?(-?[0-9]{1,3}\.[0-9]{1,12})(?![0-9])", re.I | _A)
_COORD_RE = re.compile(r"-?[0-9]{1,3}\.[0-9]{1,15}", _A)
_COORD_PAIR_RE = re.compile(
    r"\s{0,2}(-?[0-9]{1,3}\.[0-9]{1,15})\s{0,2}[,; ]\s{0,2}(-?[0-9]{1,3}\.[0-9]{1,15})\s{0,2}", _A)

# Labelled-value shapes. All are matched at the start of the value.
_NUMISH_RE = re.compile(r"[0-9][0-9 .\-/]{2,30}", _A)
_PHONE_LABEL_RE = re.compile(
    r"\+?[0-9(][0-9 ().\-/]{5,24}(?: ?(?:x|ext\.?) ?[0-9]{1,6})?", _A | re.I)
_ALNUM_ID_RE = re.compile(r"[A-Za-z0-9](?:[ \-]?[A-Za-z0-9]){3,24}", _A)
_DOB_ISO_RE = re.compile(r"([12][0-9]{3})[-/.]([0-9]{1,2})[-/.]([0-9]{1,2})", _A)
_DOB_TIME_TAIL_RE = re.compile(r"[T ][0-9:.+\-Z ]{0,30}", _A)
_DOB_DMY_RE = re.compile(r"([0-9]{1,2})[-/.]([0-9]{1,2})[-/.]([12][0-9]{3})", _A)
_DOB_COMPACT_RE = re.compile(r"([12][0-9]{3})([01][0-9])([0-3][0-9])", _A)
_MONTH = r"(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}\.?"
_DOB_DAY_FIRST_RE = re.compile(
    r"([0-9]{1,2})(?:st|nd|rd|th)? " + _MONTH + r",? ([12][0-9]{3})", _A | re.I)
_DOB_MONTH_FIRST_RE = re.compile(
    _MONTH + r" ([0-9]{1,2})(?:st|nd|rd|th)?,? ([12][0-9]{3})", _A | re.I)
_HEX_RE = re.compile(r"[0-9a-fA-F]+", _A)
_POSTCODE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 \-]{1,10}[A-Za-z0-9]", _A)

# Text mode: key is read backwards from a separator, value forwards.
_PAIR_SEP_RE = re.compile(r"[:=]")
_KEY_REV_RE = re.compile(
    r"[ \t]{0,3}([\"']?)([A-Za-z0-9_\-]{1,40}(?: [A-Za-z0-9_\-]{1,20}){0,3})", _A)
_VALUE_RE = re.compile(
    r"[ \t]{0,3}(?:\"([^\"\r\n]{1,200})\"|'([^'\r\n]{1,200})'"
    r"|([^\s\"',;&<>{}\[\]()=:][^\"',;&<>{}\[\]=:\r\n]{0,79}))")
_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", _A)
_SAFE_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]{0,47}", _A)
_XSSI_RE = re.compile(r"\A(?:\)\]\}',?|while\(1\);|for\(;;\);)\s{0,8}")

_PLACEHOLDER_VALUES = frozenset({
    "null", "none", "nil", "undefined", "n/a", "na", "true", "false", "redacted",
    "[redacted]", "<redacted>", "hidden", "<hidden>", "[hidden]", "masked",
    "[filtered]", "filtered", "removed", "string", "password", "secret",
})
_MASK_CHARS = frozenset("*•●·xX.-_#")
_SENTENCE_WORDS = ("password", "passwort", "required", "invalid", "must", "enter",
                   "please", "incorrect", "characters")

_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_CF_ODD = {
    "0": 1, "1": 0, "2": 5, "3": 7, "4": 9, "5": 13, "6": 15, "7": 17, "8": 19, "9": 21,
    "A": 1, "B": 0, "C": 5, "D": 7, "E": 9, "F": 13, "G": 15, "H": 17, "I": 19, "J": 21,
    "K": 2, "L": 4, "M": 18, "N": 20, "O": 11, "P": 3, "Q": 6, "R": 8, "S": 12, "T": 14,
    "U": 16, "V": 10, "W": 22, "X": 25, "Y": 24, "Z": 23,
}
_DOC_EXAMPLE_IDS = {
    "us_ssn": frozenset({"078051120", "219099999", "123456789"}),
    "es_dni": frozenset({"12345678Z", "00000000T"}),
    "it_codice_fiscale": frozenset({"RSSMRA85T10A562S"}),
    "uk_nino": frozenset({"AB123456C", "AA123456A"}),
    "br_cpf": frozenset({"11144477735", "12345678909"}),
    "nl_bsn": frozenset({"111222333", "123456782"}),
    "pl_pesel": frozenset({"44051401359"}),
}


# --------------------------------------------------------------------------- checksums

def luhn_valid(digits: str) -> bool:
    """Luhn mod-10 check for a string of ASCII digits."""
    if not digits or not digits.isascii() or not digits.isdigit():
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = ord(char) - 48
        if index % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def iban_valid(compact: str) -> bool:
    """Exact country length and ISO 7064 mod-97 check for a compact upper-case IBAN."""
    if IBAN_LENGTHS.get(compact[:2]) != len(compact) or not compact.isascii() or not compact.isalnum():
        return False
    if not compact[2:4].isdigit() or compact != compact.upper():
        return False
    rearranged = compact[4:] + compact[:4]
    number = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    return int(number) % 97 == 1


def _card_brand(digits: str) -> str:
    """Brand name when the IIN prefix and the length agree, else an empty string."""
    size = len(digits)
    p2, p3, p4 = int(digits[:2]), int(digits[:3]), int(digits[:4])
    if digits[0] == "4":
        return "visa" if size in (13, 16, 19) else ""
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return "mastercard" if size == 16 else ""
    if p2 in (34, 37):
        return "amex" if size == 15 else ""
    if 300 <= p3 <= 305 or p2 in (36, 38):
        return "diners" if size == 14 else ""
    if 3528 <= p4 <= 3589:
        return "jcb" if 16 <= size <= 19 else ""
    if p4 == 6011 or 644 <= p3 <= 649 or p2 == 65:
        return "discover" if 16 <= size <= 19 else ""
    if p2 == 62:
        return "unionpay" if 16 <= size <= 19 else ""
    if p4 in _MAESTRO_PREFIXES:
        return "maestro" if 12 <= size <= 19 else ""
    return ""


def _is_test_card(digits: str) -> bool:
    return digits in _TEST_CARDS or len(set(digits)) <= 3


def _ssn_valid(digits: str) -> bool:
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    return area not in ("000", "666") and area[0] != "9" and group != "00" and serial != "0000"


def _il_id_valid(digits: str) -> bool:
    if not 8 <= len(digits) <= 9:
        return False
    padded = digits.zfill(9)
    return padded != "000000000" and luhn_valid(padded)


def _sin_valid(digits: str) -> bool:
    return len(digits) == 9 and digits[0] != "0" and luhn_valid(digits)


def _bsn_valid(digits: str) -> bool:
    if len(digits) == 8:
        digits = "0" + digits
    if len(digits) != 9 or digits == "000000000":
        return False
    total = sum(int(digits[i]) * (9 - i) for i in range(8)) - int(digits[8])
    return total % 11 == 0


def _valid_day(year: int, month: int, day: int) -> bool:
    if not 1 <= month <= 12 or day < 1:
        return False
    if month == 2:
        leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
        return day <= (29 if leap else 28)
    return day <= (30 if month in (4, 6, 9, 11) else 31)


def _pesel_valid(digits: str) -> bool:
    if len(digits) != 11:
        return False
    weights = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    total = sum(int(d) * w for d, w in zip(digits, weights))
    if (10 - total % 10) % 10 != int(digits[10]):
        return False
    coded_month = int(digits[2:4])
    century = {0: 1900, 20: 2000, 40: 2100, 60: 2200, 80: 1800}.get(coded_month - coded_month % 20)
    if century is None:
        return False
    return _valid_day(century + int(digits[:2]), coded_month % 20, int(digits[4:6]))


def _cpf_valid(digits: str) -> bool:
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for size in (9, 10):
        total = sum(int(digits[i]) * (size + 1 - i) for i in range(size))
        if (total * 10) % 11 % 10 != int(digits[size]):
            return False
    return True


def _dni_valid(number: str, letter: str) -> bool:
    return _DNI_LETTERS[int(number) % 23] == letter


def _cf_valid(code: str) -> bool:
    day = int(code[9:11])
    if not (1 <= day <= 31 or 41 <= day <= 71):
        return False
    total = 0
    for index, char in enumerate(code[:15]):
        if index % 2 == 0:  # first, third, ... character
            total += _CF_ODD[char]
        else:
            total += int(char) if char.isdigit() else ord(char) - 65
    return chr(65 + total % 26) == code[15]


def _hash_scheme(value: str) -> str:
    """Name of a recognisable password-hash format, or an empty string."""
    low = value[:16].lower()
    for prefix, name in (
        ("$2a$", "bcrypt"), ("$2b$", "bcrypt"), ("$2y$", "bcrypt"),
        ("$argon2", "argon2"), ("$pbkdf2", "pbkdf2"), ("pbkdf2", "pbkdf2"),
        ("$scrypt", "scrypt"), ("scrypt:", "scrypt"), ("$1$", "md5-crypt"),
        ("$5$", "sha256-crypt"), ("$6$", "sha512-crypt"), ("{ssha", "ldap salted sha"),
        ("{sha", "ldap sha"),
    ):
        if low.startswith(prefix):
            return name
    if _HEX_RE.fullmatch(value):
        shaped = {32: "MD5-shaped", 40: "SHA-1-shaped", 64: "SHA-256-shaped",
                  128: "SHA-512-shaped"}.get(len(value))
        if shaped:
            return f"{len(value)} hex characters, {shaped}"
    return ""


# --------------------------------------------------------------------------- results

@dataclass(frozen=True)
class PiiMatch:
    """One detected value, already masked. The raw value is never stored."""

    pii_type: str
    category: str
    masked: str
    fingerprint: str      # salted, truncated; empty for credential types
    location: str         # JSON path, or "line:col" in text mode
    confidence: float
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "type": self.pii_type,
            "category": self.category,
            "masked": self.masked,
            "fingerprint": self.fingerprint,
            "location": self.location,
            "confidence": round(self.confidence, 3),
            "note": self.note,
        }


@dataclass(frozen=True)
class PiiTypeSummary:
    """Counts and masked samples for one personal-data type."""

    pii_type: str
    label: str
    category: str
    count: int
    distinct: int
    confidence: float     # highest confidence among the matches
    samples: tuple = ()   # masked samples, first distinct ones
    paths: tuple = ()     # generalised JSON paths, or "line:col" positions
    notes: tuple = ()
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "type": self.pii_type,
            "label": self.label,
            "category": self.category,
            "count": self.count,
            "distinct": self.distinct,
            "confidence": round(self.confidence, 3),
            "samples": list(self.samples),
            "paths": list(self.paths),
            "notes": list(self.notes),
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class BulkExposure:
    """One type repeated across many elements of one array ("records exposed")."""

    pii_type: str
    array_path: str
    records: int
    distinct: int
    fields: tuple = ()

    def to_dict(self) -> dict:
        return {
            "type": self.pii_type,
            "array_path": self.array_path,
            "records": self.records,
            "distinct": self.distinct,
            "fields": list(self.fields),
        }


def _join(items: list) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


@dataclass(frozen=True)
class PiiReport:
    """Result of ``scan_pii``. Every field is safe to store and to paste."""

    source: str = ""
    mode: str = "empty"            # "json" | "ndjson" | "text" | "empty"
    scanned_chars: int = 0
    truncated: bool = False
    types: tuple = ()              # PiiTypeSummary, fixed type order
    matches: tuple = ()            # PiiMatch, discovery order, capped per type
    bulk: tuple = ()               # BulkExposure, largest first
    category_hints: dict = field(default_factory=dict)   # category -> {key name: count}
    ignored: dict = field(default_factory=dict)          # reason -> count

    # -- lookups ---------------------------------------------------------
    def get(self, pii_type: str) -> Optional[PiiTypeSummary]:
        for summary in self.types:
            if summary.pii_type == pii_type:
                return summary
        return None

    def counts(self) -> dict:
        return {s.pii_type: s.count for s in self.types}

    def distinct_counts(self) -> dict:
        return {s.pii_type: s.distinct for s in self.types}

    def samples(self) -> dict:
        return {s.pii_type: list(s.samples) for s in self.types}

    def paths(self) -> dict:
        return {s.pii_type: list(s.paths) for s in self.types}

    @property
    def personal_types(self) -> tuple:
        return tuple(s for s in self.types if s.category != "test_data")

    @property
    def total(self) -> int:
        """Number of personal-data matches (test data excluded)."""
        return sum(s.count for s in self.personal_types)

    @property
    def records_exposed(self) -> int:
        """Largest per-array record count, 0 when no bulk exposure was seen."""
        return max((b.records for b in self.bulk), default=0)

    # -- summaries -------------------------------------------------------
    def data_categories(self) -> dict:
        """Category -> type names (hints as ``key:<name>``); empty categories omitted."""
        out: dict[str, list] = {name: [] for name in CATEGORIES}
        for summary in self.personal_types:
            out[summary.category].append(summary.pii_type)
        for name in ("financial", "identity"):
            out[name].extend(f"key:{key}" for key in self.category_hints.get(name, {}))
        for name in ("health", "special_category"):
            out["special_category_hints"].extend(
                f"key:{key}" for key in self.category_hints.get(name, {}))
        return {name: values for name, values in out.items() if values}

    def _hint_phrase(self) -> str:
        parts = []
        for name, label in (("health", "health"), ("financial", "financial"),
                            ("special_category", "special-category"),
                            ("identity", "naming or nationality")):
            keys = list(self.category_hints.get(name, {}))
            if keys:
                shown = ", ".join(keys[:4]) + (", ..." if len(keys) > 4 else "")
                parts.append(f"{label} data ({shown})")
        return _join(parts)

    def impact_statement(self) -> str:
        """Two or three neutral sentences for the impact section of a report."""
        where = f" from {self.source}" if self.source else ""
        hints = self._hint_phrase()
        personal = self.personal_types
        if not personal:
            first = f"No personal data values were detected in the captured response{where}"
            first += f", although key names suggest {hints}." if hints else "."
            return (first + " This does not show that the response is free of personal data,"
                    " because only the listed formats and labelled keys are recognised.")
        groups = []
        for category in CATEGORIES[:5]:
            members = [s for s in personal if s.category == category]
            if not members:
                continue
            items = []
            for s in members:
                spec = PII_TYPES[s.pii_type]
                amount = f"at least {s.count}" if s.truncated else str(s.count)
                items.append(f"{amount} {spec[1] if s.count == 1 else spec[2]}")
            groups.append(f"{category} ({', '.join(items)})")
        noun = "category" if len(groups) == 1 else "categories"
        first = (f"The captured response{where} contained personal data in {len(groups)} "
                 f"{noun}: {_join(groups)}")
        first += f"; key names additionally suggest {hints}." if hints else "."
        sentences = [first]
        if self.bulk:
            top = self.bulk[0]
            same_array = [b for b in self.bulk if b.array_path == top.array_path]
            plural = PII_TYPES[top.pii_type][1 if top.distinct == 1 else 2]
            others = len(same_array) - 1
            extra = f" and {others} other data type{'s' if others != 1 else ''}" if others else ""
            sentences.append(
                f"The data repeats across {top.records} elements of the array at "
                f"{top.array_path} ({top.distinct} distinct {plural}{extra}), which is "
                "consistent with records of several individuals being returned together.")
        sentences.append(
            "Values were identified by format and checksum validation and are shown masked;"
            " the counts describe this single response and were not verified against live"
            " accounts.")
        return " ".join(sentences)

    def to_signals(self) -> list:
        """Review signals: one per type, one per bulk array, one for key hints."""
        signals = []
        bulk_types = {b.pii_type for b in self.bulk}
        where = self.source
        for s in self.types:
            spec = PII_TYPES[s.pii_type]
            severity = spec[3]
            if s.pii_type in ("email", "phone", "postal_address", "date_of_birth") \
                    and s.pii_type in bulk_types:
                severity = "medium"
            if s.confidence < 0.5 and severity in ("medium", "high"):
                severity = "low"
            amount = f"at least {s.count}" if s.truncated else str(s.count)
            title = (f"{spec[1][0].upper()}{spec[1][1:]} observed in response "
                     f"({amount} values, {s.distinct} distinct)")
            signals.append(Signal(
                analyzer=ANALYZER, kind=f"pii.{s.pii_type.replace('_', '-')}", title=title,
                severity=severity, confidence=s.confidence, evidence="; ".join(s.samples),
                location=s.paths[0] if s.paths else where,
                detail={"category": s.category, "count": s.count, "distinct": s.distinct,
                        "samples": list(s.samples), "paths": list(s.paths),
                        "notes": list(s.notes), "truncated": s.truncated, "source": where},
                references=(_REFERENCE,)))
        by_array: dict[str, list] = {}
        for b in self.bulk:
            by_array.setdefault(b.array_path, []).append(b)
        for array_path, members in by_array.items():
            records = max(b.records for b in members)
            categories = {PII_TYPES[b.pii_type][0] for b in members}
            serious = categories & {"credentials", "financial", "identity"}
            signals.append(Signal(
                analyzer=ANALYZER, kind="pii.bulk-exposure",
                title=f"Personal data repeats across {records} array elements (records exposed: {records})",
                severity="high" if serious else "medium", confidence=0.8,
                evidence=", ".join(f"{b.pii_type}: {b.records} records, {b.distinct} distinct"
                                   for b in members),
                location=array_path,
                detail={"records": records, "types": [b.to_dict() for b in members],
                        "source": where},
                references=(_REFERENCE,)))
        if self.category_hints:
            names = sorted(self.category_hints)
            signals.append(Signal(
                analyzer=ANALYZER, kind="pii.category-hint",
                title="Key names suggesting sensitive data categories observed",
                severity="info", confidence=0.4,
                evidence=", ".join(f"{n}: {', '.join(list(self.category_hints[n])[:6])}"
                                   for n in names),
                location=where,
                detail={"hints": {n: dict(self.category_hints[n]) for n in names},
                        "source": where}))
        return sort_signals(signals)

    def to_dict(self) -> dict:
        return {
            "analyzer": ANALYZER,
            "source": self.source,
            "mode": self.mode,
            "scanned_chars": self.scanned_chars,
            "truncated": self.truncated,
            "total": self.total,
            "records_exposed": self.records_exposed,
            "types": [s.to_dict() for s in self.types],
            "matches": [m.to_dict() for m in self.matches],
            "bulk": [b.to_dict() for b in self.bulk],
            "category_hints": {name: dict(keys) for name, keys in self.category_hints.items()},
            "ignored": dict(self.ignored),
            "data_categories": self.data_categories(),
            "impact_statement": self.impact_statement(),
        }


# --------------------------------------------------------------------------- collection

class _Acc:
    __slots__ = ("count", "fingerprints", "samples", "paths", "notes", "matches",
                 "confidence", "truncated")

    def __init__(self) -> None:
        self.count = 0
        self.fingerprints: set = set()
        self.samples: list = []
        self.paths: list = []
        self.notes: list = []
        self.matches: list = []
        self.confidence = 0.0
        self.truncated = False


class _Collector:
    """Accumulates masked matches; raw values only pass through ``add`` to be hashed."""

    def __init__(self, salt: bytes, max_matches: int) -> None:
        self.salt = salt
        self.max_matches = max_matches
        self.types: dict[str, _Acc] = {}
        self.bulk: dict[tuple, list] = {}      # (type, array path) -> [elements, fingerprints, fields]
        self.hints: dict[str, dict] = {}
        self.ignored: dict[str, int] = {}
        self.truncated = False
        self.sequence = 0

    def full(self, pii_type: str) -> bool:
        """True (and the type is marked truncated) when no further match will be counted."""
        acc = self.types.get(pii_type)
        if acc is None or acc.count < MAX_COUNTED_PER_TYPE:
            return False
        acc.truncated = self.truncated = True
        return True

    def ignore(self, reason: str) -> None:
        self.ignored[reason] = self.ignored.get(reason, 0) + 1

    def hint(self, category: str, key: str) -> None:
        keys = self.hints.setdefault(category, {})
        if key in keys or len(keys) < _MAX_HINT_KEYS:
            keys[key] = keys.get(key, 0) + 1

    def add(self, pii_type: str, value: str, masked: str, confidence: float,
            where: tuple, note: str = "") -> None:
        acc = self.types.get(pii_type)
        if acc is None:
            acc = self.types[pii_type] = _Acc()
        if acc.count >= MAX_COUNTED_PER_TYPE:
            acc.truncated = self.truncated = True
            return
        location, generic_path, chain = where
        message = f"{pii_type}\x00{value}".encode("utf-8", "replace")
        fingerprint = hmac.digest(self.salt, message, "sha256").hex()[:FINGERPRINT_CHARS]
        confidence = round(confidence, 2)
        acc.count += 1
        acc.fingerprints.add(fingerprint)
        if confidence > acc.confidence:
            acc.confidence = confidence
        if len(acc.samples) < _MAX_SAMPLES and masked not in acc.samples:
            acc.samples.append(masked)
        shown = generic_path or location
        if len(acc.paths) < _MAX_PATHS and shown not in acc.paths:
            acc.paths.append(shown)
        if note and len(acc.notes) < _MAX_SAMPLES and note not in acc.notes:
            acc.notes.append(note)
        if len(acc.matches) < self.max_matches:
            self.sequence += 1
            acc.matches.append((self.sequence, PiiMatch(
                pii_type=pii_type, category=PII_TYPES[pii_type][0], masked=masked,
                fingerprint="" if pii_type in _NO_FINGERPRINT else fingerprint,
                location=location, confidence=confidence, note=note)))
        for array_path, element in chain[:_MAX_BULK_LEVELS]:
            group = self.bulk.get((pii_type, array_path))
            if group is None:
                if len(self.bulk) >= _MAX_BULK_GROUPS:
                    continue
                group = self.bulk[(pii_type, array_path)] = [set(), set(), []]
            group[0].add(element)
            group[1].add(fingerprint)
            if len(group[2]) < 4 and generic_path not in group[2]:
                group[2].append(generic_path)

    def bulk_exposures(self) -> tuple:
        qualifying = {key: group for key, group in self.bulk.items()
                      if len(group[0]) >= BULK_MIN_RECORDS and PII_TYPES[key[0]][0] != "test_data"}
        out = []
        for (pii_type, array_path), group in qualifying.items():
            # Keep the outermost qualifying array on each path.
            nested = any(other_type == pii_type and other != array_path
                         and array_path.startswith(other)
                         and array_path[len(other):len(other) + 3] in ("[*]", "{*}")
                         for other_type, other in qualifying)
            if not nested:
                out.append(BulkExposure(pii_type, array_path, len(group[0]), len(group[1]),
                                        tuple(group[2])))
        out.sort(key=lambda b: (-b.records, b.array_path, _TYPE_ORDER[b.pii_type]))
        return tuple(out)

    def report(self, source: str, mode: str, scanned: int, truncated: bool) -> PiiReport:
        summaries = []
        matches = []
        for pii_type in sorted(self.types, key=_TYPE_ORDER.__getitem__):
            acc = self.types[pii_type]
            spec = PII_TYPES[pii_type]
            summaries.append(PiiTypeSummary(
                pii_type=pii_type, label=spec[1], category=spec[0], count=acc.count,
                distinct=len(acc.fingerprints), confidence=acc.confidence,
                samples=tuple(acc.samples), paths=tuple(acc.paths), notes=tuple(acc.notes),
                truncated=acc.truncated))
            matches.extend(acc.matches)
        if mode == "text":
            matches.sort(key=lambda pair: tuple(int(n) for n in pair[1].location.split(":")))
        else:
            matches.sort(key=lambda pair: pair[0])
        return PiiReport(
            source=source, mode=mode, scanned_chars=scanned,
            truncated=truncated or self.truncated,
            types=tuple(summaries), matches=tuple(m for _, m in matches),
            bulk=self.bulk_exposures(),
            category_hints={name: dict(sorted(self.hints[name].items()))
                            for name in sorted(self.hints)},
            ignored=dict(sorted(self.ignored.items())))


class _Spans:
    """Character ranges already attributed to a match, so detectors do not overlap."""

    __slots__ = ("mask", "size")

    def __init__(self, size: int) -> None:
        self.mask: Optional[bytearray] = None
        self.size = size

    def free(self, start: int, end: int) -> bool:
        return self.mask is None or self.mask.find(1, start, end) < 0

    def claim(self, start: int, end: int) -> None:
        if self.mask is None:
            self.mask = bytearray(self.size)
        self.mask[start:end] = b"\x01" * (end - start)


class _TextLocation:
    """Offset -> ("line:col", "", ()) for text mode."""

    def __init__(self, text: str) -> None:
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def at(self, offset: int) -> tuple:
        line = bisect_right(self.starts, offset)
        return (f"{line}:{offset - self.starts[line - 1] + 1}", "", ())


def _candidates(pattern: re.Pattern, text: str, col: _Collector):
    """Matches of ``pattern``, capped; the cap marks the report truncated."""
    seen = 0
    for match in pattern.finditer(text):
        seen += 1
        if seen > _MAX_CANDIDATES:
            col.truncated = True
            return
        yield match


# --------------------------------------------------------------------------- masking

def _mask_email(local: str, domain: str) -> str:
    labels = domain.split(".")
    tld = labels[-1].lower()
    return f"{local[0]}***@{labels[0][0]}***.{tld if len(tld) <= 4 else tld[0] + '***'}"


def _mask_phone(digits: str, international: bool) -> str:
    return ("+" if international else "") + "*" * max(len(digits) - 2, 0) + digits[-2:]


def _mask_kind(kind: str, value: str) -> str:
    return f"{kind}, {len(value)} characters"


def _mask_secret(kind: str, value: str) -> str:
    return f"{kind} {redact(value, keep=0)}"


# --------------------------------------------------------------------------- key labels

@dataclass(frozen=True)
class _KeyInfo:
    labels: frozenset
    hints: tuple
    safe: str


# Tokens saying the key describes the field (state, metadata) rather than holding it.
_META_TOKENS = frozenset({
    "verified", "confirmed", "valid", "enabled", "disabled", "required", "count", "type",
    "status", "hint", "label", "placeholder", "error", "errors", "message", "format",
    "regex", "pattern", "visible", "public", "optional", "changed", "updated", "created",
    "expires", "expiry", "expired", "expiration", "policy", "strength", "length", "min",
    "max", "attempts", "url", "uri", "link", "template", "subject", "notification",
    "notifications", "consent", "preferences", "settings", "field", "fields", "schema",
    "mask", "masked", "is", "has", "show", "allow", "allowed", "can", "at", "salt",
    "rules", "score", "issued", "issue", "photo", "image", "scan", "file", "country",
    "model", "os", "version", "brand", "carrier", "operator", "prefix", "title", "help",
    "description", "example", "last4", "last", "question", "questions",
})
_ID_LIKE = frozenset({
    "id", "ids", "uuid", "guid", "timestamp", "ts", "sku", "barcode", "ean", "upc",
    "gtin", "isbn", "tracking", "nonce", "hash", "checksum", "signature", "sig", "etag",
    "version", "build", "revision", "seq", "sequence", "offset", "cursor",
})
_IP_WORDS = frozenset({"ip", "ipaddress", "remoteaddr", "clientip", "xforwardedfor", "ipv4", "ipv6"})
_LAT_WORDS = frozenset({"lat", "latitude"})
_LON_WORDS = frozenset({"lng", "lon", "long", "longitude"})
_GEO_WORDS = frozenset({
    "coordinates", "coords", "geo", "geolocation", "gps", "location", "position",
    "latlng", "latlon",
})
_ANSWER_WORDS = frozenset({"answer", "answers"})
_ANSWER_CONTEXT = frozenset({"security", "secret", "challenge"})
_PASSWORD_WORDS = frozenset({"password", "passwords", "passwd", "pwd", "passphrase"})
_RESET_WORDS = frozenset({"reset", "recovery", "token"})
_TOKEN_WORDS = frozenset({"token", "code"})
_HASH_WORDS = frozenset({
    "hash", "hashed", "digest", "encrypted", "crypted", "crypt", "bcrypt", "md5", "sha",
})
_OTP_WORDS = frozenset({
    "otp", "totp", "hotp", "onetimepassword", "onetimecode", "verificationcode", "mfacode",
    "mfasecret", "totpsecret", "twofactorcode", "twofactorsecret", "2facode", "2fasecret",
    "recoverycode", "recoverycodes", "backupcode", "backupcodes", "resettoken", "resetcode",
    "activationcode", "confirmationcode", "confirmationtoken", "verificationtoken",
})
_PIN_COMPANIONS = frozenset({"pin", "user", "card", "atm", "login", "security", "account", "number"})
_CVV_WORDS = frozenset({"cvv", "cvc", "cvv2", "cvc2", "securitycode", "cardverification"})
_CARD_WORDS = frozenset({
    "pan", "cardnumber", "ccnumber", "creditcard", "debitcard", "cardno", "ccnum",
    "primaryaccountnumber",
})
_CARD_DENY = frozenset({"holder", "name", "exp", "month", "year"})
_SSN_WORDS = frozenset({"ssn", "ssns", "socialsecurity"})
_IL_ID_WORDS = frozenset({"zehut", "teudat", "teudatzehut", "israeliid"})
_ES_ID_WORDS = frozenset({"dni", "nie", "nif"})
_IT_CF_WORDS = frozenset({"codicefiscale", "fiscalcode"})
_NINO_WORDS = frozenset({"nino", "nationalinsurance", "ninumber"})
_SIN_WORDS = frozenset({"sin", "socialinsurance"})
_BSN_WORDS = frozenset({"bsn", "burgerservicenummer"})
_NATIONAL_ID_WORDS = frozenset({
    "nationalid", "identitynumber", "identificationnumber", "personalid", "governmentid",
    "taxid", "citizenid", "nationalnumber", "nid", "nin",
})
# Generic enough that a value is only reported when a checksum agrees.
_WEAK_ID_WORDS = frozenset({"idnumber", "idcard", "idno"})
_DOB_WORDS = frozenset({"dob", "birthday", "birthdate", "born", "dateofbirth", "geburtsdatum"})
_BIRTH_DENY = frozenset({"place", "city", "name", "certificate"})
_PHONE_WORDS = frozenset({
    "phone", "phones", "mobile", "tel", "telephone", "cell", "cellphone", "msisdn", "fax",
    "whatsapp", "telefon", "telefono", "phonenumber", "mobilenumber",
})
_PHONE_DENY = frozenset({"app", "device", "code"})
_DRIVER_WORDS = frozenset({"driver", "drivers", "driving"})
_LICENCE_WORDS = frozenset({"licence", "license", "lic"})
_POSTCODE_WORDS = frozenset({"zip", "zipcode", "postcode", "postal", "plz", "postalcode"})
_ADDRESS_WORDS = frozenset({
    "address", "addresses", "addr", "street", "strasse", "streetaddress", "homeaddress",
    "billingaddress", "shippingaddress", "mailingaddress",
})
_ADDRESS_DENY = frozenset({
    "email", "mail", "ip", "mac", "wallet", "contract", "web", "http", "host", "server",
    "bitcoin", "btc", "eth", "crypto", "token", "smtp", "dns", "bind", "listen", "remote",
    "memory", "bus", "node", "peer", "proxy", "emailaddress", "ipaddress", "macaddress",
})
_ADDRESS_PART_WORDS = frozenset({
    "line", "city", "town", "locality", "suburb", "district", "house", "building",
    "apartment", "apt", "unit",
})
_HEALTH_WORDS = frozenset({
    "diagnosis", "diagnoses", "medical", "patient", "prescription", "prescriptions",
    "medication", "medications", "allergy", "allergies", "disability", "hiv",
    "pregnancy", "pregnant", "symptom", "symptoms", "treatment", "therapy", "illness",
    "disease", "vaccination", "vaccine", "bloodtype", "bloodgroup", "mentalhealth",
})
_HEALTH_QUALIFIERS = frozenset({
    "condition", "conditions", "record", "records", "data", "insurance", "info",
    "history", "issues", "notes", "plan", "card",
})
_FINANCIAL_WORDS = frozenset({
    "salary", "income", "wage", "wages", "payroll", "balance", "debt", "loan", "mortgage",
    "bic", "swift", "accountnumber", "routingnumber", "sortcode", "bankaccount",
    "creditscore", "taxnumber", "networth", "creditlimit",
})
_SPECIAL_WORDS = frozenset({
    "religion", "religious", "ethnicity", "ethnic", "racial", "political", "biometric",
    "biometrics", "genetic", "sexuality", "conviction", "convictions", "criminal",
    "sexualorientation", "tradeunion", "unionmembership",
})
_NAME_WORDS = frozenset({
    "firstname", "lastname", "fullname", "surname", "givenname", "familyname",
    "middlename", "maidenname", "nationality",
})

# Labels that ``_labelled`` acts on (the rest only tune the generic detectors).
_LABELLED = frozenset({
    "cred_password", "cred_hash", "cred_otp", "cred_answer", "card", "cvv", "ssn", "il_id",
    "es_id", "it_cf", "uk_nino", "ca_sin", "br_cpf", "nl_bsn", "pl_pesel", "national_id",
    "weak_id", "dob", "dob_year", "phone", "passport", "licence", "address", "postcode",
    "addr_part",
})
_NO_KEY = _KeyInfo(frozenset(), (), "")
_OPAQUE_KEY = _KeyInfo(frozenset(), (), "{key}")


def _safe_key(key: str) -> str:
    """Key as printed in a path: plain identifiers only, anything else is hidden."""
    if _SAFE_KEY_RE.fullmatch(key) and sum(map(str.isdigit, key)) <= 4:
        return key
    return "{key}"


@functools.lru_cache(maxsize=4096)
def _key_info(key: str) -> _KeyInfo:
    """Classify a key or label (callers pass at most 64 characters).

    Matching is word-aligned: the key is split on case changes, digits and
    punctuation, and runs of two to four neighbouring words are also tried
    joined, so ``dateOfBirth``, ``date_of_birth`` and ``Date of birth`` agree
    while ``bid_number`` does not look like ``id_number``.
    """
    tokens = [t.lower() for t in _TOKEN_RE.findall(key)][:12]
    plain = frozenset(tokens)
    words = set(tokens)
    for start in range(len(tokens) - 1):
        for end in range(start + 2, min(len(tokens), start + 4) + 1):
            words.add("".join(tokens[start:end]))
    labels: set = set()
    hints: list = []

    if plain & _ID_LIKE:
        labels.add("id_like")
    if words & _IP_WORDS:
        labels.add("ip")
    if plain & _LAT_WORDS:
        labels.add("lat")
    if plain & _LON_WORDS:
        labels.add("lon")
    if words & _GEO_WORDS:
        labels.add("geo")

    if not plain & _META_TOKENS:
        if plain & _ANSWER_WORDS and plain & _ANSWER_CONTEXT:
            labels.add("cred_answer")
        elif plain & _PASSWORD_WORDS or tokens == ["pass"]:
            if plain & _RESET_WORDS:
                if plain & _TOKEN_WORDS:
                    labels.add("cred_otp")
            elif plain & _HASH_WORDS:
                labels.add("cred_hash")
            else:
                labels.add("cred_password")
        elif words & _OTP_WORDS or ("pin" in plain and plain <= _PIN_COMPANIONS):
            labels.add("cred_otp")
        if words & _CVV_WORDS:
            labels.add("cvv")
        elif words & _CARD_WORDS and not plain & _CARD_DENY:
            labels.add("card")
        if words & _SSN_WORDS:
            labels.add("ssn")
        if words & _IL_ID_WORDS:
            labels.add("il_id")
        if plain & _ES_ID_WORDS:
            labels.add("es_id")
        if words & _IT_CF_WORDS:
            labels.add("it_cf")
        if words & _NINO_WORDS:
            labels.add("uk_nino")
        if words & _SIN_WORDS:
            labels.add("ca_sin")
        if "cpf" in plain:
            labels.add("br_cpf")
        if words & _BSN_WORDS:
            labels.add("nl_bsn")
        if "pesel" in plain:
            labels.add("pl_pesel")
        if words & _NATIONAL_ID_WORDS:
            labels.add("national_id")
        elif words & _WEAK_ID_WORDS:
            labels.add("weak_id")
        if words & _DOB_WORDS or ("birth" in plain and not plain & _BIRTH_DENY):
            labels.add("dob_year" if "year" in plain else "dob")
        if words & _PHONE_WORDS and not plain & _PHONE_DENY:
            labels.add("phone")
        if "passport" in plain and "date" not in plain:
            labels.add("passport")
        if (plain & _DRIVER_WORDS and plain & _LICENCE_WORDS) or "dlnumber" in words:
            labels.add("licence")
        if words & _POSTCODE_WORDS:
            labels.add("postcode")
        elif words & _ADDRESS_WORDS and not words & _ADDRESS_DENY:
            labels.add("address")
        elif plain & _ADDRESS_PART_WORDS:
            labels.add("addr_part")
        if not labels & _LABELLED and len(tokens) == 1 and len(tokens[0]) > 8:
            # Keys written as one lower-case word ("userpassword", "homephone").
            fused = tokens[0]
            if "password" in fused:
                labels.add("cred_hash" if "hash" in fused else "cred_password")
            elif "phone" in fused:
                labels.add("phone")
            elif "birth" in fused:
                labels.add("dob")

    if words & _HEALTH_WORDS or ("health" in plain and plain & _HEALTH_QUALIFIERS):
        hints.append("health")
    if words & _FINANCIAL_WORDS:
        hints.append("financial")
    if words & _SPECIAL_WORDS or ("race" in plain and "condition" not in plain):
        hints.append("special_category")
    if words & _NAME_WORDS:
        hints.append("identity")
    return _KeyInfo(frozenset(labels), tuple(hints), _safe_key(key))


class _Keys:
    """Per-call key classification with a cap on distinct keys (hostile key floods)."""

    __slots__ = ("cache", "col")

    def __init__(self, col: _Collector) -> None:
        self.cache: dict[str, _KeyInfo] = {}
        self.col = col

    def get(self, key: str) -> _KeyInfo:
        info = self.cache.get(key)
        if info is None:
            if len(key) > 64:
                return _KeyInfo(self.get(key[:64]).labels, (), "{key}")
            if len(self.cache) >= _MAX_DISTINCT_KEYS:
                self.col.truncated = True
                return _KeyInfo(frozenset(), (), _safe_key(key))
            info = self.cache[key] = _key_info(key)
        return info


# --------------------------------------------------------------------------- labelled values

def _take(pattern: re.Pattern, value: str, full: bool) -> str:
    """Leading part of ``value`` matching ``pattern``; all of it when ``full``."""
    match = pattern.match(value)
    if not match:
        return ""
    end = match.end()
    if end < len(value) and (full or value[end].isalnum()):
        return ""
    return match.group().rstrip(" .-/(")


def _compact_digits(value: str, full: bool) -> str:
    taken = _take(_NUMISH_RE, value, full)
    return _SEPARATOR_RE.sub("", taken) if taken else ""


def _compact_alnum(value: str, full: bool) -> str:
    token = value if full else value.split(None, 1)[0].rstrip(".,;")
    if not _ALNUM_ID_RE.fullmatch(token):
        return ""
    return token.replace(" ", "").replace("-", "").upper()


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if low in _PLACEHOLDER_VALUES or all(c in _MASK_CHARS for c in value):
        return True
    if value.startswith(("{{", "${", "<%", "%s", "%(")):
        return True
    return value.count(" ") >= 2 and any(word in low for word in _SENTENCE_WORDS)


def _parse_dob(value: str, full: bool) -> tuple:
    """(normalised value, format name) for a plausible date of birth, else ("", "")."""
    match = _DOB_ISO_RE.match(value)
    if match:
        rest = value[match.end():]
        if not rest or (_DOB_TIME_TAIL_RE.fullmatch(rest) if full else not rest[0].isalnum() or rest[0] == "T"):
            year, month, day = (int(g) for g in match.groups())
            if 1900 <= year <= 2099 and _valid_day(year, month, day):
                return f"{year:04d}{month:02d}{day:02d}", "YYYY-MM-DD"
        return "", ""
    for pattern, fmt in ((_DOB_DMY_RE, "DD/MM/YYYY or MM/DD/YYYY"), (_DOB_COMPACT_RE, "YYYYMMDD"),
                         (_DOB_DAY_FIRST_RE, "day month year"),
                         (_DOB_MONTH_FIRST_RE, "month day year")):
        match = pattern.match(value)
        if not match:
            continue
        end = match.end()
        if end < len(value) and (full or value[end].isalnum()):
            continue
        a, b, c = match.groups()
        if fmt == "YYYYMMDD":
            year, ok = int(a), _valid_day(int(a), int(b), int(c))
            norm = a + b + c
        elif fmt.startswith("DD"):
            year = int(c)
            ok = _valid_day(year, int(b), int(a)) or _valid_day(year, int(a), int(b))
            norm = f"{c}{int(a):02d}{int(b):02d}"
        elif fmt.startswith("day"):
            year, ok = int(c), 1 <= int(a) <= 31
            norm = f"{c}{b.lower()}{int(a):02d}"
        else:
            year, ok = int(c), 1 <= int(b) <= 31
            norm = f"{c}{a.lower()}{int(b):02d}"
        if ok and 1900 <= year <= 2099:
            return norm, fmt
    return "", ""


def _emit_id(col: _Collector, pii_type: str, compact: str, confidence: float,
             where: tuple, note: str = "") -> bool:
    if compact in _DOC_EXAMPLE_IDS.get(pii_type, ()):
        col.ignore(f"{pii_type}.documentation_example")
        return True
    col.add(pii_type, compact, _mask_kind(PII_TYPES[pii_type][1], compact), confidence, where, note)
    return True


def _structured_id(col: _Collector, alnum: str, confidence: float, where: tuple,
                   only: Optional[str] = None) -> bool:
    """Identifiers whose shape and check are distinctive enough to name the scheme."""
    if only in (None, "es_id"):
        match = _DNI_RE.fullmatch(alnum)
        if match and _dni_valid(match.group(1), match.group(2)):
            return _emit_id(col, "es_dni", alnum, confidence, where)
        match = _NIE_RE.fullmatch(alnum)
        if match and _dni_valid(str("XYZ".index(match.group(1))) + match.group(2), match.group(3)):
            return _emit_id(col, "es_nie", alnum, confidence, where)
    if only in (None, "it_cf") and _CF_RE.fullmatch(alnum) and _cf_valid(alnum):
        return _emit_id(col, "it_codice_fiscale", alnum, confidence, where)
    if only in (None, "uk_nino") and _NINO_RE.fullmatch(alnum):
        return _emit_id(col, "uk_nino", alnum, min(confidence, 0.85), where)
    return False


def _labelled(info: _KeyInfo, raw: str, col: _Collector, where: tuple, *, numeric: bool = False,
              json_key: bool = True, quoted: bool = True, text_mode: bool = False,
              in_address: bool = False) -> bool:
    """Apply label-dependent detectors to one value. True when the value was attributed."""
    labels = info.labels
    value = raw.strip()
    if not value or len(value) > 400:
        return False
    full = quoted or not text_mode
    base = 0.55 if text_mode else 0.9

    if labels & {"cred_password", "cred_hash", "cred_otp", "cred_answer"}:
        if not quoted or (numeric and "cred_otp" not in labels):
            return False
        if _is_placeholder(value):
            col.ignore("credential.placeholder")
            return True
        scheme = _hash_scheme(value)
        if "cred_answer" in labels:
            col.add("security_answer", value, _mask_secret("security answer", value), base - 0.1, where)
        elif "cred_otp" in labels:
            if not 4 <= len(value) <= 128 or " " in value:
                return False
            col.add("otp_secret", value, _mask_secret("one-time code or reset secret", value),
                    base - 0.1, where)
        elif "cred_hash" in labels or scheme:
            col.add("password_hash", value,
                    _mask_secret(f"password hash ({scheme or 'unrecognised format'})", value),
                    base, where, scheme)
        else:
            col.add("password", value, _mask_secret("password value", value), base, where)
        return True

    digits = _compact_digits(value, full)

    if "card" in labels and 12 <= len(digits) <= 19 and luhn_valid(digits):
        brand = _card_brand(digits) or "unknown brand"
        if _is_test_card(digits):
            col.add("payment_card_test", digits, f"test card ({brand}), {len(digits)} digits",
                    0.95, where, "test card")
        else:
            col.add("payment_card", digits, f"{brand} card, {len(digits)} digits",
                    0.95 if brand != "unknown brand" else 0.6, where, brand)
        return True
    if "cvv" in labels and value.isascii() and value.isdigit() and len(value) in (3, 4):
        col.add("card_security_code", value, _mask_secret("card security code", value),
                base - 0.1, where)
        return True

    if digits:
        for label, pii_type, valid in (
            ("ssn", "us_ssn", _ssn_valid), ("il_id", "il_id", _il_id_valid),
            ("ca_sin", "ca_sin", _sin_valid), ("nl_bsn", "nl_bsn", _bsn_valid),
            ("pl_pesel", "pl_pesel", _pesel_valid), ("br_cpf", "br_cpf", _cpf_valid),
        ):
            if label in labels and valid(digits):
                if pii_type in ("il_id", "nl_bsn"):
                    digits = digits.zfill(9)   # leading zeros are often dropped
                confidence = (0.8 if not text_mode else 0.6) if pii_type == "us_ssn" else base - 0.05
                return _emit_id(col, pii_type, digits, confidence, where)
    generic_id = labels & {"national_id", "weak_id"}
    if (generic_id or labels & {"es_id", "it_cf", "uk_nino"}) and not numeric:
        alnum = _compact_alnum(value, full)
        if alnum:
            for label in ("es_id", "it_cf", "uk_nino"):
                if label in labels and _structured_id(col, alnum, base, where, only=label):
                    return True
            if generic_id and _structured_id(col, alnum, base - 0.05, where):
                return True
    if generic_id:
        token = digits or (_compact_alnum(value, full) if not numeric else "")
        if token and 5 <= len(token) <= 20 and sum(c.isdigit() for c in token) >= 4:
            checks = []
            if token.isdigit():
                if len(token) == 9 and luhn_valid(token):
                    checks.append("Luhn (Israeli ID, Canadian SIN)")
                if len(token) == 9 and _bsn_valid(token):
                    checks.append("11-test (Dutch BSN)")
                if _pesel_valid(token):
                    checks.append("PESEL")
                if _cpf_valid(token):
                    checks.append("CPF")
            if checks:
                col.add("national_id", token, _mask_kind("national identifier", token),
                        base - 0.25, where, "checksum consistent with " + ", ".join(checks))
                return True
            if "national_id" in labels:
                col.add("national_id", token, _mask_kind("national identifier", token),
                        0.4, where, "labelled key, no checksum verified")
                return True

    if "dob" in labels and not numeric:
        norm, fmt = _parse_dob(value, full)
        if norm:
            col.add("date_of_birth", norm, f"date of birth, format {fmt}", base - 0.05, where)
            return True
    if "dob_year" in labels and len(value) == 4 and value.isascii() and value.isdigit() \
            and 1900 <= int(value) <= 2099:
        col.add("date_of_birth", value, "date of birth, year only", 0.5, where)
        return True

    if "phone" in labels:
        taken = value if numeric else _take(_PHONE_LABEL_RE, value, full)
        # Drop an extension ("x12", "ext. 12") before counting digits.
        number = _NON_DIGIT_RE.sub("", taken.lower().split("x")[0].split("e")[0]) if taken else ""
        if 7 <= len(number) <= 15 and len(set(number)) > 1:
            international = taken.startswith("+") or number.startswith("00")
            col.add("phone", number.lstrip("0") if international else number,
                    _mask_phone(number, taken.startswith("+")), base - 0.1, where)
            return True

    if labels & {"passport", "licence"} and not numeric:
        alnum = _compact_alnum(value, full)
        number_digits = sum(c.isdigit() for c in alnum)
        if "passport" in labels and 6 <= len(alnum) <= 12 and number_digits >= 4:
            col.add("passport_number", alnum, _mask_kind("passport number", alnum), base - 0.2, where)
            return True
        if "licence" in labels and 5 <= len(alnum) <= 20 and number_digits >= 3:
            col.add("driver_licence_number", alnum, _mask_kind("driver licence number", alnum),
                    base - 0.3, where)
            return True

    if json_key and quoted:
        if "postcode" in labels and 3 <= len(value) <= 12 and _POSTCODE_RE.fullmatch(value) \
                and any(c.isdigit() for c in value):
            col.add("postcode", value.upper().replace(" ", ""), _mask_kind("postcode", value),
                    base - 0.2, where)
            return True
        if ("address" in labels or (in_address and "addr_part" in labels)) and not numeric \
                and 3 <= len(value) <= 300 and any(c.isalpha() for c in value) \
                and "://" not in value and "@" not in value:
            has_digit = any(c.isdigit() for c in value)
            col.add("postal_address", " ".join(value.casefold().split()),
                    _mask_kind("postal address", value), base - (0.1 if has_digit else 0.2), where)
            return True
    return False


# --------------------------------------------------------------------------- generic detectors

def _iban_end(text: str, start: int, length: int) -> int:
    """End offset of an IBAN of ``length`` characters starting at ``start``, or -1."""
    position, count, size, after_space = start, 0, len(text), False
    while position < size and count < length:
        char = text[position]
        if char == " ":
            if after_space:
                return -1
            after_space = True
        elif char.isascii() and (char.isdigit() or char.isupper()):
            count += 1
            after_space = False
        else:
            return -1
        position += 1
    if count < length or (position < size and text[position].isalnum()):
        return -1
    return position


def _pick_card(raw: str, labelled: bool) -> Optional[tuple]:
    """(digits, brand, start, end, grouped) of the first valid card number inside ``raw``."""
    def check(digits: str) -> str:
        if not 12 <= len(digits) <= 19:
            return ""
        brand = _card_brand(digits)
        if not brand or (not labelled and (brand, len(digits)) not in _UNLABELLED_CARD_SHAPES):
            return ""
        return brand if luhn_valid(digits) else ""

    groups = [(m.start(), m.end()) for m in _DIGIT_RUN_RE.finditer(raw)]
    if len(groups) == 1:
        brand = check(raw)
        return (raw, brand, 0, len(raw), False) if brand else None
    if len(groups) > 6:   # not how card numbers are printed
        return None
    for first in range(len(groups)):
        total = 0
        for last in range(first, len(groups)):
            width = groups[last][1] - groups[last][0]
            total += width
            if total > 19 or width < 2:
                break
            if total >= 12:
                digits = "".join(raw[a:b] for a, b in groups[first:last + 1])
                brand = check(digits)
                if brand:
                    return digits, brand, groups[first][0], groups[last][1], True
    return None


def _public_ip(address: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    if address.version == 4:
        return not any(address in net for net in _V4_SPECIAL)
    return address in _V6_GLOBAL and not any(address in net for net in _V6_SPECIAL)


def _scan_generic(text: str, col: _Collector, where: Any, labels: frozenset,
                  spans: _Spans) -> None:
    """Detectors that need no label. ``where`` is a location tuple or a ``_TextLocation``."""
    size = len(text)
    fixed = where if isinstance(where, tuple) else None

    def at(offset: int) -> tuple:
        return fixed if fixed is not None else where.at(offset)

    def bonus(match: re.Match) -> float:
        # A JSON string that is exactly one value is stronger evidence than a substring.
        return 0.1 if fixed is not None and match.start() == 0 and match.end() == size else 0.0

    digit_count = sum(map(str.isdigit, text))
    numeric_ok = "id_like" not in labels

    if size >= 15 and digit_count >= 4:
        for m in _candidates(_IBAN_START_RE, text, col):
            length = IBAN_LENGTHS.get(m.group(1))
            if not length:
                continue
            end = _iban_end(text, m.start(), length)
            if end < 0:
                continue
            compact = text[m.start():end].replace(" ", "")
            if not iban_valid(compact) or not spans.free(m.start(), end):
                continue
            spans.claim(m.start(), end)
            if compact in _IBAN_EXAMPLES:
                col.ignore("iban.documentation_example")
                continue
            col.add("iban", compact, f"IBAN {compact[:2]}, {length} characters", 0.9, at(m.start()))

    if digit_count >= 12 and numeric_ok:
        for m in _candidates(_CARD_RE, text, col):
            if col.full("payment_card"):
                break
            picked = _pick_card(m.group(), False)
            if not picked:
                continue
            digits, brand, a, b, grouped = picked
            start, end = m.start() + a, m.start() + b
            if not spans.free(start, end):
                continue
            spans.claim(start, end)
            if _is_test_card(digits):
                col.add("payment_card_test", digits, f"test card ({brand}), {len(digits)} digits",
                        0.9, at(start), "test card")
                continue
            exact = fixed is not None and start == 0 and end == size
            confidence = 0.85 if grouped else (0.7 if exact else 0.6)
            col.add("payment_card", digits, f"{brand} card, {len(digits)} digits",
                    confidence, at(start), brand)

    if digit_count >= 7 and numeric_ok:
        if digit_count >= 11 and "." in text and "-" in text:
            for m in _candidates(_CPF_RE, text, col):
                digits = _NON_DIGIT_RE.sub("", m.group())
                if _cpf_valid(digits) and spans.free(m.start(), m.end()):
                    spans.claim(m.start(), m.end())
                    _emit_id(col, "br_cpf", digits, 0.85, at(m.start()))
        if digit_count >= 9 and "-" in text:
            for m in _candidates(_SSN_RE, text, col):
                if col.full("us_ssn"):
                    break
                if spans.free(m.start(), m.end()):
                    spans.claim(m.start(), m.end())
                    _emit_id(col, "us_ssn", m.group().replace("-", ""), 0.3, at(m.start()),
                             "structure rules only, no checksum exists")
        if size >= 9:
            for m in _candidates(_DNI_RE, text, col):
                if _dni_valid(m.group(1), m.group(2)) and spans.free(m.start(), m.end()):
                    spans.claim(m.start(), m.end())
                    _emit_id(col, "es_dni", m.group(1) + m.group(2), 0.5 + bonus(m), at(m.start()))
            for m in _candidates(_NIE_RE, text, col):
                number = str("XYZ".index(m.group(1))) + m.group(2)
                if _dni_valid(number, m.group(3)) and spans.free(m.start(), m.end()):
                    spans.claim(m.start(), m.end())
                    _emit_id(col, "es_nie", m.group(1) + m.group(2) + m.group(3),
                             0.55 + bonus(m), at(m.start()))
            for m in _candidates(_NINO_RE, text, col):
                if col.full("uk_nino"):
                    break
                if spans.free(m.start(), m.end()):
                    spans.claim(m.start(), m.end())
                    _emit_id(col, "uk_nino", m.group().replace(" ", ""), 0.4, at(m.start()),
                             "structure rules only, no checksum exists")
        if size >= 16:
            for m in _candidates(_CF_RE, text, col):
                if _cf_valid(m.group()) and spans.free(m.start(), m.end()):
                    spans.claim(m.start(), m.end())
                    _emit_id(col, "it_codice_fiscale", m.group(), 0.85, at(m.start()))

    if digit_count >= 8 and "+" in text:
        for m in _candidates(_PHONE_INTL_RE, text, col):
            if col.full("phone"):
                break
            digits = _NON_DIGIT_RE.sub("", m.group())
            if not 8 <= len(digits) <= 15 or len(set(digits)) <= 2 or not spans.free(m.start(), m.end()):
                continue
            spans.claim(m.start(), m.end())
            col.add("phone", digits, _mask_phone(digits, True), 0.6 + bonus(m), at(m.start()))
    if digit_count >= 10 and numeric_ok:
        for m in _candidates(_PHONE_NANP_RE, text, col):
            if col.full("phone"):
                break
            if not spans.free(m.start(), m.end()):
                continue
            area = m.group("a1") or m.group("a2")
            spans.claim(m.start(), m.end())
            if m.group("ex") == "555" and m.group("ln").startswith("01"):
                col.ignore("phone.fictional")
            elif area in ("800", "833", "844", "855", "866", "877", "888"):
                col.ignore("phone.toll_free")
            else:
                digits = area + m.group("ex") + m.group("ln")
                col.add("phone", digits, _mask_phone(digits, False), 0.5 + bonus(m), at(m.start()))

    if "@" in text:
        for m in _candidates(_EMAIL_RE, text, col):
            if col.full("email"):
                break
            local, _, domain = m.group().rpartition("@")
            domain = domain.lower()
            tld = domain.rsplit(".", 1)[-1]
            if ".." in local or local.endswith(".") or not spans.free(m.start(), m.end()):
                continue
            spans.claim(m.start(), m.end())
            base_local = local.lower().split("+", 1)[0]
            if tld in _ASSET_TLDS or (len(local) >= 24 and _HEX_RE.fullmatch(local)):
                col.ignore("email.asset_or_machine")
            elif tld in _EXAMPLE_TLDS or domain in _EXAMPLE_DOMAINS \
                    or domain.endswith((".example.com", ".example.org", ".example.net")):
                col.ignore("email.example_domain")
            elif base_local in _ROLE_LOCALS or base_local.startswith(_ROLE_PREFIXES):
                col.ignore("email.role_address")
            else:
                col.add("email", f"{local.lower()}@{domain}", _mask_email(local, domain),
                        0.85 + bonus(m), at(m.start()))

    if digit_count >= 4 and numeric_ok and text.count(".") >= 3:
        for m in _candidates(_IPV4_RE, text, col):
            if col.full("ip_address") or not spans.free(m.start(), m.end()):
                continue
            try:
                address = ipaddress.IPv4Address(m.group())
            except ValueError:
                continue
            before = text[max(0, m.start() - 12):m.start()]
            if _VERSION_CONTEXT_RE.search(before) or (before.endswith("/") and before[-2:-1].isalpha()):
                continue
            spans.claim(m.start(), m.end())
            if not _public_ip(address):
                col.ignore("ip_address.non_public")
            elif m.group() in _PUBLIC_RESOLVERS:
                col.ignore("ip_address.public_resolver")
            else:
                col.add("ip_address", str(address), m.group().split(".")[0] + ".*.*.*",
                        0.7 if "ip" in labels else 0.4, at(m.start()), "IPv4")
    if ":" in text and digit_count >= 1:
        for m in _candidates(_IPV6_RE, text, col):
            if col.full("ip_address") or not spans.free(m.start(), m.end()):
                continue
            try:
                address6 = ipaddress.IPv6Address(m.group())
            except ValueError:
                continue
            spans.claim(m.start(), m.end())
            if not _public_ip(address6):
                col.ignore("ip_address.non_public")
            else:
                col.add("ip_address", str(address6), m.group().split(":")[0].lower() + ":*",
                        0.7 if "ip" in labels else 0.4, at(m.start()), "IPv6")


def _decimals(text: str) -> int:
    return len(text.partition(".")[2]) if "e" not in text.lower() else 0


def _emit_geo(col: _Collector, first: str, second: str, where: tuple, ordered: bool) -> bool:
    """Report a coordinate pair given as decimal text; ``ordered`` means (lat, lon)."""
    try:
        a, b = float(first), float(second)
    except ValueError:
        return False
    plausible = (abs(a) <= 90 and abs(b) <= 180) or (not ordered and abs(b) <= 90 and abs(a) <= 180)
    decimals = max(_decimals(first), _decimals(second))
    if not plausible or decimals < _GEO_MIN_DECIMALS or (abs(a) < 1e-9 and abs(b) < 1e-9):
        return False
    col.add("geolocation", f"{first},{second}",
            f"coordinate pair, {min(decimals, 12)} decimal places", 0.5 if ordered else 0.4, where,
            "labelled coordinates; confirm they relate to a person")
    return True


def _coordinate_text(value: Any) -> str:
    if isinstance(value, bool):
        return ""
    if isinstance(value, float):
        text = repr(value)
        return text if _COORD_RE.fullmatch(text) else ""
    if isinstance(value, str) and len(value) <= 24 and _COORD_RE.fullmatch(value.strip()):
        return value.strip()
    return ""


# --------------------------------------------------------------------------- JSON mode

def _is_map(node: dict) -> bool:
    """An object used as an id-keyed collection of similar records."""
    if len(node) < BULK_MIN_RECORDS:
        return False
    reference: Optional[frozenset] = None
    for index, value in enumerate(node.values()):
        if index >= 24:
            break
        if not isinstance(value, dict) or not value:
            return False
        keys = frozenset(value)
        if reference is None:
            reference = keys
        elif 2 * len(keys & reference) < min(len(keys), len(reference)) + 1:
            return False
    return True


def _leaf(value: Any, where: tuple, info: _KeyInfo, col: _Collector, in_address: bool) -> None:
    if value is None or isinstance(value, bool):
        return
    labels = info.labels
    if isinstance(value, str):
        if not value:
            return
        if labels & _LABELLED and _labelled(info, value, col, where, in_address=in_address):
            return
        if len(value) >= 6 and _INTERESTING_RE.search(value):
            _scan_generic(value, col, where, labels, _Spans(len(value)))
    elif isinstance(value, int):
        if labels & _LABELLED:
            _labelled(info, str(value), col, where, numeric=True)


def _walk_json(root: Any, col: _Collector) -> bool:
    """Walk parsed JSON depth-first without recursion. True when a cap was hit."""
    if not isinstance(root, (dict, list)):
        _leaf(root, ("$", "$", ()), _NO_KEY, col, False)
        return False
    keys = _Keys(col)
    nodes = 0
    truncated = False

    def frame(node: Any, path: str, generic: str, chain: tuple, info: _KeyInfo,
              in_address: bool) -> list:
        if isinstance(node, dict):
            return [enumerate(node.items()), True, path, generic, chain, info, in_address,
                    _is_map(node), "", ""]
        return [enumerate(node), False, path, generic, chain, info, in_address, False, "", ""]

    stack = [frame(root, "$", "$", (), _NO_KEY, False)]
    while stack:
        top = stack[-1]
        step = next(top[0], None)
        if step is None:
            stack.pop()
            if top[8] and top[9]:
                _emit_geo(col, top[8], top[9], (top[2], top[3], top[4]), True)
            continue
        nodes += 1
        if nodes > MAX_JSON_NODES:
            return True
        _, is_dict, path, generic, chain, info, in_address, as_map, _, _ = top
        index, item = step
        if is_dict:
            key, value = str(item[0]), item[1]
            if as_map:
                info = _OPAQUE_KEY
                child_path = f"{path}{{{index}}}"
                child_generic = f"{generic}{{*}}"
                chain = chain + ((generic, child_path),)
            else:
                info = keys.get(key)
                child_path = f"{path}.{info.safe}"
                child_generic = f"{generic}.{info.safe}"
                if info.hints and value is not None and value != "" and value != [] and value != {}:
                    for category in info.hints:
                        col.hint(category, info.safe)
            where = (child_path, child_generic, chain)
            if info.safe == "{key}" and 6 <= len(key) <= 320:
                # The key itself may be a value (objects keyed by email or phone).
                if "@" in key or (len(key) >= 9 and (key[0] == "+" or key[0].isdigit())):
                    _scan_generic(key, col, (child_path + "~key", child_generic + "~key", chain),
                                  frozenset(), _Spans(len(key)))
            labels = info.labels
            if "lat" in labels:
                top[8] = top[8] or _coordinate_text(value)
            elif "lon" in labels:
                top[9] = top[9] or _coordinate_text(value)
            elif "geo" in labels:
                if isinstance(value, str):
                    pair = _COORD_PAIR_RE.fullmatch(value) if len(value) <= 48 else None
                    if pair and _emit_geo(col, pair.group(1), pair.group(2), where, False):
                        continue
                elif isinstance(value, list) and len(value) == 2:
                    first, second = _coordinate_text(value[0]), _coordinate_text(value[1])
                    if first and second and _emit_geo(col, first, second, where, False):
                        continue
            in_address = "address" in labels
        else:
            value = item
            child_path = f"{path}[{index}]"
            child_generic = f"{generic}[*]"
            chain = chain + ((generic, child_path),)
            where = (child_path, child_generic, chain)
        if isinstance(value, (dict, list)):
            if len(stack) > MAX_JSON_DEPTH:
                truncated = True
            elif value:
                stack.append(frame(value, child_path, child_generic, chain, info, in_address))
        else:
            _leaf(value, where, info, col, top[6])
    return truncated


def _parse_json(text: str) -> tuple:
    """(mode, value): "json", "ndjson" or "" when the text is not JSON."""
    body = text.lstrip("﻿ \t\r\n")
    body = _XSSI_RE.sub("", body, count=1)
    if not body.startswith(("{", "[")):
        return "", None
    try:
        return "json", json.loads(body)
    except (ValueError, RecursionError):
        pass
    if body.startswith("{") and "\n" in body:
        records = []
        try:
            for line in body.split("\n", MAX_JSON_NODES)[:MAX_JSON_NODES]:
                line = line.strip()
                if line:
                    record = json.loads(line)
                    if not isinstance(record, dict):
                        return "", None
                    records.append(record)
        except (ValueError, RecursionError):
            return "", None
        if len(records) >= 2:
            return "ndjson", records
    return "", None


# --------------------------------------------------------------------------- text mode

def _scan_pairs(text: str, col: _Collector, where: _TextLocation, spans: _Spans) -> None:
    """Labelled ``key: value`` / ``key=value`` pairs in unstructured text."""
    seen = 0
    keys = _Keys(col)
    for sep in _PAIR_SEP_RE.finditer(text):
        seen += 1
        if seen > _MAX_PAIR_CANDIDATES:
            col.truncated = True
            return
        index = sep.start()
        key_match = _KEY_REV_RE.match(text[max(0, index - 72):index][::-1])
        if not key_match:
            continue
        key = key_match.group(2)[::-1].lstrip("0123456789-_ ")
        if len(key) < 2:
            continue
        info = keys.get(key)
        if not info.labels & _LABELLED:
            continue
        start = index + 1
        if text.startswith(">", start):
            start += 1
        value_match = _VALUE_RE.match(text, start)
        if not value_match:
            continue
        group = value_match.lastindex or 0
        value_start, value_end = value_match.span(group)
        if not spans.free(value_start, value_end):
            continue
        quoted = group in (1, 2)
        json_key = bool(key_match.group(1)) and " " not in key
        value = value_match.group(group).rstrip(" .")
        if _labelled(info, value, col, where.at(value_start), json_key=json_key,
                     quoted=quoted, text_mode=True):
            spans.claim(value_start, value_end)


def _scan_text(text: str, col: _Collector) -> None:
    where = _TextLocation(text)
    spans = _Spans(len(text))
    _scan_pairs(text, col, where, spans)
    if "lat" in text or "LAT" in text or "Lat" in text:
        for m in _candidates(_GEO_TEXT_RE, text, col):
            if spans.free(m.start(), m.end()) and _emit_geo(
                    col, m.group(1), m.group(2), where.at(m.start()), True):
                spans.claim(m.start(), m.end())
    _scan_generic(text, col, where, frozenset(), spans)


# --------------------------------------------------------------------------- entry point

def _clean_source(source: Any) -> str:
    """Printable source label without query string, fragment or URL credentials."""
    text = clip(str(source if source is not None else ""), 400)
    text = text.split("?", 1)[0].split("#", 1)[0]
    text = re.sub(r"//[^/@\s]{1,200}@", "//", text, count=1)
    return clip(text, 200)


def _salt_bytes(salt: Union[bytes, bytearray, str, None]) -> bytes:
    if salt is None:
        return os.urandom(_SALT_BYTES)
    if isinstance(salt, str):
        salt = salt.encode("utf-8", "replace")
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt must be bytes, str or None")
    if not salt:
        raise ValueError("salt must not be empty; pass None for a random per-call salt")
    return bytes(salt)


def scan_pii(text: Any, *, source: str = "", salt: Union[bytes, str, None] = None,
             max_matches_per_type: int = 200) -> PiiReport:
    """Detect personal data in one captured response body.

    ``text`` is the body (``str`` or ``bytes``); it is cut to ``MAX_INPUT_CHARS``.
    ``source`` is a label for the report (a URL loses its query string).
    ``salt`` keys the fingerprints; ``None`` generates a random one per call.
    ``max_matches_per_type`` caps the detailed ``matches`` kept per type; counts
    continue up to ``MAX_COUNTED_PER_TYPE``.

    Raises ``TypeError``/``ValueError`` only for an unusable ``salt`` or
    ``max_matches_per_type``; hostile ``text`` never raises.
    """
    if isinstance(max_matches_per_type, bool) or not isinstance(max_matches_per_type, int):
        raise TypeError("max_matches_per_type must be an int")
    limit = max(0, min(max_matches_per_type, MAX_COUNTED_PER_TYPE))
    key = _salt_bytes(salt)
    label = _clean_source(source)
    if text is None:
        return PiiReport(source=label)
    truncated = isinstance(text, (str, bytes, bytearray)) and len(text) > MAX_INPUT_CHARS
    body = bound(text, MAX_INPUT_CHARS)
    if not body.strip():
        return PiiReport(source=label, scanned_chars=len(body))
    col = _Collector(key, limit)
    mode, parsed = _parse_json(body)
    if mode:
        truncated = _walk_json(parsed, col) or truncated
    else:
        mode = "text"
        _scan_text(body, col)
    return col.report(label, mode, len(body), truncated)
