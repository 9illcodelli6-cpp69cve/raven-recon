"""Masking private keys takes linear time and keeps working."""
import time

from raven.security.redaction import MASK, redact

KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----"


def test_private_keys_are_masked():
    assert redact(f"a {KEY} b {KEY} c") == f"a {MASK} b {MASK} c"
    assert redact("x -----BEGIN PRIVATE KEY----- " + KEY).endswith(MASK)


def test_many_openings_without_an_end_are_fast():
    start = time.monotonic()
    redact("-----BEGIN PRIVATE KEY-----\n" * 15_000)
    assert time.monotonic() - start < 3
