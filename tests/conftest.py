"""Suite-wide safety settings (local hardening, H04).

The suite must never read or write the developer's real OS keychain: KeyStore tests
inject fake keyring modules explicitly, and everything else falls back to the
in-memory store.
"""
import os

os.environ["RAVEN_KEYSTORE_NO_OS_STORE"] = "1"
