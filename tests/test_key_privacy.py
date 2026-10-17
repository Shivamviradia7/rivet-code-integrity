import contextlib
import getpass
import io
import json
import os
import tempfile
import unittest
import warnings
from unittest.mock import patch

import manage_key
from rivet.providers import Provider, protect_key, scrub_key
from rivet.storage import Store


class KeyPrivacyCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rivet-key-test-")
        self.store = Store(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def run_helper(self, input_fn, tty=True):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output), \
             patch("manage_key.sys.stdin.isatty", return_value=tty), \
             patch("manage_key.getpass.getpass", side_effect=input_fn), \
             patch("manage_key.load_env"):
            result = manage_key.main(["--data-dir", self.temp.name])
        return result, output.getvalue()

    @unittest.skipUnless(os.name == "nt", "Windows protected-storage integration")
    def test_hidden_import_stores_only_ciphertext_and_preserves_consent(self):
        secret = "fixture-private-key-never-print"
        result, output = self.run_helper([secret, secret])
        self.assertEqual(result, 0)
        self.assertNotIn(secret, output)
        self.assertNotIn(secret, json.dumps(self.store.all("secrets")))
        provider = Provider(self.store)
        self.assertEqual(provider.key("groq")[0], secret)
        self.assertNotIn(secret, json.dumps(provider.public()))
        self.assertFalse(provider.config()["cloudEnabled"])

    @unittest.skipUnless(os.name == "nt", "Windows hidden-input helper")
    def test_noninteractive_input_is_rejected_before_reading_key(self):
        with patch("manage_key.sys.stdin.isatty", return_value=False), patch("manage_key.getpass.getpass") as read, \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                manage_key.main([])
        read.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows hidden-input helper")
    def test_echo_fallback_is_rejected(self):
        def insecure_input(_):
            warnings.warn("No hidden input", getpass.GetPassWarning)
            self.fail("Must stop before an echoing fallback can read the key")
        result, _ = self.run_helper(insecure_input)
        self.assertEqual(result, 1)
        self.assertFalse(self.store.all("secrets"))

    @unittest.skipUnless(os.name == "nt", "Windows hidden-input helper")
    def test_mismatch_does_not_overwrite_existing_key(self):
        protect_key(self.store, "groq", "fixture-original-secret")
        result, _ = self.run_helper(["fixture-other-secret", "fixture-mismatch"])
        self.assertEqual(result, 1)
        self.assertEqual(Provider(self.store).key("groq")[0], "fixture-original-secret")

    @unittest.skipUnless(os.name == "nt", "Windows hidden-input helper")
    def test_private_key_helper_honors_configured_storage_backend(self):
        secret = "fixture-key-for-configured-backend"
        with patch.dict(os.environ, {"RIVET_DATABASE_URL":"dummy-dsn-reference"}), patch("manage_key.open_store",return_value=self.store) as selected:
            result, output = self.run_helper([secret,secret])
        self.assertEqual(result,0)
        selected.assert_called_once_with(self.temp.name,"dummy-dsn-reference")
        self.assertNotIn(secret,output)

    def test_failed_encryption_never_falls_back_to_plaintext(self):
        with patch("rivet.providers.dpapi", side_effect=ValueError("simulated failure")):
            with self.assertRaises(ValueError):
                protect_key(self.store, "groq", "fixture-encryption-secret")
        self.assertFalse(self.store.all("secrets"))

    def test_exact_key_scrubbing_handles_unknown_key_formats(self):
        secret = "fixture-unusual-auth-secret"
        value = {"source": ["prefix " + secret], "count": 2}
        self.assertEqual(scrub_key(value, secret), {"source": ["prefix [REDACTED]"], "count": 2})
