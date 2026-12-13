import subprocess
import sys
import tempfile
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scrub_that import scrub

# Fake tokens are built by concatenation so this file never contains a
# literal credential-shaped string for a scanner to trip over.
FAKE = "FAKE"


class TestKnownTokens(unittest.TestCase):
    def test_aws_access_key(self):
        # The example key from the AWS documentation.
        clean, found = scrub("key AKIAIOSFODNN7EXAMPLE loaded")
        self.assertEqual(clean, "key [REDACTED:aws-access-key] loaded")
        self.assertEqual(found, {"aws-access-key": 1})

    def test_github_classic_and_fine_grained(self):
        classic = "ghp_" + FAKE * 9
        fine = "github_pat_" + FAKE * 11
        clean, found = scrub("a %s b %s" % (classic, fine))
        self.assertEqual(clean, "a [REDACTED:github-token] b [REDACTED:github-token]")
        self.assertEqual(found, {"github-token": 2})

    def test_slack_token(self):
        clean, found = scrub("hook xoxb-0000000000-" + FAKE * 4)
        self.assertEqual(clean, "hook [REDACTED:slack-token]")
        self.assertEqual(found, {"slack-token": 1})

    def test_openai_key(self):
        clean, found = scrub("key sk-proj-" + FAKE * 8)
        self.assertEqual(clean, "key [REDACTED:openai-key]")
        self.assertEqual(found, {"openai-key": 1})

    def test_anthropic_key_not_counted_as_openai(self):
        clean, found = scrub("key sk-ant-api03-" + FAKE * 8)
        self.assertEqual(clean, "key [REDACTED:anthropic-key]")
        self.assertEqual(found, {"anthropic-key": 1})

    def test_google_api_key(self):
        clean, found = scrub("key AIza" + (FAKE * 9)[:35] + " done")
        self.assertEqual(clean, "key [REDACTED:google-api-key] done")
        self.assertEqual(found, {"google-api-key": 1})

    def test_jwt(self):
        jwt = "eyJ" + FAKE * 4 + "." + FAKE * 4 + "." + FAKE * 4
        clean, found = scrub("session " + jwt + " ok")
        self.assertEqual(clean, "session [REDACTED:jwt] ok")
        self.assertEqual(found, {"jwt": 1})


class TestHeadersAndUrls(unittest.TestCase):
    def test_bearer_keeps_scheme_word(self):
        clean, found = scrub("Authorization: Bearer fake-bearer-token-123")
        self.assertEqual(clean, "Authorization: Bearer [REDACTED:bearer-token]")
        self.assertEqual(found, {"bearer-token": 1})

    def test_basic_auth(self):
        clean, found = scrub("Authorization: Basic ZmFrZTpmYWtl")
        self.assertEqual(clean, "Authorization: Basic [REDACTED:basic-auth]")
        self.assertEqual(found, {"basic-auth": 1})

    def test_url_credentials(self):
        clean, found = scrub("db postgres://appuser:fake-pass@db.example.com:5432/app")
        self.assertEqual(
            clean, "db postgres://[REDACTED:url-credentials]@db.example.com:5432/app")
        self.assertEqual(found, {"url-credentials": 1})

    def test_url_without_password_untouched(self):
        text = "see https://example.com/docs?page=2"
        clean, found = scrub(text)
        self.assertEqual(clean, text)
        self.assertEqual(found, {})

    def test_private_key_block(self):
        text = ("key:\n-----BEGIN EXAMPLE PRIVATE KEY-----\n"
                + FAKE * 8 + "\n-----END EXAMPLE PRIVATE KEY-----\ndone")
        clean, found = scrub(text)
        self.assertEqual(clean, "key:\n[REDACTED:private-key]\ndone")
        self.assertEqual(found, {"private-key": 1})


class TestGenericAssignments(unittest.TestCase):
    def test_bare_and_quoted_values(self):
        clean, found = scrub('password=hunter2fake api_key="hunter2fake"')
        self.assertEqual(clean, 'password=[REDACTED:secret] api_key="[REDACTED:secret]"')
        self.assertEqual(found, {"secret": 2})

    def test_json_and_env_and_camel_case_keys(self):
        clean, _ = scrub('{"client_secret": "hunter2fake"}')
        self.assertEqual(clean, '{"client_secret": "[REDACTED:secret]"}')
        clean, _ = scrub("DB_PASSWORD=hunter2fake next=1")
        self.assertEqual(clean, "DB_PASSWORD=[REDACTED:secret] next=1")
        clean, _ = scrub("accessToken: 'hunter2fake'")
        self.assertEqual(clean, "accessToken: '[REDACTED:secret]'")

    def test_placeholders_stay(self):
        text = ("password=changeme token=${API_TOKEN} secret=your-api-key "
                "api_key=xxx auth=<token> pwd=*** token=null")
        clean, found = scrub(text)
        self.assertEqual(clean, text)
        self.assertEqual(found, {})

    def test_lookalike_keys_stay(self):
        text = "author: Jane Doe, tokenize=fast, secretary=office"
        clean, found = scrub(text)
        self.assertEqual(clean, text)
        self.assertEqual(found, {})

    def test_specific_token_inside_assignment_counted_once(self):
        clean, found = scrub("api_key=sk-proj-" + FAKE * 8)
        self.assertEqual(clean, "api_key=[REDACTED:openai-key]")
        self.assertEqual(found, {"openai-key": 1})


class TestCardsAndEmail(unittest.TestCase):
    def test_luhn_valid_card_redacted(self):
        clean, found = scrub("card 4242 4242 4242 4242 ok")
        self.assertEqual(clean, "card [REDACTED:credit-card] ok")
        self.assertEqual(found, {"credit-card": 1})

    def test_luhn_invalid_number_stays(self):
        text = "order 1234 5678 9012 3456 shipped"
        clean, found = scrub(text)
        self.assertEqual(clean, text)
        self.assertEqual(found, {})

    def test_email(self):
        clean, found = scrub("mail jane.doe@example.com please")
        self.assertEqual(clean, "mail [REDACTED:email] please")
        self.assertEqual(found, {"email": 1})

    def test_email_keep_domain(self):
        clean, found = scrub("mail jane.doe@example.com please",
                             keep_email_domain=True)
        self.assertEqual(clean, "mail [REDACTED:email]@example.com please")
        self.assertEqual(found, {"email": 1})


class TestAggressive(unittest.TestCase):
    TEXT = ("from 203.0.113.42 session 123e4567-e89b-12d3-a456-426614174000 "
            "call +1 415-555-0132")

    def test_off_by_default(self):
        clean, found = scrub(self.TEXT)
        self.assertEqual(clean, self.TEXT)
        self.assertEqual(found, {})

    def test_on(self):
        clean, found = scrub(self.TEXT, aggressive=True)
        self.assertEqual(
            clean,
            "from [REDACTED:ip-address] session [REDACTED:uuid] "
            "call [REDACTED:phone-number]")
        self.assertEqual(found, {"ip-address": 1, "uuid": 1, "phone-number": 1})

    def test_invalid_ipv4_stays(self):
        text = "version 999.1.1.1 is not an address"
        clean, found = scrub(text, aggressive=True)
        self.assertEqual(clean, text)
        self.assertEqual(found, {})


class TestCleanText(unittest.TestCase):
    def test_clean_text_unchanged(self):
        text = "2026-01-15 INFO worker ready, 42 jobs processed in 3.5s\n"
        clean, found = scrub(text)
        self.assertEqual(clean, text)
        self.assertEqual(found, {})


class TestCli(unittest.TestCase):
    def run_cli(self, args, stdin=""):
        return subprocess.run(
            [sys.executable, "-m", "scrub_that"] + args,
            input=stdin, capture_output=True, text=True,
            cwd=os.path.join(os.path.dirname(__file__), ".."),
        )

    def test_stdin_pipe(self):
        proc = self.run_cli([], stdin="password=hunter2fake\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "password=[REDACTED:secret]\n")

    def test_check_dirty_exits_1_with_counts(self):
        proc = self.run_cli(["--check"], stdin="password=hunter2fake\n")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "secret: 1\n")

    def test_check_clean_exits_0(self):
        proc = self.run_cli(["--check"], stdin="all good here\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")

    def test_file_argument(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".log", delete=False) as fh:
            fh.write("mail jane.doe@example.com\n")
            path = fh.name
        try:
            proc = self.run_cli([path])
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "mail [REDACTED:email]\n")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
