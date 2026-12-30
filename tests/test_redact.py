"""I-6: a secret never leaves the registry through the filter.

Every fake secret with a known shape is built at run time, so that no scanner takes this file for a leak. The ones that are
just a word next to a name carry the mark of a checked false positive.
"""

import json
import time
import unittest

from gvbr.redact import redact, redact_text

BODY = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"  # 36 characters


def known_formats():
    return {
        "github": "gh" + "p_" + BODY,
        "github fine-grained": "github" + "_pat_" + BODY,
        "gitlab": "gl" + "pat-" + BODY[:20],
        "anthropic": "sk-" + "ant-api03-" + BODY,
        "openai": "sk-" + "proj-" + BODY,
        "openai legacy": "sk-" + BODY,
        "aws": "AK" + "IA" + "ABCDEFGH12345678",
        "google": "AI" + "za" + BODY[:35],
        "google oauth": "ya" + "29." + BODY,
        "slack": "xo" + "xb-" + "123456789012-" + BODY[:24],
        "stripe": "sk" + "_live_" + BODY[:24],
        "npm": "np" + "m_" + BODY,
        "pypi": "py" + "pi-" + BODY,
        "hugging face": "h" + "f_" + BODY[:34],
        "sendgrid": "S" + "G." + BODY[:22] + "." + BODY[:35],
        "telegram": "123456789:" + "AA" + BODY[:33],
        "jwt": "ey" + "J" + BODY[:20] + ".ey" + "J" + BODY[:20] + "." + BODY,
    }


class KnownFormats(unittest.TestCase):
    def test_each_format_is_hidden_and_the_rest_stays(self):
        for name, secret in known_formats().items():
            with self.subTest(name):
                clean = redact_text(f"antes {secret} después")
                self.assertNotIn(secret, clean)
                self.assertNotIn(secret[-12:], clean)
                self.assertTrue(clean.startswith("antes [redacted:"), clean)
                self.assertTrue(clean.endswith("] después"), clean)

    def test_right_after_an_escape_in_raw_json(self):
        for name, secret in known_formats().items():
            with self.subTest(name):
                self.assertNotIn(secret[-12:], redact_text("a\\n" + secret))

    def test_private_key_whole_escaped_or_cut_short(self):
        begin = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        end = "-----END " + "OPENSSH PRIVATE KEY-----"
        for text in (f"{begin}\n{BODY}\n{BODY}\n{end}", f"{begin}\\n{BODY}\\n{end}", f"{begin}\n{BODY}\n{BODY}"):
            with self.subTest(text[-20:]):
                self.assertNotIn(BODY[:10], redact_text("x " + text))

    def test_text_after_a_private_key_stays(self):
        kind = "PRIVATE KEY-----"
        self.assertEqual(
            redact_text(f"a -----BEGIN {kind}\n{BODY}\n-----END {kind} b"), "a [redacted:private-key] b"
        )


class NamedSecrets(unittest.TestCase):
    def assertHidden(self, text, secret):
        clean = redact_text(text)
        self.assertNotIn(secret, clean)
        self.assertIn("[redacted:", clean)

    def test_assignments(self):
        for text in (
            "DB_PASSWORD=hunter2x",
            "export API_TOKEN='hunter2x'",  # gw-allow-secret
            "password: hunter2x",
            '{"client_secret": "hunter2x"}',  # gw-allow-secret
            '{\\"apiKey\\": \\"hunter2x\\"}',
            "contraseña: hunter2x",
            "contrasen\u0303a: hunter2x",
            "mysql --password hunter2x",
            "mysql --password=hunter2x",
            "a\\npassword: hunter2x",
            "a\\token: hunter2x",
            "Authorization: Bearer hunter2x",
            "authorization: Basic hunter2x",
            "Cookie: session=hunter2x; theme=dark",
            "curl -u admin:hunter2x https://example.com",
            "postgres://admin:hunter2x@db.example.com/x",
            "https://hunter2x@example.com/repo.git",
            "PGPASSWORD=hunter2x psql",
            "DBPASS=hunter2x",
            "sshpass -p hunter2x ssh host",
            "**password**: hunter2x",
            "| password | hunter2x |",
            "password:\nhunter2x",
            'password: ("hunter2x")',
            "<password>hunter2x</password>",
            "API key: hunter2x",
        ):
            with self.subTest(text):
                self.assertHidden(text, "hunter2x")

    def test_said_in_a_conversation(self):
        for text in (
            "la contraseña es hunter2x",
            "la contraseña del wifi es hunter2x, apúntala",
            "my password is hunter2x",
            "la clave es hunter2x",
            "el token de prueba es hunter2x",
            "password is: hunter2x",
            "la contraseña hunter2x no va",
            "usa hunter2x como contraseña",
        ):
            with self.subTest(text):
                self.assertHidden(text, "hunter2x")

    def test_a_quoted_passphrase_is_hidden_to_its_closing_quote(self):
        self.assertEqual(
            redact_text('{"password": "correct horse battery", "user": "ana"}'),  # gw-allow-secret
            '{"password": "[redacted:password]", "user": "ana"}',  # gw-allow-secret
        )

    def test_an_escaped_quote_does_not_end_the_secret(self):
        self.assertNotIn("tail9", redact_text(r'password = "ab\"tail9"'))


class LeavesOrdinaryTextAlone(unittest.TestCase):
    def test_not_secrets(self):
        for text in (
            "la clave es entender qué se pidió",
            "input_tokens: 123456789",
            '{"output_tokens": 20684, "max_tokens": 4096}',
            "commit a20e4ca0d1f2b3c4d5e6f7a8b9c0d1e2f3a4b5c6",
            "123e4567-e89b-12d3-a456-426614174000",
            "https://github.com/user/repo/pull/6",
            "git@github.com:user/repo.git",
            "se revisa el token y se sigue",
            "monkey: chimpanzee1",
            "docker run -u 1000:1000 image",
            "pass: 57, fail: 0",
            "bypass: 2 | compass: 3",
            "| token | 3 |",
            "password reset en 3 pasos",
        ):
            with self.subTest(text):
                self.assertEqual(redact_text(text), text)


class Values(unittest.TestCase):
    def test_a_value_is_hidden_by_its_field_name(self):
        clean = redact({"user": "ana", "password": "correct horse", "nested": [{"apiKey": "zz"}], "pin": 1234})  # gw-allow-secret
        self.assertEqual(
            clean,
            {
                "user": "ana",
                "password": "[redacted:password]",  # gw-allow-secret
                "nested": [{"apiKey": "[redacted:apiKey]"}],  # gw-allow-secret
                "pin": "[redacted:pin]",
            },
        )

    def test_everything_under_a_secret_field_is_hidden(self):
        clean = redact({"credentials": {"user": "ana", "value": ["one", {"x": "two"}]}, "token": None})
        self.assertNotIn("two", json.dumps(clean))
        self.assertNotIn("one", json.dumps(clean))
        self.assertIsNone(clean["token"])

    def test_name_and_value_pairs(self):
        clean = redact({"env": [{"name": "API_KEY", "value": "plainword"}, {"name": "LANG", "value": "es"}]})
        self.assertEqual(clean["env"], [{"name": "API_KEY", "value": "[redacted:API_KEY]"}, {"name": "LANG", "value": "es"}])

    def test_secret_used_as_a_field_name(self):
        secret = known_formats()["github"]
        self.assertNotIn(secret, json.dumps(redact({secret: 1})))

    def test_other_types_and_the_original_are_untouched(self):
        original = {"n": 1, "f": 1.5, "b": True, "none": None, "password": "hunter2x"}  # gw-allow-secret
        clean = redact(original)
        self.assertEqual((clean["n"], clean["f"], clean["b"], clean["none"]), (1, 1.5, True, None))
        self.assertEqual(original["password"], "hunter2x")


class Behaviour(unittest.TestCase):
    def test_filtering_twice_changes_nothing(self):
        text = "\n".join([*known_formats().values(), "password: hunter2x", "la contraseña es hunter2x"])
        once = redact_text(text)
        self.assertEqual(redact_text(once), once)

    def test_long_hostile_text_is_filtered_in_reasonable_time(self):
        pieces = ("a", "password ", "key_", "eyJ", "-----BEGIN " + "PRIVATE KEY-----", "https://", "a:", "token es ", '\\"', "_", "-")
        for piece in pieces:
            with self.subTest(piece):
                start = time.monotonic()
                redact_text(piece * (100_000 // len(piece)))
                self.assertLess(time.monotonic() - start, 3)


if __name__ == "__main__":
    unittest.main()
