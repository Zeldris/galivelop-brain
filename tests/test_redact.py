"""I-6: a secret never leaves the registry through the filter.

Every fake secret with a known shape is built at run time, so that no scanner takes this file for a leak. The ones that are
just a word next to a name carry the mark of a checked false positive.
"""

import json
import time
import unittest

from gvbr.redact import redact, redact_text

BODY = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"  # 36 characters

X = "hunter2x"
B64 = "dXNlcjpodW50" + "ZXIyeA=="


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


# Every line must lose X (and B64, and the words of LONG); grouped by the shape that hides the secret.
LONG = ("zorro", "kpw", "largo", "horse", "battery", "staple", "sindigitos")
FORMS = {
    "markup around the name": (
        f"**Password:** {X}",
        f"**Contraseña:** `{X}`",
        f"*Password:* {X}",
        f"__Password:__ {X}",
        f"<b>Password:</b> {X}",
        f"- **Token:** `{X}`",
        f"- **API key:** `{X}`",
        f"\x1b[1mpassword\x1b[0m: {X}",
        f"password: **{X}**",
        f"Password\uff1a{X}",
        f"password\u200b:\u00a0{X}",
        f"password (temporal): {X}",
    ),
    "code": (
        f'if password == "{X}":',
        f'if password != "{X}":',
        f'password: str = "{X}"',
        f'const password: string = "{X}"',
        *(f'password = {prefix}"{X}"' for prefix in "bfru"),
        f'password = """{X}"""',
        f"password = '''{X}'''",
        f'apiKey = os.getenv("API_KEY", "{X}")',
        f'process.env.API_KEY || "{X}"',
        f'apiKey = process.env.API_KEY || "{X}"',
        f'API_KEY = os.environ.get("API_KEY") or "{X}"',
        f"PASSWORD=$(echo {X})",
        f"PASSWORD=${{PASSWORD:-{X}}}",
        f'password: ("{X}")',
        f'os.environ["DB_PASSWORD"] = "{X}"',
        f"config['api_key']='{X}'",
        f'config.set("password", "{X}")',
        'config.set("password", "sindigitos")',
        f'connect(user="ana", password="{X}")',
        f"password: {{{X}}}",
        f"password: ({X})",
    ),
    "commands": (
        f"ENV DB_PASSWORD {X}",
        "ENV DB_PASSWORD sindigitos",
        f"setx API_KEY {X}",
        f"aws configure set aws_secret_access_key {X}",
        f"mysql -u root -p{X}",
        f"mysql -u root -p'{X}' db",
        f"docker login -u ana -p {X}",
        f"redis-cli -a {X}",
        f"redis-cli -h host -a {X} ping",
        f"curl -uuser:{X}",
        'curl -u "user:zorro kpw 9"',
        'sshpass -p "zorro kpw 9"',
        f"sshpass -p'{X}' ssh host",
        f"echo {X} | docker login --password-stdin",
        f"echo {X} | docker login -u ana --password-stdin registry.example.com",
        f'["mysql","--password","{X}"]',
        f'[\\"mysql\\", \\"--password\\", \\"{X}\\"]',
        f'["docker", "login", "-p", "{X}"]',
        f"docker run -e PASSWORD={X} image",
        "deploy --token sindigitos",
        f"$env:API_KEY = '{X}'",
    ),
    "said": (
        f"contraseña del wifi: {X}",
        f"la clave del router: {X}",
        f"clave de acceso: {X}",
        f"cambia la contraseña a {X}",
        f"change the password to {X}",
        f"la contraseña será {X}",
        f"contraseña - {X}",
        f"contraseña -> {X}",
        f"contraseña → {X}",
        f"{X} es la contraseña",
        f"{X} is the password",
        f"la pass es {X}",
        f"the secret is {X}",
        f"mi api_key es {X}",
        f"credenciales: ana / {X}",
        f"credenciales: ana:{X}",
        f"usuario/contraseña: ana/{X}",
        f"the password is now {X}",
        f"the password was changed to {X}",
        f"la contraseña de la web es la siguiente: {X}",
        f"usa {X} como contraseña: es la buena",
        f"la contraseña es **{X}**",
        "la contraseña es Zo$rr!hunter2x,K;p&w",
        "la contraseña es sindigitos",
        f"te paso la contraseña:\n\n{X}",
        f"Contraseña:\n```\n{X}\n```",
        f"contrase\\u00f1a: {X}",
        f"{X} es el token",
        f"password:\r\n{X}",
        f"user/pass: ana/{X}",
        "la frase de paso es correct horse battery staple",
    ),
    "spaces, quotes and lines": (
        "passphrase: correct horse battery staple",
        "password: correct horse battery staple, user: ana",
        "la contraseña es \"zorro kpw 9 largo\"",
        "password = zorro kpw 9 largo",
        f"password: |\n  {X}",
        f"password: |\n  primera\n  {X}\nuser: ana",
        f"password: |\\n  {X}",
        f"password: >-\n  {X}",
        f'password="a\n{X}"',  # gw-allow-secret
        f"DB_PASSWORD=$'{X}'",
        f'password: a"{X}',
        f"PASSWORD='ab'\\''{X}'",
        f"password: abc'{X}",
        f'{{"password": "zorro\\"{X}"}}',  # gw-allow-secret
        f'{{\\"password\\": \\"zorro \\\\\\"{X}\\"}}',
        f"password: {X}\\nuser: ana",
    ),
    "names": (
        f"GITHUB_TOKEN_OLD={X}",
        f"GEMINI_KEY={X}",
        f"STRIPE_KEY={X}",
        f"SUPABASE_SERVICE_ROLE_KEY={X}",
        f"api_keys: {X}",
        f'"auth": "{B64}"',
        f"_auth={B64}",
        f"pw={X}",
        f'psk="{X}"',
        "DB_PASS=sindigitos",
        "MYSQL_PWD=sindigitos",
        "export TOKEN=sindigitos",
        f"AccountKey={X};EndpointSuffix=core.windows.net",
        f"password%3D{X}",
        f"password\\u003d{X}",
        f"\\u0022password\\u0022: \\u0022{X}\\u0022",
    ),
    "fields": (
        f'{{"password":["{X}","{X}y9"]}}',
        f'"secret": {{"value": "{X}"}}',
        f'"secret": {{"value": [{{"a": "sindigitos"}}, "{X}"]}}',
        f"- name: DB_PASSWORD\n  value: {X}",
        "- name: DB_PASSWORD\n  value: sindigitos",
        f'{{"name": "DB_PASSWORD", "value": "{X}"}}',
        '{"name": "DB_PASSWORD", "value": "sindigitos"}',
        f'{{"value": "{X}", "name": "DB_PASSWORD"}}',
        '{"key":"DB_PASSWORD","type":"plain","value":"sindigitos"}',
        "<password><![CDATA[sindigitos]]></password>",
        f'{{"tokens": ["{X}"], "n": 1}}',
        f'{{"tokens": {{"a": "{X}"}}}}',
        "password:\n  - sindigitos",
        'credentials = ("ana", "sindigitos")',
        "la contraseña es\\nsindigitos",
        f'<add key="Password" value="{X}"/>',
        '<add key="Password" value="sindigitos"/>',
        f'<password type="a">{X}</password>',
        f"<password>\n{X}\n</password>",
        f'<string name="api_key">{X}</string>',
        f"<key>password</key><string>{X}</string>",
    ),
    "objects and lists under a name": (
        f'{{"password": {{"a": "{X}"}}}}',
        f'{{"password": {{"a": {{"b": [1, {{"c": "{X}"}}], "d": "sindigitos"}}, "e": "{X}"}}}}',
        f'{{"credentials": [{{"user": "horse"}}, {{"value": "{X}"}}]}}',
        f'{{"password": {{"a": "}}]", "b": "{X}"}}}}',
        f'{{"password": {{"a": "\\"}}", "b": "{X}"}}}}',
        f'{{"password": {{\n  "a": "sindigitos",\n  "b": "{X}"\n}}}}',
        f'{{"password": {{"a": "sindigitos", "b": "{X}',
        f'{{"password": [[[["sindigitos"], "{X}"',
        f"{{'password': {{'a': 'sindigitos', 'b': \"{X}\"}}}}",
        json.dumps(json.dumps({"password": {"a": 'x"}', "b": "sindigitos", "c": [X]}})),
        json.dumps({"t": json.dumps(json.dumps({"password": {"a": '"]}', "b": "sindigitos", "c": [X]}}))}),
        f'{{"auth": {{"value": "{X}"}}}}',
        f'"token": [{{"value": "{X}"}}]',
    ),
    "tables": (
        f"| DB_PASSWORD | {X} |",
        f"| **Password** | `{X}` |",
        f"| usuario | contraseña |\n|---|---|\n| ana | {X} |",
        f"| usuario | contraseña | nota |\n|:--|--:|---|\n| ana | sindigitos | si |\n| eva | {X} | no |",
        f"| usuario | clave |\\n|---|---|\\n| ana | {X} |",
        f" usuario | password \n---------+----------\n ana     | {X}",
    ),
    "headers and addresses": (
        f'Cookie: a="x"; session={X}',
        f'Authorization: Digest username="ana", response="{X}"',
        f"curl -H 'Cookie: a=\"x\"; session={X}' https://example.com",
        f'{{"Cookie": "a=\\"x\\"; session={X}"}}',
        f"postgres://admin:a/{X}@host/db",
        f"https://user:a@{X}@host/x",
        f"redis://:{X}@host:6379",
    ),
}

ORDINARY = (
    "la clave es entender qué se pidió",
    "input_tokens: 123456789",
    '{"output_tokens": 20684, "max_tokens": 4096}',
    '{"tokens": {"input": 1200, "output": 3400}, "auth": {"method": "oauth", "retries": 3}}',
    '{"key": {"name": "timeout", "step": 2}, "token": {"limit": 4096, "model": "claude-opus-4"}}',
    "commit a20e4ca0d1f2b3c4d5e6f7a8b9c0d1e2f3a4b5c6",
    "123e4567-e89b-12d3-a456-426614174000",
    "https://github.com/user/repo/pull/6",
    "git@github.com:user/repo.git",
    "se revisa el token y se sigue",
    "monkey: chimpanzee1",
    "docker run -u 1000:1000 image",
    "pass: 57, fail: 0",
    "pass: 1204, fail: 0",
    "bypass: 2 | compass: 3",
    "| token | 3 |",
    "| token | 4096 |",
    "password reset en 3 pasos",
    "el modelo gasta 1200 tokens por página y 3 tokens por palabra",
    "cada token cuesta 0.000003 dólares; claude-opus-4 gasta 20k",
    "max_token: 128000, token_count: 81234, eos_token: 50256",
    "la clave `changeSize.block` de .claude/gw.json fija 400 líneas",
    "la clave data de ~/.config/gvbr/config.json dice la ruta",
    "la clave de caché es repo/BR-5",
    "clave: check, valor: bash scripts/check.sh",
    "| clave | valor |\n|---|---|\n| timeout | 5400000 |\n| branchCheck | full |",
    "los tests pasan: 57 pass, 0 fail en 12s",
    "57 tests pass en python3.11 y 58 en python3.12",
    "se quita el token en a20e4ca y se revisa en 0.2.0",
    "la contraseña es obligatoria",
    "the password is required",
    "the passphrase is required for the key and never leaves the machine",
    "la suma va en `[docs](https://example.com/a1/b2#c3)`, junto a la contraseña",
    'text.count("password=") + text.count("la password=", 2)',  # gw-allow-secret
    '{"password": {}, "secret": []}',
    '{"tokens": {"input": 1200, "cache_read": 45000}, "max_tokens": 4096}',
    "usa 120k tokens de contexto, 3 tokens por palabra y tokens: 45000",
    "deploy --token",
    "password.py:12 y docs/password.md no cambian",
    "el filtro de contraseñas está en gvbr/redact.py:180 (BR-5, 0.2.0, 2026-12-30)",
    "the secret filter lives in tests/test_redact.py since a20e4ca",
    "API_KEY y DB_PASSWORD se leen del entorno en config.py",
    'password = os.environ["DB_PASSWORD"]',
    'api_key = os.getenv("API_KEY")',
    "password = args.password",
    "def login(user: str, password: str) -> bool:",
    "def login(user: str, password: str | None = None) -> bool:",
    "sorted(items, key=lambda item: item[1])",
    "for key, value in fields.items():",
    'signal(source="github", key="pull/6", kind="pr")',
    "key: pull/6",
    "return next(token for token in tokens if token.kind == 'word')",
    "the key is in step 2 of the guide",
    "PWD=/tmp/claude-1000/work",
    "author: ana, authors: 3, passing: 12 keys: 4",
    "https://example.com:8080/a@" "2x.png",
    "docker run -p 8080:80 image",
    "mkdir -p docs/metrics2 && cp -a src2 dst2",
    "Keyboard: press the F12 key 3 times",
    "auth: none",
    "se autentica con OAuth2 y base64, sha256 para el id",
    "password:",
    'el campo "password" es de texto',
)


def every_case():
    for cases in FORMS.values():
        yield from cases
    for secret in known_formats().values():
        yield from (secret, f"password: {secret}", f"token {secret} fin", f"Cookie: a={secret}; b=2")
    yield from ORDINARY


class EveryForm(unittest.TestCase):
    def test_no_piece_of_the_secret_is_left(self):
        for shape, cases in FORMS.items():
            for text in cases:
                with self.subTest(text, shape=shape):
                    clean = redact_text(text)
                    self.assertIn("[redacted:", clean)
                    for piece in ("unter2", B64[:6], B64[-8:-2], *LONG):
                        self.assertNotIn(piece, clean)

    def test_the_fields_around_a_secret_stay(self):
        for text, stays in (
            (f"password: {X}, user: ana", ", user: ana"),
            (f'{{"password":"{X}","id":"toolu01AbC9"}}', '","id":"toolu01AbC9"}'),
            (f'{{"id":"toolu01AbC9","password":"{X}"}}', '{"id":"toolu01AbC9",'),
            (f"https://example.com/?password={X}&page=2", "&page=2"),
            (f"| usuario | contraseña | nota |\n|---|---|---|\n| ana99x | {X} | casa |", "| casa |"),
            (f"password: |\n  {X}\nuser: ana", "\nuser: ana"),
            (f"la contraseña es {X}. Luego sigue con la tarea", ". Luego sigue con la tarea"),
            (f'{{"text": "password: {X}"}}', '"}'),
            (f'{{"password": {{"a": "}}", "b": "{X}"}}, "id": "toolu01"}}', ', "id": "toolu01"}'),
            (f'{{"password": {{"a": "\\"}}", "b": "{X}"}}, "id": "toolu01"}}', ', "id": "toolu01"}'),
            (json.dumps({"t": f'{{"password": {{"a": "{X}', "id": "toolu01"}), '", "id": "toolu01"}'),
            (json.dumps({"t": json.dumps({"password": {"a": X}, "id": "toolu01"})}), ', \\"id\\": \\"toolu01\\"}"}'),
        ):
            with self.subTest(text):
                clean = redact_text(text)
                self.assertNotIn("unter2", clean)
                self.assertIn(stays, clean)

    def test_a_known_format_after_a_colour_or_an_encoded_sign(self):
        for name, secret in known_formats().items():
            for before in ("\x1b[33m", "\\u001b[33m", "\\u003d", "%3D"):
                with self.subTest(name, before=before):
                    self.assertNotIn(secret[-12:], redact_text(before + secret))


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
        for text in ORDINARY:
            with self.subTest(text):
                self.assertEqual(redact_text(text), text)


class Values(unittest.TestCase):
    def test_the_list_around_a_value_stays(self):
        self.assertEqual(redact_text(f'{{"token": ["{X}"]}}'), '{"token": ["[redacted:token]"]}')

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

    def test_name_and_value_pairs_in_any_case(self):
        self.assertEqual(redact({"Name": "DB_PASSWORD", "Value": "plainword"})["Value"], "[redacted:DB_PASSWORD]")

    def test_the_value_after_an_option_in_a_command(self):
        for command in (
            ["mysql", "--password", "plain word"],
            ["mysql", "-u", "root", "-pplainword"],
            ["docker", "login", "-u", "ana", "-p", "plainword"],
            ["curl", "-u", "ana:plain word", "https://example.com"],
            ["Authorization", "Basic plainword"],
        ):
            for value in (command, {"cmd": command}, json.dumps(command), json.dumps(json.dumps(command))):
                with self.subTest(value):
                    clean = json.dumps(redact(value))
                    self.assertNotIn("plain", clean)
                    self.assertNotIn("word\\", clean.replace("password", ""))
                    self.assertIn(command[0], clean)

    def test_ordinary_values_stay(self):
        for value in (
            {"key": "pull/6", "tokens": 4096, "auth": {"method": "oauth"}, "password_length": 12},
            ["git", "commit", "-m", "BR-5: filtro de secretos"],
            ["password", "token", "secret"],
            {"name": "LANG", "value": "es"},
        ):
            with self.subTest(value):
                self.assertEqual(redact(value), value)

    def test_a_secret_next_to_a_name_in_a_field_name(self):
        self.assertNotIn("unter2", json.dumps(redact({f"DB_PASSWORD {X}": "a"})))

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

    def test_filtering_any_case_twice_changes_nothing(self):
        for text in every_case():
            with self.subTest(text):
                once = redact_text(text)
                self.assertEqual(redact_text(once), once)
                self.assertNotRegex(once, r"(?<!CDATA)\[\[redacted")

    def test_long_hostile_text_is_filtered_in_reasonable_time(self):
        # A cost that grows with the square of the length takes far longer than this already at half of 100 KB.
        size = 50_000
        pieces = ["a", "key_", "eyJ", "-----BEGIN " + "PRIVATE KEY-----", "https://", "a:", "_", "-", " ", "\n", "=", '"', "'"]
        pieces += ["`", "|", "\\", '\\"', "\\n", "[", "(", "{", "<", "@", "x9 ", "a9", "\x1b[1m", "Bearer ", "-u=", "Cookie: "]
        pieces += ["mysql -p ", "curl -u a", "| password |\n|---|\n", "<password>", "password: |\n ", "password: a b "]
        pieces += ['{"password": ', '"password": {', '"token": {', '{"auth": [', '"password": {}', '{\\"password\\": ']
        separators = (" ", "=", ": ", "|", '"', '="', ":[", "\n", " is ", " es ", '\\":\\"')
        pieces += [name + sep for name in ("password", "token", "API_KEY") for sep in separators]
        starts = ["", "password is", "password: |\n", "-u ", "token ", "clave: ", "<password ", "https://a:", "Cookie: "]
        starts += ["password" + sign for sign in ("=", '="')]
        texts = [piece * (size // len(piece)) for piece in pieces]
        texts += [start + piece * size for start in starts for piece in (" ", "\n", "=", '"', "a", "|")]
        texts += ['"password": ' + "[" * size, '"token": ' + '{"a":' * (size // 5), '"password": {' + '\\"' * (size // 2)]  # gw-allow-secret
        whole = ("a", "password ", "key_", "eyJ", "-----BEGIN " + "PRIVATE KEY-----", "https://", "a:", "token es ", '\\"', "_", "-")
        texts += [piece * (100_000 // len(piece)) for piece in whole]
        for text in texts:
            with self.subTest(text[:30]):
                start = time.process_time()
                redact_text(text)
                self.assertLess(time.process_time() - start, 2)


if __name__ == "__main__":
    unittest.main()
