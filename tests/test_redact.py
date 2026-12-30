"""I-6: a secret never leaves the registry through the filter.

Every fake secret with a known shape is built at run time, so that no scanner takes this file for a leak. The ones that are
just a word next to a name carry the mark of a checked false positive.
"""

import json
import time
import unittest

import gvbr.redact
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


class Cases(unittest.TestCase):
    def assertLoses(self, secrets, texts):
        """No text keeps any of these pieces."""
        for text in texts:
            with self.subTest(text):
                clean = json.dumps(redact(text), ensure_ascii=False)
                self.assertIn("[redacted:", clean)
                for piece in secrets:
                    self.assertNotIn(piece, clean)

    def assertKeeps(self, texts):
        for text in texts:
            with self.subTest(text):
                self.assertEqual(redact(text), text)


class CommandsInPieces(Cases):
    def test_every_secret_of_one_piece_is_hidden(self):
        url = "https://example.com"
        for command in (
            ["bash", "-lc", f"API_KEY={X} curl -u ana:zorro9 {url}"],
            ["bash", "-lc", f"curl -u ana:zorro9 {url} -H 'Authorization: Bearer {X}'"],
            ["bash", "-lc", f"mysql -pzorro9 db; curl -u ana:{X} {url}"],
            ["bash", "-lc", f"export DB_PASSWORD={X}; docker login -u ana -p zorro9 && redis-cli -a kpw77x"],
            ["sh", "-c", f'echo "la contraseña es {X}" && sshpass -p zorro9 ssh host'],
            ["env", f"API_KEY={X}", "curl", "-u", "ana:zorro9", url],
            ["bash", "-lc", f"[redacted:API_KEY] curl -u ana:zorro9 {url}"],
        ):
            for value in (command, {"cmd": command}, json.dumps(command), json.dumps({"cmd": json.dumps(command)})):
                with self.subTest(value):
                    clean = json.dumps(redact(value))
                    for piece in ("unter2", "zorro", "kpw"):
                        self.assertNotIn(piece, clean)
                    self.assertIn(command[0], clean)

    def test_the_rest_of_the_piece_stays(self):
        self.assertEqual(
            redact(["bash", "-lc", f"API_KEY={X} curl -u ana:zorro9 https://example.com"])[2],
            "API_KEY=[redacted:API_KEY] curl -u ana:[redacted:password] https://example.com",
        )

    def test_a_long_piece_does_not_uncover_the_others(self):
        self.assertLoses(["zorro"], [["mysql", "-u", "root", "-pzorro", "-e", "select 1; " * 80]])

    def test_an_option_and_its_value_in_a_written_list(self):
        self.assertLoses(["unter2"], [f'["deploy", "--token", "{X}"]', f"['deploy', '--token', '{X}']"])

    def test_commands_without_secrets_stay(self):
        self.assertKeeps(
            (
                ["bash", "-lc", "docker run -p 8080:80 image && mkdir -p docs/metrics2"],
                ["git", "log", "-1", "--format=%H", "a20e4ca"],
                ["curl", "-sS", "https://example.com/a1/b2"],
            )
        )


class ObjectsWithoutEnd(Cases):
    OPENS = ('"password": {', "'password': {", '"secrets": {', '"passwordPolicy": {', '"password": [', '"token": {')

    def test_what_follows_and_is_not_json_stays(self):
        rest = "La revisión sigue en BR-5 y queda abierta\n\nOtra línea normal, con (paréntesis) y más"
        for opens in self.OPENS:
            for text in (
                f"config.json:12:  {opens}\n{rest}",
                f"@@ -1,3 +1,4 @@\n-  {opens}\n@@ -9 +9 @@\n{rest}",
                f"el campo {opens} no cierra\n{rest}",
                f"  {opens}\n[INFO] arranca el servicio\n{rest}",
                f"  {opens}\n\n{rest}",
            ):
                with self.subTest(text):
                    self.assertIn(rest, redact_text(text))
                    self.assertIn("La revisión sigue", redact_text(json.dumps({"t": text}, ensure_ascii=False)))

    def test_the_json_that_was_cut_is_hidden_and_the_rest_stays(self):
        rest = "Fin de la salida.\nOtra línea normal"
        for text in (
            f'"password": {{\n  "a": "sindigitos",\n  "b": "{X}"\n{rest}',
            f'"password": {{\n  "a": "sindigitos",\n\n  "b": ["{X}",\n   "zorro",\n{rest}',
            f"'password': {{\n  'a': 'sindigitos',\n  'b': \"{X}\",\n{rest}",
            f'+  "password": {{\n+    "a": "sindigitos",\n-    "b": "{X}",\n{rest}',
            f'12:  "password": {{\n13:    "a": "sindigitos",\n14-    "b": "{X}",\n{rest}',
            f'a.json:12:  "password": {{\na.json-13-    "a": "sindigitos",\na.json-14-    "b": "{X}"\n{rest}',
            f'> "password": {{\n>   "a": "sindigitos",\n>   "b": "{X}"\n{rest}',
            f'  12\u2192"password": {{\n  13\u2192  "a": "sindigitos",\n  14\u2192  "b": "{X}"\n{rest}',
            f'  12\t"password": {{\n  13\t  "a": "sindigitos",\n  14\t  "b": "{X}"\n{rest}',
            f'\u2502 "password": {{\n\u2502   "a": "sindigitos",\n\u2502   "b": "{X}"\n{rest}',
            f'"password": {{\n  ...\n  "a": "sindigitos",\n  12,\n  b = {X}\n{rest}',
            f'"password": {{ ... "a": "sindigitos",\n  "b": """zorro\n{X}""",\n{rest}',
            f'"passwords": [\n  sindigitos,\n  {X}\n{rest}',
            f"'password': {{  // nota\n  a: 'sindigitos',\n  // it's\n  b: '{X}',\n{rest}",
            f'"password": [\n  "sindigitos",\n  {{\n    "b": "{X}"\n  }},\n{rest}',
        ):
            for level, value in enumerate((text, json.dumps(text, ensure_ascii=False))):
                with self.subTest(value):
                    clean = redact_text(value)
                    for piece in ("unter2", *LONG):
                        self.assertNotIn(piece, clean)
                    self.assertIn(rest if not level else "Fin de la salida.", clean)

    def test_a_string_of_several_lines_does_not_end_the_object(self):
        for text in (
            f'"password": {{"a": "zorro\nkpw", "b": "{X}"}}, "id": "casa"',
            f'"password": {{"a": """zorro\n}}\nkpw""", "b": "{X}"}}, "id": "casa"',
        ):
            with self.subTest(text):
                self.assertEqual(redact_text(text), '"password": [redacted:password], "id": "casa"')

    def test_a_quote_in_a_comment_does_not_hide_what_follows_the_object(self):
        for text in (
            f"{{\n  'password': {{  // it's here\n    'a': '{X}'\n  }},\n  'id': 'casa'\n}}\nFin",
            f'{{\n  "password": {{  // 5" wide\n    "a": "{X}"\n  }},\n  \'id\': \'casa\'\n}}\nFin',
            f"{{\n  'password': {{\n    'a': 'x',  # don't\n    'b': '{X}'\n  }},\n  'id': 'casa'\n}}\nFin",
        ):
            with self.subTest(text):
                clean = redact_text(text)
                self.assertNotIn("unter2", clean)
                self.assertTrue(clean.endswith("  'id': 'casa'\n}\nFin"), clean)

    def test_the_string_that_has_it_inside_ends_it(self):
        self.assertIn('", "id": "casa"}', redact_text('{"t": "usa \'password\': {", "id": "casa"}'))
        self.assertIn('", "id": "casa"}', redact_text(f'{{"t": "{{\'password\': {{\'a\': \'{X}\'", "id": "casa"}}'))


class MoreNames(Cases):
    NAMES = ("TEST_TOKEN", "TEST_PASS", "E2E_TEST_TOKEN", "K8S_TOKEN", "N8N_API_KEY", "N8N_ENCRYPTION_KEY", "B2B_API_KEY")
    NAMES += ("test_token", "k8sToken", "n8nApiKey", "s3SecretKey", "INPUT_TOKEN", "last_token")
    HEADERS = ("X-Authorization", "HTTP_AUTHORIZATION", "authorizationHeader", "authorization_header", "HTTP_COOKIE")

    def test_names_with_a_digit_or_an_ordinary_word_before(self):
        for name in self.NAMES:
            self.assertLoses(
                ["unter2"],
                (f"{name}={X}", f"{name}: {X}", f'"{name}": "{X}"', f"export {name}='{X}'", {name: X}, {"env": {name: X}},
                 [name, X], f"{name} = '{X}'", f'{{\\"{name}\\": \\"{X}\\"}}'),
            )  # fmt: skip

    def test_a_test_token_in_every_place(self):
        self.assertLoses(
            ["unter2"],
            (f"- name: TEST_TOKEN\n  value: {X}", {"name": "TEST_TOKEN", "value": X}, f"| TEST_TOKEN | {X} |",
             f'{{"name": "test_token", "value": "{X}"}}', {"name": "test_token", "value": X}, f"ENV TEST_TOKEN {X}",
             f"setx TEST_TOKEN {X}", f"TEST_TOKEN {X}", f"authorization_code={X}"),
        )  # fmt: skip
        self.assertLoses(["sindigitos"], ("authorizationToken=sindigitos", "authorization_secret: sindigitos"))

    def test_letters_only_in_an_environment_variable(self):
        names = ("TEST_TOKEN", "TEST_PASS", "K8S_TOKEN", "N8N_API_KEY", "B2B_API_KEY")
        self.assertLoses(["sindigitos"], [f"{name}=sindigitos" for name in names])

    def test_headers_with_something_before_or_after(self):
        for name in self.HEADERS:
            self.assertLoses(
                ["sindigitos", "zorro"],
                (f"{name}: Digest zorro sindigitos", f'"{name}": "Bearer zorro sindigitos"', f"{name}='Basic sindigitos'",
                 {name: "Bearer sindigitos"}, f"curl -H '{name}: Bearer sindigitos' https://example.com"),
            )  # fmt: skip

    def test_counts_marks_and_results_stay(self):
        self.assertKeeps(
            (
                "max_token: 128000, eos_token: 50256, last_token: 1234567",
                "MAX_TOKEN=128000",
                'pad_token: "<pad>", first_token: "Respuesta"',  # gw-allow-secret
                {"max_token": 128000, "eos_token": 50256, "test_pass": 57, "first_token": "Respuesta"},  # gw-allow-secret
                "test_pass: 57, test_fail: 0",
                "authorization_url: https://example.com/a1/b2",
                {"authorization_endpoint": "https://example.com/a1", "authorization_required": True},
                "k8s y n8n corren en el puerto 8080",
            )
        )


HEX = "a20e4ca0d1f2b3c4d5e6f7a8b9c0d1e2f3a4b5c6"
UUID = "123e4567-e89b-12d3-a456-426614174000"


class Digests(Cases):
    def test_the_value_of_a_token_or_a_key_is_not_a_commit(self):
        for value in (HEX, UUID, UUID.upper(), HEX + HEX[:24]):
            self.assertLoses(
                [value],
                (
                    *(f"{name}: {value}" for name in ("token", "clave", "api key", "api_key", "secreto", "**Token**", "auth")),
                    *(f'{{"{name}": "{value}", "n": 1}}' for name in ("token", "clave", "apiKey", "tokens")),
                    f'{{\\"token\\": \\"{value}\\"}}',
                    f'{{"tokens": ["{value}"]}}',
                    f"token={value}",
                    f"token = '{value}'",
                    f"https://example.com/?token={value}&page=2",
                    f"deploy --token {value}",
                    f"deploy --token={value} --force",
                    f"deploy --token '{value}'",
                    f'["deploy", "--token", "{value}"]',
                    ["deploy", "--token", value],
                    f"el token es {value}",
                    f"el token de prueba es {value}, apúntalo",
                    f"la api key es {value}",
                    f"la clave del router es `{value}`",
                    f"the API key is {value}.",
                    f"mi api_key es {value}",
                    f"{value} es el token",
                    f"usa {value} como clave",
                    f"token {value}",
                    f"| token | {value} |",
                    f"| usuario | token |\n|---|---|\n| ana | {value} |",
                    f"<token>{value}</token>",
                    f"DEEPL_KEY={value}",
                    f'"token": [\n  "{value}"\n]',
                    f'"token": {{"value": "{value}"}}',
                ),
            )

    def test_commits_and_identifiers_stay(self):
        for value in (HEX, UUID):
            self.assertKeeps(
                (
                    f"commit {value}",
                    f"key: {value}",
                    {"key": value, "id": value},
                    f'{{"key": "{value}", "sha": "{value}"}}',
                    f"el token se quitó en el commit: {value}",
                    f"token id: {value}",
                    f"{value} for auth",
                    f"API_KEY ya no se lee desde el commit {value}",
                )
            )


    def test_a_digest_below_its_name(self):
        for value in (HEX, UUID, HEX[:32]):
            self.assertLoses(
                [value],
                (f"token\n{value}", f"token:\n{value}", f"**Token**\n\n`{value}`", f"TOKEN=\n{value}", f"API_KEY\n{value}",
                 f"token:\n  - {value}", f"tokens:\n  - {X}\n  - {value}", f"clave:\n{value}\n",
                 json.dumps({"t": f"token:\n{value}"}), json.dumps({"t": f"token\n  - {value}"}),
                 json.dumps([[f'"token\n{value}"']])),
            )  # fmt: skip

    def test_a_digest_below_a_text_stays(self):
        self.assertKeeps(
            (
                f"BR-5: quita el token\n{HEX}",
                f"commit\n{HEX}",
                json.dumps({"t": f"quita el token\n{HEX}"}),
                f"token: ninguno\n{HEX}",
                "token:\n  type: string\n  required: true",
                "tokens:\n  - primero\n  - segundo",
                f"max_tokens:\n{UUID}",
            )
        )


class CallsAndReferences(Cases):
    def test_a_value_that_only_begins_like_one_is_hidden_whole(self):
        values = ("zorro(kpw)largo", "zorro(kpw)!largo", "zorro(horse)kpw(battery)largo", 'zorro["kpw"]largo', "zorro(kpw),largo")
        values += ("any,zorro", "none:zorro", "text)zorro", "str,zorro!kpw", "null[zorro", "zorro.kpw.largo", "zorro.horse")
        values += ("zorro(kpw", "zorro2(kpw)", "(zorro:kpw", "{zorro:kpw}largo", "(zorro)kpw", "zorro(8)", "zorro(kpw}")
        for name in ("password", "DB_PASSWORD", "contraseña", "API_KEY", "client_secret"):
            self.assertLoses(LONG, [form for v in values for form in (f"{name}={v}", f"{name}: {v}", f"{name} = {v}\nuser: ana")])
        self.assertLoses(LONG, [f"mysql --password {v} db" for v in values if '"' not in v])

    def test_an_ordinary_name_too(self):
        values = (f"{X}(kpw)", f"zorro(kpw){X}", f"any,{X}", f"none:{X}")
        self.assertLoses(["unter2"], [f"{name}: {v}" for name in ("token", "clave", "TOKEN") for v in values])

    def test_a_key_after_a_word_that_says_nothing(self):
        self.assertLoses(["unter2"], (f"password: none {X}", f"password: any, {X}", f"password: none; {X}", f"password = config.value or '{X}'"))

    def test_code_that_reads_a_secret_stays(self):
        self.assertKeeps(
            (
                "password = getpass()",
                "password = args.password  # la de siempre",
                "password = hashlib.sha256(raw).hexdigest()",
                "password = b64decode(raw).decode().strip()",
                "connect(user=user, password=getpass(), timeout=3)",
                "connect(password=read(path),user=ana)",
                "connect(password=settings.db.value, user=ana)",
                "{password:null,user:1}",
                '{"password": null, "id": "toolu01AbC9"}',
                "def f(password:str,user:str)->bool:",
                "def f(password: str) -> None:",
                "password: string; user: string;",
                "password: none.",
                '{"text": "password: null,"}',
                '{"text": "password: process.env.DB_PASSWORD,"}',
                "password: z.string().min(8)",
                "passwords: string[]",
                'password = os.environ["DB_PASSWORD"].strip()',
                "password = this.form.password || null",
            )
        )


    def test_every_literal_of_the_value(self):
        self.assertLoses(
            ["sindigitos", X],
            (
                f"password = foo('{X}') + 'sindigitos'",
                f"password = '{X}' + 'sindigitos'",
                f"password = foo('{X}', 'sindigitos')",
                f'password = "{X}" + sal + "sindigitos"',
                f"password = b'{X}' or b'sindigitos'",
            ),
        )
        self.assertKeeps(("password = foo('') + bar(x)", 'f("password", x) + "casa"'))

    def test_a_bracket_closed_out_of_its_string(self):
        for value in ("(zorro:kpw", "{zorro:kpw", "[zorro:kpw", "zorro(kpw"):
            for text in (f"PASSWORD={value}", f'"PASSWORD={value}"'):
                self.assertLoses(["zorro", "kpw"], (text, json.dumps({"t": text}), json.dumps([[text]]), f"f({text!r})"))


class WrittenLineBreaks(Cases):
    def test_a_backslash_and_a_letter_do_not_cut_the_value(self):
        for sign in ("\\n", "\\t", "\\r", "\\\\n", "\\u000a"):
            value = f"horse{sign}{X}{sign}zorro9"
            plain = (f"DB_PASSWORD={value}", f"password: {value}", f"API_KEY={value}", f"export API_KEY='{value}'",
                     f"token: horse7{sign}{X}{sign}zorro9", f"mysql -u root -p{value} db", f"mysql -u root '-p{value}' db",
                     f'curl -u "ana:{value}" https://example.com', f"curl -u ana:{value} https://example.com",
                     f'docker run -e "DB_PASSWORD={value}" image', f"la contraseña es {value}", f"Cookie: a={value}",
                     f'password = "{value}', f'"password": "{value}', f"password = '{value}", f"deploy --token {value}")  # fmt: skip
            self.assertLoses(["horse", "unter2", "zorro"], plain)
            self.assertLoses(["horse", "unter2", "zorro"], [json.dumps({"text": t}) for t in plain])
            self.assertLoses(["horse", "unter2", "zorro"], [json.dumps(json.dumps({"text": t})) for t in plain])
        self.assertLoses(["horse", "zorro"], [["mysql", "-u", "root", "-phorse\\nzorro"]])

    def test_a_long_quoted_value_is_hidden_to_its_end(self):
        self.assertLoses(["zorro"], [json.dumps({"id": 1, "password": "a\n" * 900 + "zorro"})[:-end] for end in (1, 2)])

    def test_in_an_escaped_string_they_end_the_line(self):
        text = f"password: {X}\nLuego sigue la tarea\n\tAPI_KEY={X}\nfin"
        for value in (json.dumps(text), json.dumps({"text": text}), json.dumps(json.dumps({"text": text})), f"print({text!r})"):
            with self.subTest(value):
                clean = redact_text(value)
                self.assertNotIn("unter2", clean)
                self.assertIn("nLuego sigue la tarea", clean)
                self.assertIn("nfin", clean)

    def test_ordinary_text_with_them_stays(self):
        self.assertKeeps(
            (
                "separa con \\n y mira el token del paso 2",
                'print("total\\nclave: check\\nvalor: 3")',
                "text.split('\\n') quita la clave vacía",
            )
        )


W = "zorroazul"


class UserAndPassword(Cases):
    def test_the_second_literal_is_the_password(self):
        for value in (X, W):
            pairs = (f'auth=("ana", "{value}")', f"HTTPBasicAuth('ana', '{value}')", f"auth=HTTPDigestAuth(user, '{value}')",
                     f'auth=(\n    "ana",\n    "{value}",\n)', f'"auth": ["ana", "{value}"]', f'auth = ("ana", b"{value}")')  # fmt: skip
            self.assertLoses([value], (*pairs, *(json.dumps({"t": pair}) for pair in pairs), {"auth": ["ana", value]}))
        self.assertEqual(redact_text(f"auth=('ana', '{W}'), timeout=5"), "auth=('ana', '[redacted:auth]'), timeout=5")

    def test_without_a_literal_it_stays(self):
        self.assertKeeps(('auth=("ana", clave)', 'auth("ana")', "auth = Auth(app)", '"auth": ["basic", "digest", "oauth"]'))


class Mentions(Cases):
    def test_what_looks_like_a_key_is_hidden(self):
        for name in ("secret_id", "secrets_prod", "password_env", "credentials_file"):
            self.assertLoses(
                ["unter2"],
                ({name: X}, {name: [X]}, {name: {"a": {"b": X}}}, {name: f"es {X}"}, [name, X], {"name": name, "value": X},
                 f"{name}: {X}", f'"{name}": {{"a": "{X}"}}'),
            )  # fmt: skip
        self.assertLoses([UUID], ({"secret_id": UUID}, f"secret_id: {UUID}", f'secret_id = "{UUID}"'))
        self.assertLoses([W], ({"secrets_prod": {"db": W}}, {"secrets_prod": W}))

    def test_the_rest_stays(self):
        self.assertKeeps(
            (
                {"password_env": "DB_PASSWORD", "secret_id": "prod/db", "password_required": True, "password_length": 12},
                {"passwordPolicy": {"min": 8, "text": "at least 8 characters"}, "credentials_id": UUID},
            )
        )


class LettersOnly(Cases):
    def test_between_quotes_in_a_configuration(self):
        names = ("pass", "pwd", "psw", "psk", "DB_PASS", "password")
        self.assertLoses(
            [W],
            [
                *(f"{name}{sign}{quote}{W}{quote}" for name in names for sign in (": ", "=", " = ") for quote in "\"'"),
                *(f'{{"{name}": "{W}", "n": 1}}' for name in names),
                *({name: W} for name in names),
                *(f'{before}WIFI_PASSWORD{gap}"{W}"' for before in ("#define ", "", "  ") for gap in (" ", "   ", "\t")),
                f'#define WIFI_PASS "{W}" // casa\n',
                json.dumps({"t": f'#define WIFI_PASSWORD "{W}"\n#define N 3'}),
                f'resource {{\n  password "{W}"\n}}',
                f"proxy_set_header Authorization 'Basic {W}';",
                f"db: {{user: 'ana', pass: '{W}'}}",
            ],
        )
        self.assertLoses(["zorro", "azul"], ("pass: 'zorro azul'", {"pass": "zorro azul"}, 'pwd = "zorro-azul"', {"psk": "zorro"}))
        self.assertLoses(["zorro"], ({"pass": "zorro."}, {"pass": "\u00a1zorro!"}, {"pass": "zorro, azul"}))

    def test_ordinary_words_stay(self):
        self.assertKeeps(
            ('auth: "basic"', "clave: 'timeout'", {"pass": "ok"}, 'click the password "field" now', "PWD='/tmp/work'",
             'pass: "DB_PASSWORD"', "pass: null", "pass: 'true'")
        )  # fmt: skip


class Sentences(Cases):
    def test_the_subject_of_a_commit_stays(self):
        self.assertKeeps(
            (
                "feat(password): add strength meter",
                "fix(auth/password)!: handle empty input",
                "BR-5 (docs)\nfix(contraseñas): cambia el texto",
            )
        )

    def test_what_looks_like_a_key_in_it_does_not(self):
        self.assertLoses(
            ["unter2"],
            (f"password: must be {X} at least for now", f"password: it is the same as in the box, {X}", f"feat(password): {X}",
             f"feat(password): use {X} here", f"password: {X} is the one for the box", f"la contraseña: no es la de casa sino {X}",
             "password: it is not stored in the database and it is never sent to the server, " * 2 + X),
        )  # fmt: skip

    def test_a_phrase_that_can_be_the_password_does_not(self):
        self.assertLoses(["horse"], ("password: correct horse battery staple", "password: the horse of battery"))
        self.assertLoses(["horse"], ("password: the horse, user: it is not", "password: a horse password: a cat password: the one"))
        self.assertLoses(["zorro"], ("PASSWORD=it is not the zorro", "password = it is not the zorro"))
        self.assertLoses(["zorro"], (f"password: {W} is the one for the box", f"Wifi (contraseña): {W}", f"API_KEY: {W} is the one of it"))


class OrdinaryData(Cases):
    def test_words_and_short_numbers_stay(self):
        self.assertKeeps(
            (
                ["clave", "valor"], ["token", "type"], ["pass", "fail"], [["clave", "valor"], ["timeout", "5"]],
                {"clave": "timeout"}, {"pass": 57, "fail": 0}, {"clave": "valor", "pin": "on"}, {"pass": 1204}, {"token": 3},
                {"name": "clave", "value": "timeout"},
                '["clave", "valor"]', '{"clave": "timeout"}', '{"pass": 57, "fail": 0}',
            )
        )  # fmt: skip

    def test_keys_do_not(self):
        names = ("password", "pass", "clave", "token", "pin", "psk", "secreto")
        self.assertLoses(["unter2"], [case for n in names for case in ([n, X], {n: X}, {n: [X]}, {n: {"a": X}}, {"name": n, "value": X})])
        self.assertLoses(["4821"], ("PIN: 4821", "clave: 4821", {"pin": 4821}, {"pin": "4821"}, ["pin", "4821"], {"clave": 4821}))
        self.assertLoses(["4821"], ({"pwd": 4821}, {"password": 4821}, ["password", 4821], {"token": 482100}, ["--pin", "4821"]))
        self.assertLoses([W], (["password", W], {"token": W}, {"token": {"access": W}}, ["--token", W], {"password": W}))


class WhatWasHiddenStaysHidden(Cases):
    """What an exception for ordinary text let out, each with the shape that showed it."""

    def test_a_hundred_digits_next_to_a_name(self):
        for text in ("password reset " + "1" * 128, "API_KEY\n" + "7" * 130, f"token: a {'5' * 100} b", "1" * 200 + " es la clave"):
            for value in (text, {"t": text}, json.dumps({"t": text}), ["-p", text]):
                with self.subTest(value):
                    self.assertIsNotNone(redact(value))

    def test_a_decoded_field_hides_all_but_a_short_number_or_a_word(self):
        for name in ("pass", "psk", "token", "clave", "pwd", "pin", "cookie"):
            for value in ("lobo-2024", "lobo_2024", "lobo@casa", "cafe1234", HEX[:12], HEX[:7], "lobo.gris", "gris/lobo", "zorro mar", "1.5"):
                self.assertLoses([value], ({name: value}, {"wifi": {name: value}}, {"name": name, "value": value}, [name, value]))

    def test_the_options_of_a_command_in_one_piece(self):
        for value in ("zorro", "zorro9", "zorro kpw"):
            self.assertLoses(
                ["zorro", "kpw"],
                (["mysql", f"-u root -p{value}"], ["ssh", "h", "mysql", f"-u root -p{value}"], ["redis-cli", f"-h host -a {value}"],
                 ["sshpass", f"-v -p {value} ssh"], ["curl", f"-s -u ana:{value}"]),
            )  # fmt: skip
        self.assertLoses(["zorro", "kpw"], (["mysql", "-v", "db \\\n -pzorro"], ["bash", "-lc", "mysql -u root -pzorro'kpw' db"]))

    def test_a_sentence_can_have_the_password(self):
        self.assertLoses(
            [W],
            (f"contraseña: es {W}, la de siempre", f"contraseña: la de casa es {W}", f"password: it is {W} for the box",
             f"password: must be {W} at least", {"pass": f"la de casa es {W}"}, f"pass: 'la de casa es {W}'"),
        )  # fmt: skip
        self.assertLoses(["cat"], ("passphrase: the cat is on the mat",))

    def test_a_name_in_brackets_that_is_not_a_commit(self):
        self.assertLoses(
            [W],
            (f"Wifi(contraseña): {W}", f"login(user, password): {W}", f"f(password)={W}", f"feat(password)={W}", f"feat(password): {W}",
             f"mira feat(password): {W}", f"def fix(password): {W}"),
        )  # fmt: skip

    def test_an_object_or_a_string_that_nothing_closes(self):
        self.assertLoses(
            [W],
            (json.dumps({"t": f'password = [\n "{W}",\n "gris"', "id": "casa"}), json.dumps({"t": f'password: {{\n "a": "{W}"', "id": "casa"}),
             f'"password": [{W}, gris', f'"password": {{ {W} gris', f'"password": [\n{W},\ngris', f'"secrets": [gris, {W}'),
        )  # fmt: skip
        string = (f'"private_key": {{\n "k": "tigre48lunes\n{W}\nmar {W} y gris', f'"password": {{"a": "gris }} mar\ny {W} azul',
                  f'"password": {{"a": """gris\n}}\nmar {W} azul', f"'password': {{\n 'a': 'gris\ny {W} azul")  # fmt: skip
        self.assertLoses([W], string)
        self.assertLoses([W], [json.dumps({"t": text, "id": "casa"}) for text in string])
        self.assertLoses([W], (f'"password_env": {{"a": "{W}"}}', f'"secret_id": ["{W}"]'))

    def test_what_follows_a_string_with_a_written_line_break_stays(self):
        for text, rest in (
            ('printf "password=%s\\n" "$x"; git push origin main; echo listo', '" "$x"; git push origin main; echo listo'),
            ("printf 'password=%s\\n' \"$x\"; git push", "' \"$x\"; git push"),
            ('echo -e "DB_PASSWORD=x1y2z3\\nHOST=casa\\nPORT=80" > .env && make up', '" > .env && make up'),
        ):
            with self.subTest(text):
                self.assertTrue(redact_text(text).endswith(rest), redact_text(text))
                self.assertEqual(redact({"command": text})["command"], redact_text(text))
                self.assertTrue(json.loads(redact_text(json.dumps({"command": text})))["command"].endswith(rest))

    def test_what_goes_on_after_a_call(self):
        self.assertLoses(["unter2"], (f"API_KEY=$(cat x) {X}", f"secret: foo(x) {X}", f"API_KEY = foo(bar, {X}", f"API_KEY: !secret {X}"))
        self.assertLoses([W], (f'API_KEY=$(cat x) "{W}"', f"API_KEY=$(cat x) password={W}"))
        self.assertLoses(["gris77"], ("API_KEY = os.getenv('X', 'lobo\"gris77')",))

    def test_a_group_with_a_space_after_it_opens(self):
        self.assertLoses(
            ["unter2", "x9y8z7w"],
            (f"API_KEYS=( {X} x9y8z7w )", f"passwords: [ {X}, x9y8z7w ]", f"password = ( {X} )", f"password = $( {X} )"),
        )  # fmt: skip

    def test_a_group_with_something_after_it_closes(self):
        for text in (
            f'password = {{ "prod": "{W}", "dev": "{X}" }}[env]',
            f'API_KEYS = [\n    "{W}",\n    "{X}",\n].map(x => x)',
            f'{{ password: [ "{W}" ] }}',
            f'passwords = ["{X}",\n "{W}"][i]',
        ):
            self.assertLoses([W, "unter2"], (text, json.dumps({"t": text}), json.dumps({"t": json.dumps({"t": text})})))

    def test_an_exclamation_mark_in_code_is_not_a_tag(self):
        for text in ('if (!secret || !x) return "queda"', "API_KEY=!a1; cd queda && make"):
            with self.subTest(text):
                self.assertIn("queda", redact_text(text))
        self.assertLoses(["unter2"], (f"API_KEY: !secret {X}", f"API_KEY: !vault {X}", f"API_KEY=!{X}"))

    def test_all_that_may_be_read_now_and_was_hidden_before(self):
        """The whole list, one example of each kind, compared with the filter of 1fdc727: a kind that is not here is a leak."""
        accepted = {
            "the subject of a commit, of several words, at the beginning of its line": f"feat(password): usa {W} aquí",
            "a field with an ordinary name and a number too short to be a key": {"pass": 57, "token": 48213, "clave": "482"},
            "a field with an ordinary name and one word that is too short to be a key": {"pass": "ok", "token": "type"},  # gw-allow-secret
            "a word alone, whatever its length, in a field that also means the key of a pair": {"clave": W, "pin": "on"},
            "a list of two words, which can be just two words": ["token", W],
        }
        self.assertKeeps(accepted.values())
        # What follows an object that nothing closes, when it does not look like JSON.
        self.assertIn(f"Mira {W} aquí", redact_text(f'"password": {{\n  "a": "{X}",\nMira {W} aquí'))
        # What a script says after a password, which ends in a space.
        self.assertEqual(redact(["bash", "-lc", f"mysql -u root -p{X} {W}"])[2], f"mysql -u root -p[redacted:password] {W}")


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
        pieces += ['"password": {\n', '"password": {\nx\n', '"token": {\nx\n', "'password': {'", "'password': {\"\n", "API_KEY=a( "]
        pieces += ["password=a(", "password=a(b).", "password=a.b", "password=any,", "API_KEY=x\\n", "\\\\n", "('", '(\\"', "password='\\n"]
        pieces += ["API_KEY=$(a) ", "API_KEY=a(b) c'", "API_KEY=!a ", "password=[\n", "password=[ ", '"password": {"a": "\n', "'password': {" + "'" * 3]
        pieces += ['"password": {"a": "x\n"', '"a\\npassword=b', "feat(password): ", '"password": [\n1', "password: it is a "]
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

    def test_no_rule_copies_the_rest_of_the_text_for_each_name(self):
        class Counted(str):
            copied = 0

            def __getitem__(self, place):
                piece = str.__getitem__(self, place)
                Counted.copied += len(piece)
                return piece

        pieces = ("password='[redacted:password]'+", "password='x'+", "password='x' + y ")  # gw-allow-secret
        pieces += ("token: a1 ", 'auth=("a", "b") ')
        for piece in (*pieces, '"password_env": {"a": 1}, ', "API_KEY=a() ", "password: it is not a b "):
            with self.subTest(piece):
                text = piece * 4000
                Counted.copied = 0
                gvbr.redact._Finder(text, Counted(gvbr.redact._view(text)), gvbr.redact._Strings(text)).find()
                self.assertLess(Counted.copied, 4000 * 3000)


if __name__ == "__main__":
    unittest.main()
