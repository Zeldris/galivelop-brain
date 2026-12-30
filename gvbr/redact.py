"""The secret filter: hides keys and passwords before a text leaves the registry (docs/ddd.md §7, I-6).

It hides three kinds of thing: tokens with a known shape, values named as a secret (`DB_PASSWORD=…`, a JSON field) and
passwords told in a sentence. A random string with nothing around that names it as a secret is not recognised. When in
doubt it hides: the original is still in the registry.
"""

import re

_MARK = re.compile(r"\[redacted:[\w-]+\]")

# A token starts where a word starts; in raw JSON that can be right after an escape such as \n.
_START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))"

_FORMATS = [
    (label, re.compile(pattern, re.DOTALL))
    for label, pattern in (
        (
            "private-key",
            r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----.*?"
            r"(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\Z)",
        ),
        ("age", _START + r"AGE-SECRET-KEY-1[0-9A-Z]{50,}"),
        ("github", _START + r"(?:gh[a-z]_[A-Za-z0-9]{30,}|github_pat_\w{30,})"),
        ("gitlab", _START + r"gl[a-z]{2,6}-[\w-]{20,}"),
        ("aws", _START + r"(?:AKIA|ASIA)[A-Z0-9]{16}"),
        ("google", _START + r"(?:AIza[\w-]{35}|ya29\.[\w-]{20,}|GOCSPX-[\w-]{20,})"),
        ("slack", _START + r"xox[a-z]-[\w-]{10,}"),
        ("webhook", r"(?<=hooks\.slack\.com/services/)[\w/]{20,}"),
        ("webhook", r"(?<=/api/webhooks/)\d{5,25}/[\w-]{20,}"),
        ("stripe", _START + r"(?:(?:sk|rk)_(?:live|test)_|whsec_)[A-Za-z0-9]{16,}"),
        ("npm", _START + r"npm_[A-Za-z0-9]{30,}"),
        ("pypi", _START + r"pypi-[\w-]{32,}"),
        ("hugging-face", _START + r"hf_[A-Za-z0-9]{30,}"),
        ("digitalocean", _START + r"do[opr]_v1_[a-f0-9]{40,}"),
        ("sendgrid", _START + r"SG\.[\w-]{16,}\.[\w-]{16,}"),
        ("telegram", _START + r"\d{8,10}:AA[\w-]{33,}"),
        ("jwt", r"(?:(?<![\w-])|(?<=\\[nrt]))eyJ[\w-]{5,}\.eyJ[\w-]{5,}(?:\.[\w-]*)?"),
    )
]
# `sk-` also starts ordinary names ("sk-loading-…"), so it needs a digit too.
_SK = re.compile(_START + r"sk-[\w-]{20,}")

_URL_CREDENTIALS = re.compile(r"""(?<=://)[^\s/"'<>]+(?=@)""")
# `curl -u user:password` (not `docker run -u 1000:1000`) and `sshpass -p password`.
_USER_OPTION = re.compile(r"""((?<![\w-])(?:-u|--user)[ =]+["']?(?!\d+:\d+\b)[^\s:"']+:|\bsshpass +-p *["']?)[^\s"']+""")
_XML = re.compile(r"(<([\w:.-]{1,60})>)([^<>\n]+)(?=</)")
_BEARER = re.compile(r"\b(Bearer|Basic)( +)(?=[\w.~+/-]*\d)[\w.~+/-]{8,}=*", re.IGNORECASE)
# Headers whose whole value is the secret, spaces included.
_HEADER = re.compile(
    r"""(?<![\w-])((?:proxy-)?authorization|(?:set-)?cookie)(\\*["']?[ \t]*[:=][ \t]*\\*["']?)[^\s"'\\][^\n"'\\]*""",
    re.IGNORECASE,
)

# Words that make a name secret wherever they are in it, and words that do it only at its end ("max_token_count" is not).
_ANYWHERE = {"password", "passwd", "passphrase", "contraseña", "contrasena", "secret", "authorization"}
_AT_END = {"token", "pwd", "pass", "pin", "clave", "credential", "credentials", "secrets", "cookie", "apikey", "passwords"}
_KEY_KINDS = {"api", "access", "private", "secret", "encryption", "signing", "auth", "master", "account"}
# Words with an ordinary meaning in a sentence: they need a value with a digit.
_ORDINARY = {"clave", "pin", "pass"}

_WORD = r"[\w\u0303]"
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NAMED = re.compile(
    rf"""(?:\\([nrt])|(?<![\w\u0303-]))((?:{_WORD}|-)++)(?:\\*["'`*]*+[ \t]*+(?::=|=>|[:=])[ \t]*+[(\[]*+|(?<=[\w])([ ]++)(?=[^\s-]))"""
)
_PLAIN_VALUE = re.compile(r"""(?:[^\s"'`,;]|[,;](?![\s"'`]|\Z))+""")
_QUOTED_VALUE = re.compile(r"""(\\*)(["'`])""")
_TOLD_WORD = r"(contrase(?:ñ|n\u0303|n)a|password|passphrase|clave|token|pin|secreto|api key)\b"
_TOLD = re.compile(
    r"(?:(?<=\\[nrt])|\b)" + _TOLD_WORD + r"""(?:[^\n.:=]{0,40}?\s(?:es|is|era|was)\s*:?\s+|[ \t]*[:=]\s*)"""
    r"""["'`«“]?([^\s"'`»”]+)""",
    re.IGNORECASE,
)
# "password hunter2", a table cell, "hunter2 como contraseña": with nothing else to go by, the value needs a letter and a
# digit.
_MIXED = r"""(?=[^\s"'`|]{0,80}\d)(?=[^\s"'`|]{0,80}[^\W\d_])[^\s"'`|]{4,}"""
_BESIDE = re.compile(
    r"\b(contrase(?:ñ|n\u0303|n)a|password|passphrase|token|pin|api key)((?:[ \t]*\|)?[ \t]+[\"'`]?)" + _MIXED, re.IGNORECASE
)
_USED_AS = re.compile(
    r"""(?<![^\s"'`|])""" + _MIXED + r"""(["'`]?\s(?:como|de|as|for)\s(?:(?:la|mi|the|my|a)\s)?)(?=(?:contrase|password|passphrase|token|api key))""",
    re.IGNORECASE,
)


def _name_words(name: str) -> list[str]:
    spaced = _CAMEL.sub(" ", name.replace("n\u0303", "ñ"))
    return [w for w in re.split(r"[\W\d_]+", spaced.lower()) if w]


def _secret_name(name: str) -> str | None:
    """The word that makes this name the name of a secret, or None."""
    words = _name_words(name)
    for word in words:
        if word in _ANYWHERE:
            return word
        # Written together: PGPASSWORD.
        if word.endswith(("password", "passwd", "passphrase")):
            return "password"
    if words and words[-1] in _AT_END:
        return words[-1]
    if words and words[-1].endswith("pass"):
        return "pass"
    for kind, key in zip(words, words[1:]):
        if key == "key" and kind in _KEY_KINDS:
            return "key"
    return None


def _mark(name: str) -> str:
    """The mark that replaces a secret; it says which one it was unless the name itself carries a secret."""
    label = re.sub(r"[^\w-]+", "-", name).strip("-")
    if not label or len(label) > 40 or _hide_formats(label) != label:
        label = "secret"
    return f"[redacted:{label}]"


def _worth_hiding(word: str, value: str) -> bool:
    if not value or value.lower() in {"none", "null", "true", "false", "undefined"} or _MARK.fullmatch(value):
        return False
    if word in _ANYWHERE:
        return True
    if word == "pass" and len(value) < 4:  # a count of tests
        return False
    return any(c.isdigit() for c in value) or (word not in _ORDINARY and len(value) >= 8)


def _hide_formats(text: str) -> str:
    for label, pattern in _FORMATS:
        text = pattern.sub(f"[redacted:{label}]", text)
    return _SK.sub(lambda m: "[redacted:api-key]" if re.search(r"\d", m[0]) else m[0], text)


def _value_span(text: str, at: int) -> tuple[int, int]:
    """Start and end of the value that begins at `at`: up to its closing quote, or to the next space."""
    opening = _QUOTED_VALUE.match(text, at)
    if not opening:
        plain = _PLAIN_VALUE.match(text, at)
        return (at, plain.end()) if plain else (at, at)
    start = opening.end()
    # The closing quote carries as many backslashes as the opening one; one more means it is part of the value.
    closing = re.compile(r"(?<!\\)" + re.escape(opening[0]) + r"|\n|\Z").search(text, start)
    return start, closing.start()


def _hide_named(text: str) -> str:
    out, done = [], 0
    for match in _NAMED.finditer(text):
        escape, name, gap = match[1] or "", match[2], match[3]
        # Separated by a space only, it is a value just for an option: `--password x`.
        if match.start() < done or (gap and not name.startswith("--")):
            continue
        # In raw JSON `\token` can be a tab and "oken", or a backslash and "token".
        word = _secret_name(name) or _secret_name(escape + name)
        if not word:
            continue
        start, end = _value_span(text, match.end())
        if _worth_hiding(word, text[start:end]):
            out += [text[done:start], _mark(name.strip("-"))]
            done = end
    return "".join([*out, text[done:]])


def _hide_xml(match: re.Match) -> str:
    word = _secret_name(match[2])
    return match[1] + _mark(match[2]) if word and _worth_hiding(word, match[3]) else match[0]


def _hide_told(match: re.Match) -> str:
    word = _name_words(match[1])[-1]
    value = match[2].rstrip(",.;:)!?")
    # "The token is needed": only a password is taken for one without a digit in it.
    if not _worth_hiding(word, value) or (word not in _ANYWHERE and not re.search(r"\d", value)):
        return match[0]
    start = match.start(2) - match.start()
    return match[0][:start] + _mark(word) + match[0][start + len(value) :]


def redact_text(text: str) -> str:
    """The text with each secret replaced by `[redacted:<what it was>]`."""
    text = _hide_formats(text)
    text = _URL_CREDENTIALS.sub(lambda m: m[0] if m[0] == "git" else "[redacted:url-credentials]", text)
    text = _USER_OPTION.sub(r"\1[redacted:password]", text)
    text = _XML.sub(_hide_xml, text)
    text = _HEADER.sub(lambda m: m[1] + m[2] + _mark(m[1].lower()), text)
    text = _BEARER.sub(r"\1\2[redacted:bearer]", text)
    text = _hide_named(text)
    text = _TOLD.sub(_hide_told, text)
    text = _BESIDE.sub(lambda m: m[0] if "[redacted:" in m[0] else m[1] + m[2] + "[redacted:password]", text)
    return _USED_AS.sub(lambda m: m[0] if "[redacted:" in m[0] else "[redacted:password]" + m[1], text)


def _hide_all(value, mark: str):
    if isinstance(value, dict):
        return {redact_text(k): _hide_all(v, mark) for k, v in value.items()}
    if isinstance(value, list):
        return [_hide_all(v, mark) for v in value]
    return value if value is None or isinstance(value, bool) or value == "" else mark


def redact(value):
    """A copy of a JSON value without secrets; a field with a secret's name loses everything under it."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact(v) for v in value]
    if not isinstance(value, dict):
        return value
    clean = {redact_text(k): _hide_all(v, _mark(k)) if _secret_name(k) else redact(v) for k, v in value.items()}
    # {"name": "API_KEY", "value": "…"}
    for field in ("name", "key", "variable"):
        name = value.get(field)
        if isinstance(name, str) and "value" in value and _secret_name(name):
            clean["value"] = _hide_all(value["value"], _mark(name))
    return clean
