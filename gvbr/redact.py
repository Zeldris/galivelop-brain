"""The secret filter: hides keys and passwords before a text leaves the registry (docs/ddd.md §7, I-6).

It works in three steps:

1. `_view` makes a copy of the text, of the same length, where what only decorates or encodes it (colours, escapes, `%3D`,
   typographic quotes) is blanked, so that one rule reads `password: x`, `\"password\": \"x\"` and `password%3Dx`.
2. Each rule looks at that copy and returns spans to hide: tokens with a known shape, addresses, command options, tables, and
   the values around a name. A name that is clearly a secret's (`DB_PASSWORD`) hides its value and whatever looks like a key
   near it; an ordinary word (token, key, "clave") hides only its own value, and only when that looks like a key.
3. The spans are cut out of the original.

A random string with nothing around that names it as a secret is not recognised. When in doubt it hides: the original is
still in the registry.
"""

import re
from functools import lru_cache

_MARK = re.compile(r"\[redacted:[\w-]+\]")

# In the view: a blanked character, one blanked inside a word, and a character of a mark that is already there.
_BLANK, _JOIN, _HIDDEN = "\0", "\ue001", "\ue000"
_SAME = str.maketrans(
    "«»“”„：＝→⇒–—│\u00a0\u202f\u200b\u200c\u200d\u2060\ufeff\rİ", '""""":===--|  ' + _BLANK * 6 + "I"
)
_DECORATION = re.compile(
    r"""(?P<mark>\[redacted:[\w-]+\])|(?:\x1b|(?<!\\)\\++(?:u001b|x1b|033|e))\[[\d;?]*[A-Za-z]|(?<!\\)\\++u0(?P<hex>[0-3][\da-fA-F]{2})"""
    # In raw JSON `\token` could be a tab and "oken": it is a backslash and "token".
    r"""|(?<!\\)\\++(?P<escaped>[nr"'`]|t(?!oken))|%(?P<percent>2[267]|3[aAdD])|&(?:quot|\#3[49]|\#58|\#61);"""
    r"""|[«»“”„：＝→⇒–—│\u00a0\u202f\u200b\u200c\u200d\u2060\ufeffİ]|\r(?=\n)"""
)
_ENTITIES = {"&quot;": '"', "&#34;": '"', "&#39;": "'", "&#58;": ":", "&#61;": "="}

_START = r"(?<![A-Za-z0-9])"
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
        ("jwt", r"(?<![\w-])eyJ[\w-]{5,}\.eyJ[\w-]{5,}(?:\.[\w-]*)?"),
    )
]
# `sk-` also starts ordinary names ("sk-loading-…"), so it needs a digit too.
_SK = re.compile(_START + r"sk-(?=[A-Za-z_-]*\d)[\w-]{20,}")
_BEARER = re.compile(r"\b(?:Bearer|Basic) {1,9}((?=[A-Za-z_.~+/-]*\d)[\w.~+/-]{8,}=*)", re.IGNORECASE)
# Up to the last "@", since a password can have "/" or "@" in it; `host:8080/` is not a password.
_ADDRESS = re.compile(
    r"""://((?!git@)(?:[^\s/"'<>@:\ue000]{0,100}:(?!\d+/)[^\s"'<>\ue000]{1,200}|[^\s/"'<>\ue000]{1,200}))@(?=[\w\[])"""
)

# --- Names ---

_NAME_CHARS = "_-\u0303" + _JOIN
_NAME = re.compile(r"[\w\u0303\ue001-]*+")
_NAME_LIMIT = 80
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
# Where a name may be; each hit is then read whole and classified. It runs on a lower-case text.
_HINT = re.compile(
    r"contrase|passw|passphrase|frase de paso|secret|credential|credencial|authorization|cookie|token|clave|pass|key|auth"
    r"|pin(?![a-z])|psk|psw|pwd|pw(?![a-z])"
)

_PASSWORD = {"password", "passwords", "passwd", "passphrase", "passphrases", "contraseña", "contraseñas"}
_PASSWORD |= {"contrasena", "contrasenas", "contrasenya"}
_ORDINARY = {"token", "tokens", "clave", "claves", "pin", "pass", "key", "auth", "pw", "psw", "psk", "pwd", "cookie", "secreto"}
_KEY_KINDS = {"api", "access", "private", "secret", "encryption", "signing", "auth", "master", "account", "role", "deploy"}
# Short words that are a secret's name only with another one before: DB_PASS, GITHUB_TOKEN.
_SHORT = {"token", "pw", "psw", "psk", "pwd", "pass"}
# "max_token", "eos_token", "test_pass": a count, a mark or a result, not a secret.
_COUNTED = {"max", "min", "input", "output", "total", "num", "per", "each", "every", "prompt", "completion", "cached", "single"}
_COUNTED |= {"eos", "bos", "pad", "unk", "sep", "mask", "cls", "stop", "special", "test", "tests", "first", "last", "second"}
# `password_length`, `token_type`: something about the secret, not the secret.
_ABOUT = {"length", "len", "count", "limit", "usage", "budget", "type", "types", "file", "path", "policy", "field", "stdin"}
_ABOUT |= {"name", "names", "url", "id", "ids", "required", "reset", "prompt", "manager", "expiry", "expires", "env"}
_VERSION = {"old", "new", "prod", "dev", "test", "staging", "backup", "value", "raw", "main", "live", "base", "b"}


@lru_cache(maxsize=4096)
def _name_words(name: str) -> list[str]:
    spaced = _CAMEL.sub(" ", name.replace(_JOIN, "").replace("n\u0303", "ñ").replace("N\u0303", "Ñ"))
    return [w for w in re.split(r"[\W\d_]+", spaced.lower()) if w]


@lru_cache(maxsize=4096)
def _kind(name: str) -> str | None:
    """What this name stands for: a "password", another "secret", a "header" that is a secret whole, only a "mention" of a
    secret, an "ordinary" word that may name one, or None."""
    words = _name_words(name)
    if not words:
        return None
    if words[-1] in ("authorization", "cookie") and (len(words) == 1 or words[0] in ("proxy", "set")):
        return "header"
    clear = "mention" if any(w in _ABOUT for w in words[1:]) else "secret"
    for word in words:
        # Written together too: PGPASSWORD.
        if word in _PASSWORD or word.endswith(("password", "passwd", "passphrase")):
            return "password" if clear == "secret" else clear
        if word.endswith("secret"):
            return clear
        if word in ("secrets", "credential", "credentials", "credencial", "credenciales"):
            return "mention"
    if re.search(r"\d[A-Za-z]", name):  # a random string that ends in "PW"
        return None
    for i, word in enumerate(words):
        before, after = words[:i], words[i + 1 :]
        if word in ("apikey", "apikeys", "authkey") or (word in ("key", "keys") and before and before[-1] in _KEY_KINDS):
            return clear
        if word in _SHORT and before and (not after or after[0] in _VERSION):
            return None if before[-1] in _COUNTED else "secret"
    last = words[-1]
    if last in _ORDINARY:
        return "ordinary"
    return "secret" if last.endswith("pass") and last not in ("bypass", "compass", "trespass", "encompass") else None


# --- Values ---

_QUOTE = re.compile(r"""\0*(\"\"\"|\'\'\'|["'`])""")
# After its closing quote a value can go on: 'ab'\''cd', ""ab"".
_GOES_ON = re.compile(r"""(?:[\w$]|\\?['"]+[\w$\\])[^\s,;)\]}<]{0,1000}""")
# A quote, a comma or a semicolon can be in the middle of a value, not at its end.
_WORD = re.compile(r"""(?:[^\s"'`,;\ue000]++|[,;"'`](?![\s"'`,;:)\]}\0]|\Z))+""")
# Where a password without quotes ends before its line does: another field, an option, a shell operator, the quote around it
# all, a new sentence.
_PASSWORD_END = re.compile(
    r"""[\n\ue000]|["'`][ \t]*(?:[,}\])]|(?=\n|\Z))"""
    r"""|[ \t,;&][ \t]{0,20}[{"'\0]{0,9}[\w.-]{1,40}[\0"']{0,9}(?:=|:(?=[\s"'\0{\[]|\Z))"""
    r"""|[,}][\0"']{0,9}[\w-]{1,40}[\0"']{0,9}:|[ \t]--?[A-Za-z]|[ \t][|&;]{1,2}[ \t]|</|[.;)][ \t]+[A-ZÁÉÍÓÚÑ¿¡]"""
)
_MANY_WORDS = 12  # a line longer than this is prose, not a passphrase
_EMPTY = {"none", "null", "nil", "true", "false", "undefined", "str", "string", "bytes", "bool", "int", "any", "text"}
_REFERENCE = re.compile(r"[A-Za-z_$][A-Za-z_]*(?:\??\.[A-Za-z_]+)+")
_CALL = re.compile(
    r"""[A-Za-z_$][\w.$]{0,80}(?:\[\0*["'][^\]\n]{0,200}\]|\((?:[^\d"'\n()]{0,200}\)|\0*["']|[^\n"']{1,80}["']))"""
)
_OPENS_LIST = re.compile(r"""[\[({]{1,9}\0*["'`]""")
_LITERAL = re.compile(r"""\0*(["'`])([^"'`\n\ue000]+)\1([\0 \t]*:)?""")
_BRACKET = re.compile(r"""(["'`])[^"'`\n]*\1|[\[({]|[\])}]""")
_JSON_SIGN = re.compile(r"""["'\[\]{}]""")
_VARIABLE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*|--?[\w-]+")

# What looks like a key: without spaces, letters mixed with digits (or a symbol inside), and not one of the ordinary things
# that also look so.
_TOKEN = re.compile(r"""[^\s"'`|<>\0\ue000]{4,}""")
_EDGES = ".,;:!?()[]{}*_¿¡…\\"
_ORDINARY_SHAPE = re.compile(
    r"""
    [~./@\#].* | .*://.* | .*\]\(.* | .*/ | (?:[A-Za-z_.-]+/)+[\w.*-]+ | (?:[\w.@~+*-]*/){2,}[\w.@~+*-]*   # paths, addresses
    | [\w./@+-]*\.(?i:py|jsx?|tsx?|mjs|md|jsonl?|sh|txt|toml|ya?ml|html?|css|png|jpe?g|gif|svg|webp|pdf|db|sqlite|log|lock|sql
        |xml|csv|cfg|ini|env|zip|gz|tar|com|org|net|io|dev|es)(?:[:\#/][\w:.,/-]*)?                  # files and sites
    | [\da-f]{7,12} | [\da-f]{40} | [\da-f]{64} | [\da-f]{8}-[\da-f]{4}-[\da-f-]{20,}                # commits, digests, UUID
    | v?\d+(?:[.,:x×-]\d+)+[\w.:,+-]*                                                                # versions, dates, times
    | [~≈+-]?\d[\d.,]*(?:ms|s|seg|min|h|d|[kKmMgG]?i?[bB]|[kKmM]|px|x|%|€|\$|tok\w*|st|nd|rd|th|em|rem|fps|dpi)(?:/\w+)?
    | [A-Z]{1,6}-?\d+(?:[.,/-][\dA-Z]+)* | [A-Za-z]\d{1,4}                                           # BR-5, F12
    | \$?\{?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\}? | (?:[A-Za-z]+|\d+)(?:[_-](?:[A-Za-z]+|\d+))+           # API_KEY_2, step-2
    | (?i:claude|gpt|gemini|llama|qwen|gemma|mistral|opus|sonnet|haiku|python|sha|utf|base|oauth|md|http|ipv|es|win)[-\d]
        [\w.:-]*                                                                                     # models, sha256
    | [A-Za-z_][\w.]*[(\[].* | [\w.]+@[\w.-]+                                                        # calls, mail
    """,
    re.VERBOSE,
)
_SYMBOL_INSIDE = re.compile(r"[^\W_][!#$%^&+][^\W_]")
_EXTENSION = re.compile(r"(?:\.[A-Za-z]{1,10}+(?::\d+)*+(?!\w))?")
_LONG = 200  # enough of a word to judge it; it is then hidden whole
_FIELD = re.compile(r"[\w.-]+=+(?=[^=])")

# --- What joins a name with its value ---

_IS = r"(?:es|is|era|was|será|sería|son)"
_SEPARATOR = re.compile(
    r"""[\0"'`*_\])}>]*+(?:</\w{1,10}>)?(?:\.value\b|\[\d+\])?(?:[ ]?\([^()\n]{0,40}\))?[ \t\0]*+"""
    r"""(?P<sign>\??:[ ]{0,3}&?(?:str|[sS]tring|bytes|[aA]ny|SecretStr|Optional\[\w+\])(?:[ ]\|[ ][A-Za-z]+)?[ ]{0,3}=(?!=)"""
    r"""|(?P<compared>[!=]==?)|(?:\|\||\?\?)=?|:-|\?[:=]|:=|=>|->|[:=]|or\b(?=[ ][\0"'])|-(?=[ ]))"""
    # Closing emphasis or tags after the sign, and the prefix of a literal.
    r"""(?:[ \t\0]|[*_]{1,3}(?=[ \t\0])|</?\w{1,10}>)*+(?:(?:[bBfFrRuU]{1,2}|\$|[A-Za-z:]{1,20}\()(?=\0*["']))?"""
)
# `config.set("password", "x")`, `["--password", "x"]`
_ARGUMENT = re.compile(r"""\0*["'][ ]?,[ ]?(?=\0*["'])""")
# `- name: DB_PASSWORD\n  value: x`, `key="Password" value="x"`
_PAIR = re.compile(
    r"""[\0"']*+[ \t]*+,?[ \t\0]*+\n?(?:["'][^{}\n]{0,120}?,)?[ \t\0"']*+(?:value|val)[\0"']*[ ]?[:=][ \t]*""",
    re.IGNORECASE,
)
_TAG_BEFORE = re.compile(r"</?(?:[\w.-]{1,40}:)?\Z")
_TAG_VALUE = re.compile(r"[^<>\n]{0,200}>(?:<!\[CDATA\[)?([^<>]{1,2000})(?:\]\]>)?</")
_SETS_BEFORE = re.compile(r"\b(?:setx|set(?: -\w+)?|ENV|env|configure set|config set) +\Z")
_USER_AND = re.compile(r"\b(?:user|usuario|username|login) ?/ ?\Z", re.IGNORECASE)
# "la contraseña del wifi es", "la clave del router:"
_TOLD = re.compile(
    r"""(?:'s)?[\0"'`*_]*+(?:[ \t][^\n.:=|"'`]{0,40}?)??(?:[ \t]"""
    + _IS
    + r"""(?:[ ]?:)?[ \t\0]{1,20}|(?P<sign>[:=])[ \t\0]{0,20})""",
    re.IGNORECASE,
)
_BESIDE = re.compile(r"""[\0"'`*_]*+[ \t]{0,9}\|?[ \t"'`*\0]{1,9}""")
_CONNECTS = re.compile(
    r"""["'`*_\0]*[ ](?:como|de|as|for|"""
    + _IS
    + r""")[ ](?:(?:la|el|mi|tu|su|the|my|your|a|una?)[ ])?(?:nuev[ao][ ]|new[ ])?["'`*\0]*\Z""",
    re.IGNORECASE,
)
# "the password is required"
_SAID_OF_IT = re.compile(
    r"(?:the|an?|el|la|los|las|una?|not?|now|ahora|que|muy|too|very|also|so|in|on|en|of|de|del|to|por|para|from|only|solo|sólo"
    r"|como|as|if|si|ok|lo|al?|corta|larga|short|long|weak|strong|débil|segura|igual|same|distinta|nueva|new|here|there|aquí"
    r"|\w+(?:ed|ada|ido|ida|ad[oa]s|id[oa]s|ing|ble|bles|oria|orio|ory|ional)|wrong|correcta?|incorrecta?|v[aá]lida?|inv[aá]lida?"
    r"|empty|vac[ií]a|missing|sent|kept|privada|secreta?|private|p[uú]blica?|plain|safe|unsafe)[.,;:)!?]*",
    re.IGNORECASE,
)
_PHRASE = re.compile(r"[^\n.,;:\"'`\0\ue000]*")
_LINE_REST = re.compile(r"""[ \t\0"'`*_:=>)\]}-]*+(?:""" + _IS + r"""[ ]?:?)?[ \t\0]*+(?=\n|\Z)""")
_SIGNED = re.compile(r"[:=]|\s" + _IS + r"[\s\0]*\Z")
_BLOCK = re.compile(r"[|>][+-]?\d?[ \t\0]*\n")
_NEXT_LINE = re.compile(r"[\s\0]{0,200}+(?:```\w*[\s\0]{0,20}+)?(?:[-*+>] )?([^\n]{1,200})")
_TABLE_RULE = re.compile(r"\n[ \0]*+(?=[^\n]{0,200}--)[|+: \t─┼├┤-]*+\0*(?=\n|\Z)")

# --- Commands with a password in a one-letter option ---

_COMMAND = re.compile(
    r"""\b(?:(mysql\w*|mariadb[\w-]*|7z)|(docker|podman|nerdctl|helm|oras)|(sshpass)|(redis-cli)|(curl)|(zip|unzip))(?=[\s\0"'])"""
)
_ARGUMENTS = re.compile(r"[^\n;&|]{0,400}")
_AHEAD = r"""(?<=[\s\0"',])"""
_GAP = r"""(?=[ =\0"',])"""
_OPTIONS = (
    re.compile(_AHEAD + r"-p(?=[^\s,])"),
    re.compile(r"\blogin\b.{0,300}?" + _AHEAD + "-p" + _GAP),
    re.compile(_AHEAD + "-p"),
    re.compile(_AHEAD + "-a" + _GAP),
    re.compile(_AHEAD + r"""-u[^\s:"',=-][^\s:"']{0,64}:"""),
    re.compile(_AHEAD + "-P" + _GAP),
)
# `curl -u user:password`, not `docker run -u 1000:1000`.
_USER = re.compile(r"""(?<![\w-])(?:-u|--user)[ =\0"',]{1,8}+(?!\d+:\d+\b)[^\s:"'\ue000]{1,64}:(?=[^\s"'])""")
_TO_ARGUMENT = re.compile(r"""(?:[ =\0]|["'][ ]?,)*+""")
_OPENED = re.compile(r"""["'][^\s"']{0,100}\Z""")
_UNQUOTED = re.compile(r"""[^\s"']*""")
_HEADER_END = re.compile(r"""["'][ ]?(?:[,}\]][\0 ]*(?:["'{}\]]|\Z)|(?=[ ](?:https?:|--?\w)))""")


def _view(text: str) -> str:
    """The text with its decoration blanked and its encoded signs in clear; every character keeps its place."""

    def plain(match: re.Match) -> str:
        found, size = match[0], len(match[0])
        if match["mark"]:
            return _HIDDEN * size
        if size == 1:
            return found.translate(_SAME)
        if match["escaped"]:
            return _BLANK * (size - 1) + {"n": "\n", "r": "\n", "t": "\t"}.get(match["escaped"], match["escaped"])
        if match["hex"] or match["percent"]:
            sign = chr(int(match["hex"] or match["percent"], 16)).translate(_SAME)
            if sign.isalpha() or sign == "\u0303":
                return _JOIN * (size - 1) + sign
            return _BLANK * (size - 1) + (sign if sign.isprintable() or sign in "\n\t" else _BLANK)
        return _BLANK * (size - 1) + _ENTITIES.get(found, _BLANK)

    return _DECORATION.sub(plain, text)


def _looks_like_key(value: str) -> bool:
    value = value.strip(_EDGES)
    if len(value) < 4:
        return False
    mixed = re.search(r"\d", value) and re.search(r"[^\W\d_]", value)
    return bool(mixed or _SYMBOL_INSIDE.search(value)) and not _ORDINARY_SHAPE.fullmatch(value[:1000])


def _worth_hiding(name: str, value: str, quoted: bool = False) -> bool:
    """Whether the value of an ordinary word is a secret."""
    word = _name_words(name)[-1]
    if value.isdigit():
        return len(value) >= {"pin": 4, "clave": 4, "token": 6}.get(word, 100)
    # Base64 ends in "=" and can have "/" in it.
    if _looks_like_key(value) or re.fullmatch(r"[\w+/-]{12,}={1,2}", value):
        return True
    return quoted and word in ("token", "cookie", "psk", "pwd", "pw") and re.fullmatch(r"[^\W\d_]{8,}", value) is not None


@lru_cache(maxsize=1024)
def _label(name: str) -> str:
    """What the mark says: which secret it was, unless the name itself carries a secret."""
    label = re.sub(r"[^\w-]+", "-", name.replace(_JOIN, "").replace("n\u0303", "ñ")).strip("-_")
    if not label or len(label) > 40 or _SK.search(label) or any(p.search(label) for _, p in _FORMATS):
        return "secret"
    return label


class _Finder:
    """The spans (start, end, label) of the secrets in one text."""

    def __init__(self, text: str):
        self.text = text
        self.view = _view(text)
        self.spans: list[tuple[int, int, str]] = []
        self.line = (0, -1)
        self.table_end = self.group_end = self.seen = 0

    def find(self) -> list[tuple[int, int, str]]:
        view = self.view
        for label, pattern in _FORMATS:
            self.spans += [(*m.span(), label) for m in pattern.finditer(view)]
        self.spans += [(*m.span(), "api-key") for m in _SK.finditer(view)]
        self.spans += [(*m.span(1), "bearer") for m in _BEARER.finditer(view)]
        self.spans += [(*m.span(1), "url-credentials") for m in _ADDRESS.finditer(view)]
        self.commands()
        self.names()
        return self.spans

    def hide(self, start: int, end: int, name: str) -> int:
        """Notes a span, without the blanks at its ends; returns where it ends."""
        piece = self.view[start:end]
        first = start + len(piece) - len(piece.lstrip(" \t\n\r\0"))
        last = start + len(piece.rstrip(" \t\n\r\0"))
        if last > first:
            self.spans.append((first, last, _label(name)))
        return end

    def hide_word(self, start: int, end: int, name: str) -> int:
        """Hides one word, without the punctuation that belongs to the sentence."""
        return self.hide(start, start + len(self.view[start:end].rstrip(".,;:!?)]}*…\0")), name)

    # Reading

    def line_end(self, at: int) -> int:
        """The end of the line of this place; `line` keeps the last one, so that a long line is measured once."""
        start, end = self.line
        if not start <= at <= end:
            start = self.view.rfind("\n", end if 0 <= end <= at else 0, at) + 1 or (0 if end < 0 or at < end else end + 1)
            end = self.view.find("\n", at)
            self.line = (start, len(self.view) if end < 0 else end)
        return self.line[1]

    def slashes(self, quote: int) -> int:
        """How many backslashes the quote at this place carries."""
        count = 0
        while count < min(quote, 200) and self.text[quote - count - 1] == "\\":
            count += 1
        return count

    def closing(self, sign: str, slashes: int, start: int, limit: int) -> int | None:
        """The closing quote carries as many backslashes as the opening one; with more, it is part of the value."""
        at = self.view.find(sign, start, limit)
        while at >= 0:
            count = self.slashes(at)
            if count <= slashes:
                return max(start, at - count)
            at = self.view.find(sign, at + 1, limit)
        return None

    def opened(self, at: int) -> int | None:
        """The last quote still open just before `at`, in what is near of its line."""
        begin = max(self.line[0], at - 200)
        for sign in "\"'`":
            places = [m.start() for m in re.finditer(sign, self.view[begin:at])]
            if places:
                slashes = self.slashes(begin + places[-1])
                if sum(self.slashes(begin + p) == slashes for p in places) % 2:
                    return begin + places[-1]
        return None

    def quoted(self, at: int) -> tuple[int, int, int] | None:
        """Start and end of the literal that opens at `at`, and where what goes with it ends."""
        view = self.view
        opening = _QUOTE.match(view, at)
        if not opening:
            return None
        sign = opening[1]
        if len(sign) == 3 and view.find(sign, opening.end(), opening.end() + 2000) < 0:
            sign = sign[0]
        start = opening.start(1) + len(sign)
        slashes, limit = self.slashes(opening.start(1)), self.line_end(start)
        end = self.closing(sign, slashes, start, limit)
        if end is None:  # over several lines
            end = self.closing(sign, slashes, limit, limit + 1000)
        if end is None:
            return start, limit, limit
        after = view.index(sign, end) + len(sign)
        rest = _GOES_ON.match(self.text, after) if sign != "`" and not slashes else None
        return (start, rest.end(), rest.end()) if rest else (start, end, after)

    def bracket(self, at: int) -> int:
        """The end of the group that opens at `at`; of its line, when nothing closes it."""
        depth = 0
        for part in _BRACKET.finditer(self.view, at, at + 2000):
            if part[0] in ("[", "(", "{"):
                depth += 1
            elif part[0] in ("]", ")", "}"):
                depth -= 1
                if not depth:
                    return part.end()
        return self.line_end(at)

    def container(self, at: int, quote: int) -> int:
        """The end of the JSON object or list that opens at `at`. `quote` is the place of a quote of its field: the quotes with
        as many backslashes are its own, and one with fewer closes the string that has all this inside."""
        view, slashes = self.view, self.slashes(quote)
        signs = "\"" if view[quote] == '"' else "\"'"
        depth, inside = 0, ""
        for part in _JSON_SIGN.finditer(view, at):
            sign = part[0]
            if sign in "\"'":
                if sign not in signs or inside not in ("", sign):
                    continue
                count = self.slashes(part.start())
                if count < slashes:
                    return part.start()
                if count == slashes or (inside and count % 2 == 0 and not slashes):
                    inside = "" if inside else sign
            elif inside:
                continue
            elif sign in "[{":
                depth += 1
            else:
                depth -= 1
                if not depth:
                    return part.end()
        return len(view)

    # Hiding

    def near(self, start: int, end: int, name: str) -> None:
        """Hides whatever looks like a key in a stretch."""
        # Names come in order: what is before `seen` has been looked at for the one before.
        for token in _TOKEN.finditer(self.view, max(start, self.seen), min(end + _LONG, self.line_end(max(start, end - 1)))):
            if token.start() >= end:
                break
            field = _FIELD.match(token[0])
            first = token.start() + (field.end() if field else 0)
            if _looks_like_key(self.view[first : token.end()]):
                self.hide_word(first, _TOKEN.match(self.view, token.start()).end(), name)
        self.seen = max(self.seen, end)

    def literals(self, start: int, end: int, name: str) -> int:
        """Hides every literal in a stretch, except the names of fields and variables."""
        for literal in _LITERAL.finditer(self.view, start, end):
            value = literal[2].strip("\0 ")
            if value and not literal[3] and not _VARIABLE.fullmatch(value) and not _kind(value) and value.lower() not in _EMPTY:
                self.hide(*literal.span(2), name)
        self.near(start, end, name)
        return end

    def block(self, at: int, name: str) -> int:
        """A YAML block: the lines below with its indentation."""
        view, end = self.view, at
        indent = re.compile(r"[ \t]*").match(view, at)[0]
        while indent and end < len(view):
            line_end = view.find("\n", end)
            line_end = len(view) if line_end < 0 else line_end
            if not view.startswith(indent, end) and view[end:line_end].strip(" \t\0"):
                break
            end = min(line_end + 1, len(view))
        return self.hide(at, end, name)

    def value(self, at: int, kind: str, name: str, one_word: bool = False) -> int | None:
        """Hides the value of a name, which begins at `at`; returns where it ends, or None if there is no value there."""
        view = self.view
        if view.startswith(_HIDDEN, at):
            return at
        block = _BLOCK.match(view, at)
        if block:
            return self.block(block.end(), name)
        quoted = self.quoted(at)
        if quoted:
            start, end, after = quoted
            value = view[start:end].strip("\0 \n")
            if not value:
                return None
            if value.lower() in _EMPTY or value[0] == _HIDDEN or not re.search(r"\w", value):
                return after
            if kind == "ordinary" and not _worth_hiding(name, value, quoted=True):
                return None
            self.hide(start, end, name)
            return after
        end_of_line = self.line_end(at)
        if kind != "ordinary":
            if view[at : at + 1] in ("[", "{", "("):
                end = self.bracket(at)
                if _LITERAL.search(view, at, end) or re.match(r".\s*\w+\??:", view[at : at + 60]):
                    return self.literals(at, end, name)
            if _CALL.match(view, at, end_of_line):
                return self.literals(at, end_of_line, name)
        opens = _OPENS_LIST.match(view, at) if kind == "ordinary" else None
        if opens:  # `token = ["x"]`: the bracket and the quote stay
            at = opens.end()
        word = _WORD.match(view, at, at + _LONG)
        if not word:
            return None
        plain = word[0].strip(_BLANK).rstrip(".,;:)}]")
        if re.split(r"[\[),:]", plain, maxsplit=1)[0].lower() in _EMPTY or _REFERENCE.fullmatch(plain):
            return at
        if kind == "ordinary":
            return self.hide_word(at, _WORD.match(view, at).end(), name) if _worth_hiding(name, plain) else None
        if not re.search(r"\w", plain):
            return None
        word = _WORD.match(view, at)
        if one_word:
            return self.hide_word(*word.span(), name)
        if kind != "password":
            return self.hide(*word.span(), name)
        cut = _PASSWORD_END.search(view, at + 1, end_of_line)
        end = cut.start() if cut else end_of_line
        if len(view[at:end].split(None, _MANY_WORDS)) > _MANY_WORDS:
            if not _looks_like_key(plain):
                return None
            end = word.end()
        return self.hide(at, end, name)

    # Rules

    def commands(self) -> None:
        view = self.view
        for match in _COMMAND.finditer(view):
            option = _OPTIONS[match.lastindex - 1]
            found = option.search(view, match.end(), _ARGUMENTS.match(view, match.end()).end())
            if found:
                self.argument(found.end())
        for match in _USER.finditer(view):
            self.argument(match.end())

    def argument(self, at: int) -> None:
        """Hides one argument of a command, or what is left of it from `at`."""
        view = self.view
        if view[at - 1] != ":":
            at = _TO_ARGUMENT.match(view, at).end()
            quoted = self.quoted(at)
            if quoted:
                self.hide(quoted[0], quoted[1], "password")
                return
        # `"-px"`, `"user:x y"`: the quote opened before.
        before = view[max(0, at - 120) : at]
        opened = _OPENED.search(before)
        end = None
        if opened:
            quote = at - len(before) + opened.start()
            end = self.closing(view[quote], self.slashes(quote), at, self.line_end(at))
        if not view.startswith(_HIDDEN, at):
            self.hide(at, _UNQUOTED.match(view, at).end() if end is None else end, "password")

    def names(self) -> None:
        view, done = self.view, 0
        for hint in _HINT.finditer(view.lower()):
            start = hint.start()
            if start < done:
                continue
            floor = max(done, start - _NAME_LIMIT)
            while start > floor and (view[start - 1].isalnum() or view[start - 1] in _NAME_CHARS):
                start -= 1
            end = _NAME.match(view, hint.end()).end()
            if end - start > _NAME_LIMIT:  # a blob, not a name
                done = end
                continue
            name = view[start:end]
            kind = "password" if hint[0] == "frase de paso" else _kind(name)
            if name.lower() in ("key", "keys"):
                # "API key"
                previous = re.search(r"(\w+) \Z", view[max(0, start - 20) : start])
                if previous and previous[1].lower() in _KEY_KINDS:
                    kind, start = "secret", start - len(previous[0])
                    name = view[start:end].replace(" ", "-")
            done = max(end, self.around(start, end, kind, name)) if kind else end

    def around(self, start: int, end: int, kind: str, name: str) -> int:
        """Hides what the name between `start` and `end` names; returns how far it has read."""
        view, line_end = self.view, self.line_end(start)
        line_start = self.line[0]
        if start >= self.table_end and line_end - line_start < 2000 and "|" in view[line_start:line_end]:
            self.table(line_start, line_end)
        before = view[max(line_start, start - 60) : start]
        if _USER_AND.search(before):  # "usuario/clave: ana/x"
            kind = "password"
        connected = _CONNECTS.search(before) if name.lower() != "key" else None
        if connected:  # "x es la contraseña"
            at = start - len(before) + connected.start()
            word = re.search(r"""[^\s"'`|<>\0\ue000]+\Z""", view[max(line_start, at - 100) : at])
            if word and _looks_like_key(word[0]):
                self.hide_word(at - len(word[0]), at, name)
        read = self.direct(start, end, kind, name, before)
        if read is not None or kind == "ordinary":
            return end if read is None else read
        # Between quotes it is a field: what comes before is another one, unless it is this one's value.
        if before[-1:] not in ('"', "'", "{", ",") or "value" in before.lower():
            self.near(max(line_start, start - 80), start, name)
        # `password.py:12` is a file.
        self.near(_EXTENSION.match(view, end).end(), min(line_end, end + 120), name)
        if _LINE_REST.match(view, end, line_end + 1):
            self.next_line(end, line_end, kind, name)
        return end

    def next_line(self, end: int, line_end: int, kind: str, name: str) -> None:
        """The value below a name that ends its line."""
        below = _NEXT_LINE.match(self.view, line_end)
        if not below:
            return
        words = below[1].split()
        if kind != "mention" and len(words) == 1 and _SIGNED.search(self.view[end:line_end]):
            # Not another field, nor a heading.
            if re.search(r"\w{4}|\w\W+\w", words[0]) and not re.search(r"[:=]\W*\Z", words[0]):
                word = _WORD.search(self.view, *below.span(1))
                if word and not _kind(words[0].strip(_EDGES + "\0`\"'")):
                    self.hide_word(*word.span(), name)
        self.near(*below.span(1), name)

    def direct(self, start: int, end: int, kind: str, name: str, before: str) -> int | None:
        """The value that is joined to its name by a sign, a verb or its place."""
        view = self.view
        if _TAG_BEFORE.search(before):
            value = _TAG_VALUE.match(view, end)
            if value and (kind in ("password", "secret") or _looks_like_key(value[1].strip())):
                return self.hide(*value.span(1), name)
        clear = kind in ("password", "secret")
        pair = _PAIR.match(view, end)
        read = self.value(pair.end(), kind, name) if pair and clear else None
        sign = _SEPARATOR.match(view, end) if read is None else None
        if sign:
            read = self.signed(sign, start, kind, name, before)
        if read is not None:
            return read
        argument = _ARGUMENT.match(view, end) if clear or kind == "header" else None
        if argument:
            start, stop, after = self.quoted(argument.end())
            value = view[start:stop].strip(_BLANK)
            # After an option, or the last argument of a call; a header is also given as a pair.
            last = view.startswith((")", "]") if kind == "header" else ")", after)
            if name.startswith("-") or (not _kind(value) and (last or _looks_like_key(value))):
                return self.value(argument.end(), kind, name)
        if kind != "mention" and (name.startswith("-") or (clear and _SETS_BEFORE.search(before))):
            word = _WORD.match(view, end + 1) if view.startswith(" ", end) else None
            if word and word[0][0] != "-" and not (len(word[0]) < 4 and word[0].isalpha()):
                if clear or _worth_hiding(name, word[0], quoted=True):
                    return self.value(end + 1, "secret", name)
            if not word and self.quoted(end + 1) and view.startswith(" ", end):
                return self.value(end + 1, kind, name)
        return self.told(end, kind, name)

    def signed(self, sign: re.Match, start: int, kind: str, name: str, before: str) -> int | None:
        """The value after a sign: `password: x`, `password == "x"`, `"password": {…}`."""
        view, at = self.view, sign.end()
        quote = start - 1 if before[-1:] in ('"', "'", "`") and before else None
        around = quote is not None and view[quote] in view[sign.start() : sign.start("sign")]
        if around:
            opens = re.compile(r"[\s\0]{0,200}+[\[{]").match(view, at)
            if opens:
                return self.group(opens.end() - 1, quote, kind, name)
        else:
            # In `find("a password=")` the quote after the sign closes the one before the name.
            closes = _QUOTE.match(view, sign.end("sign") + (view.startswith(" ", sign.end("sign"))))
            opened = (self.opened(start) if quote is None else quote) if closes else None
            if opened is not None and closes[1] == view[opened] and self.slashes(closes.start(1)) == self.slashes(opened):
                if opened == quote or re.match(r"[\s,;:)\]}.]|\Z", view[closes.end() :][:1]):
                    return None
        if kind == "header":
            return self.header(at, name, quote)
        word = _WORD.match(view, at, at + _LONG)
        if sign["sign"] == "-" or sign["compared"]:
            # "contraseña - x", `if password == other`: only a literal or something like a key.
            if self.quoted(at) or (word and _looks_like_key(word[0])):
                return self.value(at, kind, name, one_word=True)
            return None
        if kind == "mention" and not self.quoted(at) and view[at : at + 1] not in ("(", "["):
            return self.value(at, kind, name, one_word=True) if word and _looks_like_key(word[0]) else None
        if name in ("TOKEN", "PASS") and sign[0] == "=":
            kind = "secret"
        return self.value(at, kind, name)

    def group(self, at: int, quote: int, kind: str, name: str) -> int | None:
        """A JSON object or list under a field: whole if the name is a secret's; if not, what looks like a key in it."""
        view = self.view
        if kind != "ordinary":
            end = self.container(at, quote)
            return self.hide(at, end, name) if re.search(r"\w", view[at:end]) else end
        if at >= self.group_end:
            self.group_end = self.container(at, quote)
            self.near(at, self.group_end, name)
        return None

    def header(self, at: int, name: str, quote: int | None) -> int | None:
        """A header is a secret whole, with the quotes and spaces it may have."""
        view, end = self.view, self.line_end(at)
        if view.startswith(_HIDDEN, at):
            return at
        quoted = self.quoted(at)
        if quoted:
            return self.hide(quoted[0], quoted[1], name)
        if quote is not None:
            closed = self.closing(view[quote], self.slashes(quote), at, end)
        else:
            found = _HEADER_END.search(view, at, end)
            closed = found and found.start()
        end = end if closed is None else closed
        return self.hide(at, end, name) if re.search(r"\w", view[at:end]) else None

    def told(self, end: int, kind: str, name: str) -> int | None:
        """"La contraseña del wifi es x", "la clave del router: x", "token x"."""
        view = self.view
        said = _TOLD.match(view, end)
        read = None
        if said and kind == "ordinary":
            read = self.value(said.end(), kind, name)
        elif said:
            at = said.end()
            word = _WORD.match(view, at, at + _LONG)
            if (word and _looks_like_key(word[0])) or (not said["sign"] and self.quoted(at)):
                return self.value(at, kind, name, one_word=True)
            if not said["sign"] and ("phrase" in name.lower() or "frase" in name.lower()):
                phrase = _PHRASE.match(view, at)
                words = phrase[0].split(None, _MANY_WORDS)
                # "correct horse battery staple", not "required for the key".
                if 3 <= len(words) <= _MANY_WORDS and sum(bool(_SAID_OF_IT.fullmatch(w)) for w in words) < 2:
                    return self.hide(*phrase.span(), name)
            if word and not said["sign"] and kind == "password" and len(word[0]) > 3 and not (
                _SAID_OF_IT.fullmatch(word[0]) or _kind(word[0])
            ):
                return self.hide_word(*word.span(), name)
        if read is None and name.lower() in ("token", "clave", "pin", "psk"):
            beside = _BESIDE.match(view, end)
            word = _TOKEN.match(view, beside.end(), beside.end() + _LONG) if beside else None
            if word and _looks_like_key(word[0]):
                read = self.hide_word(word.start(), _TOKEN.match(view, word.start()).end(), name)
        return read

    def table(self, start: int, end: int) -> None:
        """The columns whose heading is the name of a secret."""
        view = self.view
        rule = _TABLE_RULE.match(view, end)
        if not rule:
            return
        columns = {}
        for i, cell in enumerate(view[start:end].split("|")):
            words = cell.strip(" \t\0*_`\"'").split()
            kinds = {_kind(w) for w in words} - {None, "mention"}
            if kinds and len(words) <= 3:
                columns[i] = (kinds != {"ordinary"}, words[0] if len(words) == 1 else "secret")
        at = rule.end()
        while columns and at < len(view):
            row_end = view.find("\n", at + 1)
            row_end = len(view) if row_end < 0 else row_end
            if view.find("|", at, row_end) < 0:
                break
            place = at + 1
            for i, cell in enumerate(view[at + 1 : row_end].split("|")):
                if i in columns:
                    clear, name = columns[i]
                    value = cell.strip(" \t\0`*\"'")
                    if _looks_like_key(value) or (clear and len(value) >= 4 and " " not in value and value[0] != _HIDDEN):
                        self.hide(place, place + len(cell), name)
                place += len(cell) + 1
            at = row_end
        self.table_end = at


def _redact_once(text: str) -> str:
    spans = sorted(_Finder(text).find())
    out, done, i = [], 0, 0
    while i < len(spans):
        start, end, label = spans[i]
        i += 1
        while i < len(spans) and spans[i][0] < end:
            end = max(end, spans[i][1])
            i += 1
        # Nothing left to hide in what is only marks.
        if _MARK.sub("", text[start:end]).strip():
            out += [text[done:start], f"[redacted:{label}]"]
            done = end
    return "".join([*out, text[done:]])


def redact_text(text: str) -> str:
    """The text with each secret replaced by `[redacted:<what it was>]`."""
    # Hiding one value can bring another nearer to its name: it goes on until nothing changes.
    for _ in range(5):
        clean = _redact_once(text)
        if clean == text:
            break
        text = clean
    return text


# --- JSON values ---

# Fields whose whole content is a secret although their name is an ordinary word.
_FIELD_WORDS = {"token", "pin", "clave", "pass", "pwd", "psk", "cookie", "secrets", "credential", "credentials", "credenciales"}


def _mark(name: str) -> str:
    return f"[redacted:{_label(name) if redact_text(name) == name else 'secret'}]"


def _secret_field(name: str) -> bool:
    kind = _kind(name)
    return kind in ("password", "secret", "header") or (kind is not None and _name_words(name)[-1] in _FIELD_WORDS)


def _hide_all(value, mark: str):
    if isinstance(value, dict):
        return {redact_text(k): _hide_all(v, mark) for k, v in value.items()}
    if isinstance(value, list):
        return [_hide_all(v, mark) for v in value]
    if value is None or isinstance(value, bool) or value == "" or (isinstance(value, str) and _MARK.fullmatch(value)):
        return value
    return mark


def _redact_list(values: list) -> list:
    clean = [redact(v) for v in values]
    texts = [v if isinstance(v, str) else "" for v in values]
    for i, name in enumerate(texts[:-1]):
        # ["mysql", "--password", "x"], ["Authorization", "x"]
        paired = name.startswith("-") or (len(values) == 2 and not _kind(texts[1]))
        if paired and _NAME.fullmatch(name) and _secret_field(name) and not texts[i + 1].startswith("-"):
            clean[i + 1] = _hide_all(clean[i + 1], _mark(name))
    if any(t.startswith("-") for t in texts) and all(len(t) < 500 for t in texts):
        # A command in pieces: read as one line, with the spaces and quotes inside each piece blanked.
        finder = _Finder(" ".join(re.sub(r"""[\s"'`]""", _BLANK, t) for t in texts))
        finder.commands()
        place = 0
        for i, text in enumerate(texts):
            for start, end, label in finder.spans:
                if start < place + len(text) and end > place and not _MARK.search(text):
                    clean[i] = f"{text[: max(0, start - place)]}[redacted:{label}]{text[end - place :]}"
            place += len(text) + 1
    return clean


def redact(value):
    """A copy of a JSON value without secrets; a field with a secret's name loses everything under it."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return _redact_list(value)
    if not isinstance(value, dict):
        return value
    clean = {}
    for name, content in value.items():
        hidden = _secret_field(name)
        if not hidden and _kind(name) == "ordinary" and name.lower() != "key" and isinstance(content, str):
            hidden = _worth_hiding(name, content, quoted=True)
        clean[redact_text(name)] = _hide_all(content, _mark(name)) if hidden else redact(content)
    # {"name": "API_KEY", "value": "…"}
    fields = {k.lower(): k for k in value}
    for field in ("name", "key", "variable", "id", "header"):
        name = value.get(fields.get(field))
        if isinstance(name, str) and "value" in fields and _secret_field(name):
            clean[fields["value"]] = _hide_all(value[fields["value"]], _mark(name))
    return clean
