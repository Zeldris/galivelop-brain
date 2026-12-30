"""The secret filter: hides keys and passwords before a text leaves the registry (docs/ddd.md §7, I-6).

It works in three steps:

1. `_view` makes a copy of the text, of the same length, where what only decorates or encodes it (colours, escapes, `%3D`,
   typographic quotes) is blanked, so that one rule reads `password: x`, `\"password\": \"x\"` and `password%3Dx`. A `\n`
   written out ends a line only inside an escaped string; anywhere else the text is read twice, since it can be part of a value.
2. Each rule looks at that copy and returns spans to hide: tokens with a known shape, addresses, command options, tables, and
   the values around a name. A name that is clearly a secret's (`DB_PASSWORD`) hides its value and whatever looks like a key
   near it; an ordinary word (token, key, "clave") hides only its own value, and only when that looks like a key.
3. The spans are cut out of the original.

A random string with nothing around that names it as a secret is not recognised. When in doubt it hides: the original is
still in the registry.
"""

import re
from bisect import bisect_left, bisect_right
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
# What tells how many backslashes a line break is written with: the quotes that open and close strings.
_STRING_SIGN = re.compile(r"""\n|(?<!\\)(\\*+)(?:(["'])|(?<=\\)([nrt]|u000[9aAdD]))""")
_STRING_BEFORE = re.compile(r"(?:[:,\[{(][ ]{0,20}|\n[ \t]{0,20})\Z")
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
# "max_token", "eos_token", "test_pass": it can be a count, a mark or a result, so it is an ordinary word.
_COUNTED = {"max", "min", "input", "output", "total", "num", "per", "each", "every", "prompt", "completion", "cached", "single"}
_COUNTED |= {"eos", "bos", "pad", "unk", "sep", "mask", "cls", "stop", "special", "first", "last", "second"}
_TRIED = {"test", "tests"}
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
    if "authorization" in words:  # HTTP_AUTHORIZATION, authorizationHeader; not authorization_url
        after = words[words.index("authorization") + 1 :]
        if not after or after[0] in _VERSION | {"header", "headers"}:
            return "header"
    if "cookie" in words and words[0] in ("cookie", "proxy", "set", "http", "x") and words[-1] in ("cookie", "header"):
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
    # A random string that ends in "PW", not K8S_TOKEN or N8N_API_KEY.
    random = any(len(re.findall(r"\d[A-Za-z]", piece)) > 1 for piece in re.split("[_-]", name))
    for i, word in enumerate(words if not random else ()):
        before, after = words[:i], words[i + 1 :]
        if word in ("apikey", "apikeys", "authkey") or (word in ("key", "keys") and before and before[-1] in _KEY_KINDS):
            return clear
        if word in _SHORT and before and (not after or after[0] in _VERSION):
            # TEST_TOKEN is an environment variable; `test_pass` can be a result.
            return "ordinary" if before[-1] in _COUNTED or (before[-1] in _TRIED and not name.isupper()) else "secret"
    last = words[-1]
    if last in _ORDINARY or "authorization" in words:
        return "ordinary"
    return "secret" if last.endswith("pass") and last not in ("bypass", "compass", "trespass", "encompass") else None


def _is_counted(name: str) -> bool:
    return any(word in _COUNTED for word in _name_words(name)[:-1])


@lru_cache(maxsize=4096)
def _names_a_key(name: str) -> bool:
    """Whether 40 hexadecimals or a UUID with this name are a key, and not a commit or an identifier: `key` alone is not enough."""
    kind = _kind(name)
    if kind != "ordinary":
        return kind != "mention" or _name_words(name)[-2:] == ["secret", "id"]
    last = _name_words(name)[-1]
    return last in _ORDINARY - {"key"} or (last == "key" and name.isupper() and "_" in name)


def _holds_secrets(name: str) -> bool:
    """Whether all that is under a mention is secret: `secrets`, `credentials_prod`; not `password_policy`."""
    words = _name_words(name)
    sets = {"secrets", "credential", "credentials", "credencial", "credenciales"}
    return words[-1] in sets or (words[-1] in _VERSION and words[-2] in sets)


# --- Values ---

_QUOTE = re.compile(r"""\0*(\"\"\"|\'\'\'|["'`])""")
# After its closing quote a value can go on: 'ab'\''cd', ""ab"".
_GOES_ON = re.compile(r"""(?:[\w$]|\\?['"]+[\w$\\])[^\s,;)\]}<]{0,1000}""")
# A YAML tag and its value: `!secret x`, not `!x) return`.
_TAG = re.compile(r"![\w!:/.-]+[ \t]+[^\s|&=)]")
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
# What is there instead of a value: a type, a reference (`args.password`), a call. Only when nothing goes on after it.
_NOTHING = re.compile(r"([A-Za-z]++)(?:\[\w{0,20}\])?")
_REFERENCE = re.compile(r"[A-Za-z_$][A-Za-z_]*+(?:\??\.[A-Za-z_]++)++")
_ROOTS = {"self", "this", "args", "opts", "options", "config", "cfg", "conf", "settings", "env", "process", "os", "ctx"}
_ROOTS |= {"req", "request", "params", "props", "inputs"}
_CALLEE = re.compile(r"(?:(?:sha|md|b|base|pbkdf|argon|utf|s)\d{1,3}|[A-Za-z_$.]){1,80}+(?=[(\[])")
_ARGUMENTS_TEXT = re.compile(r"""(["'])[^"'\n]*\1""")
_CLOSERS = r"""[.:)\]}"'`]"""
_ENDS = (
    r"(?:[ \t\0]*+(?:(?=\n)|\Z|(?:\#|//|--)[ ])|\)->|" + _CLOSERS + r"++(?=[\s\0]|\Z)"
    r"|" + _CLOSERS + r"*+[,;](?:" + _CLOSERS + r"++(?=[\s\0]|\Z)"
    # Another field, not another piece of the value.
    r"""|(?=[ \t\0]*+(?:\n|\Z|[{"'\0]*+[\w$*.-]++["'\0]*+[ ]?[:=])))"""
)
_ALONE = re.compile(_ENDS + r"|[ ]=|[ ]\|[ ])")
_ALONE_CALL = re.compile(_ENDS + r"|[,;][ ])")
# `x or "y"`: what comes after can be the value.
_OTHERWISE = re.compile(r"""[ \t\0]*+(?:(?:\|\||\?\?|\+|\?)(?=[\s\0"'(])|(?<=[ ])(?:or|and|if|else|as)[ ])""")
_OPENS_LIST = re.compile(r"""[\[({]{1,9}\0*["'`]""")
_ADDED = re.compile(r"[ \t\0]*+(?:\+|\|\||\?\?|or\b)")
_LITERAL = re.compile(r"""\0*(["'`])([^"'`\n\ue000]+)\1([\0 \t]*:)?""")
_BRACKET = re.compile(r"""(["'`])[^"'`\n]*\1|[\[({]|[\])}]""")
_CLOSING = re.compile(r"[\])}]")
_JSON_SIGN = re.compile(r"""["'\[\]{}\n]""")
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
    | [\da-f]{7,12} | [\da-f]{40} | [\da-f]{64} | [\da-f]{8}-[\da-f]{4}-[\da-f-]{20,}                # see _DIGEST
    | v?\d+(?:[.,:x×-]\d+)+[\w.:,+-]*                                                                # versions, dates, times
    | [~≈+-]?\d[\d.,]*(?:ms|s|seg|min|h|d|[kKmMgG]?i?[bB]|[kKmM]|px|x|%|€|\$|tok\w*|st|nd|rd|th|em|rem|fps|dpi)(?:/\w+)?
    | [A-Z]{1,6}-?\d+(?:[.,/-][\dA-Z]+)* | [A-Za-z]\d{1,4}                                           # BR-5, F12
    | \$?\{?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\}? | (?:[A-Za-z]+|\d+)(?:[_-](?:[A-Za-z]+|\d+))+           # API_KEY_2, step-2
    | (?i:claude|gpt|gemini|llama|qwen|gemma|mistral|opus|sonnet|haiku|python|sha|utf|base|oauth|md|http|ipv|es|win)[-\d]
        [\w.:-]*                                                                                     # models, sha256
    | [A-Za-z_][\w.]*[(\[](?:[^)\]]|[)\]](?![\w!$\#@%^&]))* | [\w.]+@[\w.-]+                           # calls, mail
    """,
    re.VERBOSE,
)
# Commits, digests and identifiers; right after the name of a token or a key, they are its value.
_DIGEST = re.compile(r"(?i:[\da-f]{40}|[\da-f]{64}|[\da-f]{8}-[\da-f]{4}-[\da-f-]{20,})")
_OF_A_DIGEST = re.compile(r"\b(?:commit|hash|digest|uuid|id|sha\d*)[ ]?(?:[:=]|" + r"(?:es|is))[\s\0]*\Z", re.IGNORECASE)
_SYMBOL_INSIDE = re.compile(r"[^\W_][!#$%^&+][^\W_]")
# From how many digits, or letters between quotes, the value of an ordinary word is a secret.
_DIGITS = {"pin": 4, "clave": 4, "pwd": 4, "pw": 4, "psw": 4, "psk": 4, "pass": 6, "token": 6}
_LETTERS = {"pass": 4, "pwd": 4, "pw": 4, "psw": 4, "psk": 4, "token": 8, "cookie": 8}
_WORDS = re.compile(r"[^\W\d_]+(?:(?:[ _-]|[,;.!?] )[^\W\d_]+)*")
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
# `#define DB_PASSWORD "x"`, `password "x"`: alone in its line, but for a word before, and for a comment.
_LINE_BEGINS = re.compile(r"""(?:\A|["'`;{\0])[ \t\0]*(?:[#\w.-]+[ \t]+)?\Z""")
_LITERAL_NEXT = re.compile(r"""[ \t]++(?=\0*["'])""")
_LINE_ENDS = re.compile(r"""[ \t\0]*+(?:[;\n"'`}]|//|/\*|\#|\Z)""")
# `auth=("user", "x")`, `HTTPBasicAuth(user, "x")`, `"auth": ["user", "x"]`
_USER_FIRST = re.compile(
    r"""["'\0]*+[ \t]*+[:=]?[ \t]*+(?P<opens>[(\[])[\s\0]*+(?:(["'])[^"'\n]{0,200}+["']|[\w.]{1,80}+)[\s\0]*+,[\s\0]*+[bBfFrRuU]{0,2}"""
    r"""(?=\0*["'])"""
)
_PAIR_ENDS = re.compile(r"[\s\0]*+,?[\s\0]*+\]")
# `feat(password): add a strength meter`, at the beginning of its line; not `Wifi(password): x`.
_COMMIT = re.compile(r"(?:feat|fix|docs|refactor|test|chore|style|perf|ci|build|revert)\([\w/ ,-]*\Z")
_COMMIT_ENDS = re.compile(r"[\w/ ,-]{0,60}\)!?:[ ]\S+[ ]\w")  # a word alone can be the value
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
# What a line of JSON begins with, also quoted, in a diff or after the file and the line number of a search.
_JSON_START = (
    r"""(?:["'}\],]|//|/\*|\#|\.\.\.|…|[\[{][ \t\0]*+(?:["'\[\]{}]|\d+[,\]]|\w+[ ]?:|(?=\n|\Z))"""
    r"""|(?:true|false|null|None|True|False)[ \t\0]*+(?:[,\]}]|(?=\n|\Z)))"""
)
_JSON_NUMBER = r"-?\d[\d.eE+-]*+[ \t\0]*+(?:[,\]}]|(?=\n|\Z))"
_JSON_LINE = re.compile(
    r"(?:[\w./-]{1,200}?[:-](?=\d))?(?:[ \t\0>|+:\d-]*+" + _JSON_START + r"|[ \t\0>|+:-]*+" + _JSON_NUMBER
    # `a: x` or `x,` without quotes.
    + r"|[ \t\0>|+:\d-]*+(?:(?<=\d)=|[\w$]+[ ]?[:=]|[^\s,]+,?[ \t\0]*+(?=\n|\Z)))"
)
# Before the quote that opens a string, and not an apostrophe or the sign of an inch.
_VALUE_BEFORE = re.compile(r"(?:[:,=\[{(]|\n[>|+:\d-]{0,9})[ \t\0]{0,20}(?:[\"']\0{0,3}[\"']\0{0,3})?\Z")
_ANY_QUOTE = re.compile(r"""\"\"\"|\'\'\'|["']""")
_JSON_TAIL = re.compile(r"""["'][ \t\0]*+[,\]}]++[ \t\0]*\Z""")  # the last line of a string that has several
_STRING_TAIL = re.compile(r"""["'\0]{1,6}[ \t\0]*+(?:[,:\]}\n]|\Z)""")
_EMPTY_LINE = re.compile(r"[ \t\0>|+:\d-]*+(?=\n)")
_LINE_REST = re.compile(r"""[ \t\0"'`*_:=>)\]}-]*+(?:""" + _IS + r"""[ ]?:?)?[ \t\0]*+(?=\n|\Z)""")
_SIGNED = re.compile(r"[:=]|\s" + _IS + r"[\s\0]*\Z")
_BLOCK = re.compile(r"[|>][+-]?\d?[ \t\0]*\n")
_NEXT_LINE = re.compile(r"[\s\0]{0,200}+(?:```\w*[\s\0]{0,20}+)?(?:[-*+>] )?([^\n]{1,200})")
# A line that is one word, below a name that ends its own line: `token:\n  - x`.
_BELOW = re.compile(r"""(?:\n[ \t\0>|]*+){1,3}+(?:[-*+][ ])?[\0"'`]*+([^\s"'`|<>\0\ue000]{4,})[\0"'`,)\]}]*+[ \t]*+(?=\n|\Z)""")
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
_ARGUMENT_ENDS = re.compile(r"""["']?(?:[\s;&|)]|\Z)""")
_HEADER_END = re.compile(r"""["'][ ]?(?:[,}\]][\0 ]*(?:["'{}\]]|\Z)|(?=[ ](?:https?:|--?\w)))""")


class _Strings:
    """The strings in a text: with how many backslashes a line break is written at each place, and which ones have more."""

    def __init__(self, text: str):
        self.places, self.states = [], [(0, None)]
        # Where a `\\n` begins that is not a line break there, but a backslash and a letter.
        self.written = set()
        opened, base, after = [], 0, 0  # of each open string: its quote, its backslashes, those of a line break in it
        for match in _STRING_SIGN.finditer(text):
            at, count, sign = match.start(), len(match[1] or ""), match[2]
            depth = opened[-1][2] if opened else base
            if match[3]:
                if count > depth:
                    self.written.add(at)
                after = match.end()
                continue
            if not sign:
                opened, base = [], 0
            elif (sign, count) in ((o[0], o[1]) for o in opened):
                while opened.pop()[:2] != (sign, count):
                    pass
                base = base if opened else count
            elif at and at != after and text[at - 1].isalnum():
                continue  # an apostrophe
            else:
                while opened and opened[-1][1] > count:
                    opened.pop()
                depth = opened[-1][2] if opened else base
                # `"a": "…`, `print("…`, not `-e "A=…"`, where a shell leaves the backslash as it is.
                begins = (at == 0 and sign == '"') or at == after > 0 or _STRING_BEFORE.search(text[max(0, at - 24) : at])
                opened.append((sign, count, count + 1 if begins else depth))
            self.places.append(at)
            outer = next((o[1] for o in reversed(opened) if o[0] == '"'), None)
            self.states.append((opened[-1][2] if opened else base, outer))

    def before(self, at: int) -> tuple[int, int | None]:
        """The backslashes of a line break just before this place, and those of the `"` that has it inside."""
        return self.states[bisect_left(self.places, at)]


def _view(text: str, written: set[int] = frozenset()) -> str:
    """The text with its decoration blanked and its encoded signs in clear, but the line breaks that begin at `written`; every
    character keeps its place."""

    def plain(match: re.Match) -> str:
        found, size = match[0], len(match[0])
        if match.start() in written:
            return found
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


def _looks_like_key(value: str, name: str | None = None, signed: bool = False, quoted: bool = False) -> bool:
    """Whether it looks like a key: the one test of every rule. The more that joins it to a name, the less it has to look so:
    `name`, when it is next to one; `signed`, when a sign or a field makes it its value; `quoted`, when it is also a literal."""
    word = _name_words(name)[-1] if signed else ""
    if value.isdigit():
        return name is not None and len(value) >= _DIGITS.get(word, 100) and not _is_counted(name)
    bare = value.strip(_EDGES)
    if len(bare) >= 4:
        if name and _DIGEST.fullmatch(bare) and _names_a_key(name):
            return True
        mixed = re.search(r"\d", bare) and re.search(r"[^\W\d_]", bare)
        if (mixed or _SYMBOL_INSIDE.search(bare)) and not _ORDINARY_SHAPE.fullmatch(bare[:1000]):
            return True
    # Base64 ends in "=" and can have "/" in it.
    if signed and re.fullmatch(r"[\w+/-]{12,}={1,2}", value):
        return True
    if not signed or _is_counted(name):
        return False
    if re.match(r"[A-Za-z_.]*\d[\w.]*[(\[]", value) and not _CALLEE.match(value):
        return True
    if not quoted or len(bare) < _LETTERS.get(word, len(bare) + 1):
        return False
    if word in ("token", "cookie"):
        return bare.isalpha()
    return _WORDS.fullmatch(bare) is not None and not (_VARIABLE.fullmatch(bare) and "_" in bare)


@lru_cache(maxsize=1024)
def _label(name: str) -> str:
    """What the mark says: which secret it was, unless the name itself carries a secret."""
    label = re.sub(r"[^\w-]+", "-", name.replace(_JOIN, "").replace("n\u0303", "ñ")).strip("-_")
    if not label or len(label) > 40 or _SK.search(label) or any(p.search(label) for _, p in _FORMATS):
        return "secret"
    return label


class _Finder:
    """The spans (start, end, label) of the secrets in one text."""

    def __init__(self, text: str, view: str, strings: _Strings, written: bool = False):
        # `written`: in this view, a `\\n` outside an escaped string is part of the value.
        self.written = written
        self.text, self.view, self.strings = text, view, strings
        self.spans: list[tuple[int, int, str]] = []
        self.line = (0, -1)
        self.string_ends: dict[int, tuple[int, int]] = {}
        self.groups: dict[tuple, dict[int, tuple[int, bool]]] = {}
        self.no_literal = (0, -1)
        self.table_end = self.group_end = self.rest_end = self.seen = 0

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

    def string_end(self, at: int, depth: int) -> int:
        """The end of the line of this place, where a line break is written with `depth` backslashes: one with more is not."""
        start, end = self.string_ends.get(depth, (0, -1))
        if not start <= at <= end:
            end = self.view.find("\n", at)
            while end >= 0 and self.break_slashes(end) > depth:
                end = self.view.find("\n", end + 1)
            end = len(self.view) if end < 0 else end
            self.string_ends[depth] = (at, end)
        return end

    def break_slashes(self, at: int) -> int:
        """How many backslashes the line break at this place is written with: none, `\\n`, `\\u000a`."""
        if self.text[at] == "\n":
            return 0
        return self.slashes(at if self.text[at] in "nr" else at - 4)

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

    def opened(self, at: int, signs: str = "\"'`") -> int | None:
        """The last quote still open just before `at`, in what is near of its line."""
        begin = max(self.line[0], at - 200)
        for sign in signs:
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
        slashes = self.slashes(opening.start(1))
        limit = self.string_end(start, max(slashes, self.strings.before(opening.start(1) - slashes)[0]))
        end = self.closing(sign, slashes, start, limit)
        if end is None:  # over several lines
            end = self.closing(sign, slashes, limit, limit + 1000)
        if end is None:
            return start, limit, limit
        after = view.index(sign, end) + len(sign)
        rest = _GOES_ON.match(self.text, after) if sign != "`" and not slashes else None
        return (start, rest.end(), rest.end()) if rest else (start, end, after)

    def bracket(self, at: int, near: int = 2000) -> int | None:
        """The end of the group that opens at `at`, if something near, and in the same string, closes it."""
        if not _CLOSING.search(self.view, at, at + near):
            return None
        closes, outer = [], self.strings.before(at)[1]
        for part in _BRACKET.finditer(self.view, at, at + near):
            if part[0] in ("[", "(", "{"):
                closes.append({"[": "]", "(": ")", "{": "}"}[part[0]])
            elif part[0] in ("]", ")", "}"):
                if closes.pop() != part[0]:
                    return None
                if not closes:
                    inside = self.view[at + 1 : part.start()]
                    if _ARGUMENTS_TEXT.sub("", inside).rstrip("\0 ").endswith(("'", '"', "`")):
                        return None
                    if outer is not None and any(self.slashes(at + 1 + m.start()) <= outer for m in re.finditer('"', inside)):
                        return None
                    return part.end()
        return None

    def first_closer(self, at: int) -> int:
        """Where a group that nothing closes well may end: with as many closing signs as opening ones, whichever they are; if
        not, with its line."""
        depth = 0
        for part in _BRACKET.finditer(self.view, at, at + 2000) if _CLOSING.search(self.view, at, at + 2000) else ():
            if part[0] in ("[", "(", "{"):
                depth += 1
            elif part[0] in ("]", ")", "}"):
                depth -= 1
                if not depth:
                    return part.end()
        return self.line_end(at)

    def call(self, at: int) -> tuple[int, bool]:
        """The end of the call that begins at `at` (`getenv("X").strip()`), and whether it is the whole value."""
        view, end, whole, numbers = self.view, at, True, False
        while callee := _CALLEE.match(view, end):
            while view[callee.end() : callee.end() + 1] in ("(", "["):
                opens = callee.end()
                closes = self.bracket(opens, 1000)
                if closes is None:
                    return opens, False
                inside = view[opens + 1 : closes - 1]
                end = closes
                rest = _ARGUMENTS_TEXT.sub("", inside)
                # A name with digits, or a number with nothing quoted, is rather a piece of a password.
                numbers = numbers or (rest == inside and re.search(r"\d", rest) is not None)
                if re.search(r"[A-Za-z_]\d|\d[A-Za-z_]", rest) or (view[opens] == "[" and rest == inside):
                    whole = False
                callee = re.compile("").match(view, end)
        whole = whole and end > at and (not numbers or "()" in view[at:end])  # `z.string().min(8)`, not `zorro(8)`
        return end, whole and bool(_ALONE_CALL.match(view, end) or _OTHERWISE.match(view, end))

    def container(self, at: int, quote: int) -> tuple[int, bool]:
        """The end of the JSON object or list that opens at `at`, and whether something closes it; if not, it ends with the
        lines that look like JSON. `quote` is the place of a quote of its field: the quotes with as many backslashes are its
        own, and one with fewer closes the string that has all this inside."""
        slashes = self.slashes(quote)
        depth, outer = self.strings.before(quote - slashes)
        key = (slashes, max(slashes, depth), self.view[quote], outer if self.view[quote] == "'" else None)
        known = self.groups.setdefault(key, {})
        if at not in known:
            self.match_groups(at, key, known)
        end, closed = known[at]
        return (end if closed else self.json_lines(at + 1, end, key[1])), closed

    def match_groups(self, at: int, key: tuple, known: dict[int, tuple[int, bool]]) -> None:
        """Notes where each object or list from `at` ends, and whether something closes it or the text or the string that has
        it inside is over; all of them at once, so that a text full of them is read once."""
        view, (slashes, depth, own, outer) = self.view, key
        signs = '"' if own == '"' else "\"'"
        opened, inside, end = [], "", len(view)
        string = False  # whether the open quote is where a value begins
        closes = (-1, False)  # the quote that comes next, and whether it closes a string of several lines
        for part in _JSON_SIGN.finditer(view, at):
            sign = part[0]
            if sign == "\n":
                if inside and not string and self.break_slashes(part.start()) <= depth:
                    if closes[0] < part.start():
                        place = view.find(inside, part.start(), part.start() + 1000)
                        closes = (place, place >= 0 and bool(_STRING_TAIL.match(view, place)))
                    if not closes[1]:  # the quote was an apostrophe in a comment
                        inside = ""
            elif sign in "\"'":
                count = self.slashes(part.start())
                if sign == '"' and count == outer:
                    end = part.start()
                    break
                if sign not in signs or inside not in ("", sign):
                    continue
                if count < slashes:
                    end = part.start()
                    break
                if count == slashes or (inside and count % 2 == 0 and not slashes):
                    inside = "" if inside else sign
                    string = self.begins_value(part.start())
            elif inside:
                continue
            elif sign in "[{":
                opened.append(part.start())
            else:
                known[opened.pop()] = (part.end(), True)
                if not opened:
                    return
        known.update(dict.fromkeys(opened, (end, False)))

    def begins_value(self, quote: int) -> bool:
        """Whether the quote at this place is where a value begins."""
        return _VALUE_BEFORE.search(self.view[max(0, quote - 60) : quote]) is not None

    def left_open(self, start: int, end: int) -> tuple[str, int] | None:
        """The quote, and its backslashes, of the string that is open where this stretch ends."""
        opened = None
        for quote in _ANY_QUOTE.finditer(self.view, start, end):
            count = self.slashes(quote.start())
            if opened:
                opened = None if opened[0] == quote[0] and count <= opened[1] else opened
            elif self.begins_value(quote.start()):
                opened = quote[0], count
        return opened

    def whole_line(self, at: int, limit: int, depth: int) -> int:
        """The end of the line of this place; if a string is open there, of the line that closes it, or `limit`."""
        end = min(self.string_end(at, depth), limit)
        while opened := self.left_open(at, end):
            closes = self.closing(*opened, end, limit)
            if closes is None:
                return limit
            at = self.view.index(opened[0], closes) + len(opened[0])
            end = min(self.string_end(at, depth), limit)
        return end

    def json_lines(self, at: int, limit: int, depth: int) -> int:
        """Where the lines from `at` stop looking like JSON, up to `limit`."""
        view = self.view
        end = place = self.whole_line(at, limit, depth)
        while place < limit:
            next_end = min(self.string_end(place + 1, depth), limit)
            if _JSON_LINE.match(view, place + 1) or _JSON_TAIL.search(view, max(place + 1, next_end - 30), next_end):
                end = next_end = self.whole_line(place + 1, limit, depth)
            elif not _EMPTY_LINE.match(view, place + 1):
                break
            place = next_end
        return end

    # Hiding

    def near(self, start: int, end: int, name: str, joined: bool = False) -> None:
        """Hides whatever looks like a key in a stretch; `joined`, when what is there are the values of the name."""
        # Names come in order: what is before `seen` has been looked at for the one before.
        for token in _TOKEN.finditer(self.view, max(start, self.seen), min(end + _LONG, self.line_end(max(start, end - 1)))):
            if token.start() >= end:
                break
            field = _FIELD.match(token[0])
            first = token.start() + (field.end() if field else 0)
            if _looks_like_key(self.view[first : token.end()], name if joined else None):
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

    def has_literal(self, start: int, end: int) -> bool:
        """Whether there is a literal in a stretch; one that has none is searched once, also for the names inside it."""
        if self.no_literal[0] <= start and end <= self.no_literal[1]:
            return False
        found = _LITERAL.search(self.view, start, end) is not None
        self.no_literal = self.no_literal if found else (start, end)
        return found

    def other_literals(self, at: int, after: int, name: str) -> int:
        """Hides the literals that go on with the one that begins at `at`: `foo("x", "y")`, `"x" + "y"`."""
        if self.view[at - 1] == "(":
            closes = self.bracket(at - 1)
            after = self.literals(after, closes, name) if closes else after
        return self.literals(after, self.line_end(at), name) if _ADDED.match(self.view, after) else after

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

    def no_value(self, at: int) -> int | None:
        """The end of a type, a `null` or a reference to where the value is."""
        nothing = _NOTHING.match(self.view, at)
        if nothing and nothing[1].lower() in _EMPTY:
            return nothing.end()
        reference = _REFERENCE.match(self.view, at)
        if reference:
            parts = re.split(r"\??\.", reference[0])
            # `args.password`, `user.Password`; three words joined by dots can be a password.
            if parts[0].lower() in _ROOTS or any(_kind(part) for part in parts):
                return reference.end()
        return None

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
            if kind == "ordinary" and not _looks_like_key(value, name, signed=True, quoted=True):
                return None
            self.hide(start, end, name)
            return after if kind == "ordinary" else self.other_literals(at, after, name)
        end_of_line = self.line_end(at)
        piece = at  # the end of a call that is only the beginning of the value
        if kind != "ordinary":
            if view[at : at + 1] in ("[", "{", "("):
                end = self.bracket(at)
                within = end or self.first_closer(at)
                fields = re.match(r".\s*\w+\??:" + ("" if end else r"[ ]"), view[at : at + 60])
                if fields or self.has_literal(at, within):
                    self.literals(at, within, name)  # also if something goes on after it closes: `{ "a": "x" }[env]`
                    if not end or _ALONE_CALL.match(view, end) or _OTHERWISE.match(view, end):
                        return end or end_of_line
            piece, whole = self.call(at) if view[at : at + 1] not in ("[", "{", "(") else (end or at, False)
            if whole:
                return self.literals(at, max(piece, end_of_line), name)
            piece = min(piece, end_of_line)
            if piece > at and self.rest_end < end_of_line:  # what goes on after the call, once in each line
                self.seen = min(self.seen, at)  # and what is inside: `KEYS=( x y )`
                self.near(at, end_of_line, name, joined=True)
                self.rest_end = self.literals(piece, end_of_line, name)
        opens = _OPENS_LIST.match(view, at) if kind == "ordinary" else None
        if opens:  # `token = ["x"]`: the bracket and the quote stay
            at = opens.end()
        word = _WORD.match(view, at, at + _LONG)
        if not word:
            return None
        plain = word[0].strip(_BLANK).rstrip(".,;:)}]")
        instead = self.no_value(at + len(word[0]) - len(word[0].lstrip(_BLANK)))
        if instead:
            if _ALONE.match(view, instead):
                return at
            if kind != "ordinary" and _OTHERWISE.match(view, instead):
                return self.literals(at, end_of_line, name)
            if re.match(r"[,;]?[ \t\0]", view[instead : instead + 2]):
                return None
        if kind == "ordinary":
            return self.hide_word(at, _WORD.match(view, at).end(), name) if _looks_like_key(plain, name, signed=True) else None
        if not re.search(r"\w", plain):
            return None
        end_of_word = max(_WORD.match(view, at).end(), piece)
        rest = _WORD.match(view, end_of_word) if end_of_word == piece else None
        end_of_word = rest.end() if rest else end_of_word
        if one_word:
            return self.hide_word(at, end_of_word, name)
        if kind != "password":
            # In YAML the value goes after a tag: `API_KEY: !secret x`.
            tag = view[max(0, at - 9) : at].rstrip(_BLANK + " ").endswith(":") and _TAG.match(view, at)
            return self.hide(at, end_of_line if tag else end_of_word, name)
        # `printf "password=%s\\n" "$x"; make`: what is after the string is not of the value.
        for quote in (self.opened(at, sign) for sign in "\"'") if self.written else ():
            if quote is not None and not view[quote - 1 : quote].isalnum():  # not an apostrophe
                closes = self.closing(view[quote], self.slashes(quote), at, end_of_line)
                end_of_line = end_of_line if closes is None else closes
        cut = _PASSWORD_END.search(view, max(at + 1, piece), end_of_line)
        end = cut.start() if cut else end_of_line
        if len(view[at:end].split(None, _MANY_WORDS)) > _MANY_WORDS:
            if not _looks_like_key(plain):
                return None
            end = end_of_word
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
            slashes = self.slashes(quote)
            limit = self.string_end(at, max(slashes, self.strings.before(quote - slashes)[0]))
            end = self.closing(view[quote], slashes, at, limit)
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
        elif kind in ("password", "secret") and start - len(before) == line_start and _COMMIT.match(before):
            kind = "mention" if _COMMIT_ENDS.match(view, end) else kind
        connected = _CONNECTS.search(before) if name.lower() != "key" else None
        if connected:  # "x es la contraseña"
            at = start - len(before) + connected.start()
            word = re.search(r"""[^\s"'`|<>\0\ue000]+\Z""", view[max(line_start, at - 100) : at])
            joined = None if re.match(r"\W*(?:de|for)[ ]", connected[0]) else name  # "<commit> for auth"
            if word and _looks_like_key(word[0], joined):
                self.hide_word(at - len(word[0]), at, name)
        read = self.direct(start, end, kind, name, before)
        if read is not None:
            return read
        # Without a sign, the name has the line for itself: a commit can go below "quita el token".
        rest = _LINE_REST.match(view, end, line_end + 1) if kind != "mention" else None
        if rest and (_SIGNED.search(rest[0]) or re.search(r"""(?:\A|["'`])[\s\0#*_>|-]*\Z""", before)):
            read = self.below(line_end, name)
        if kind == "ordinary":
            return end if read is None else read
        # Between quotes it is a field: what comes before is another one, unless it is this one's value.
        if before[-1:] not in ('"', "'", "{", ",") or "value" in before.lower():
            self.near(max(line_start, start - 80), start, name)
        # `password.py:12` is a file.
        self.near(_EXTENSION.match(view, end).end(), min(line_end, end + 120), name)
        if _LINE_REST.match(view, end, line_end + 1):
            self.next_line(end, line_end, kind, name)
        return end if read is None else read

    def below(self, at: int, name: str) -> int | None:
        """The keys below a name that ends its line at `at`, one in each line; returns where they end."""
        end = None
        while not _is_counted(name) and (line := _BELOW.match(self.view, at)) and _looks_like_key(line[1].strip(_EDGES), name):
            self.hide_word(*line.span(1), name)
            at = end = line.end()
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
            if value and (kind in ("password", "secret") or _looks_like_key(value[1].strip(), name)):
                return self.hide(*value.span(1), name)
        clear = kind in ("password", "secret")
        user = _USER_FIRST.match(view, end) if kind == "ordinary" and _name_words(name)[-1] == "auth" else None
        if user:
            start, stop, after = self.quoted(user.end())
            if (user["opens"] == "(" or _PAIR_ENDS.match(view, after)) and re.search(r"\w", view[start:stop]):
                return self.hide(start, stop, name) and after
        pair = _PAIR.match(view, end)
        read = self.value(pair.end(), kind, name) if pair and (clear or kind == "ordinary") else None
        sign = _SEPARATOR.match(view, end) if read is None else None
        if sign:
            read = self.signed(sign, start, kind, name, before)
        if read is not None:
            return read
        argument = _ARGUMENT.match(view, end) if clear or kind == "header" or name.startswith("-") else None
        if argument:
            start, stop, after = self.quoted(argument.end())
            value = view[start:stop].strip(_BLANK)
            # After an option, or the last argument of a call; a header is also given as a pair.
            last = view.startswith((")", "]") if kind == "header" else ")", after)
            if name.startswith("-") or (not _kind(value) and (last or _looks_like_key(value, name))):
                return self.value(argument.end(), kind, name)
        literal = _LITERAL_NEXT.match(view, end) if (clear or kind == "header") and _LINE_BEGINS.search(before) else None
        if literal and _LINE_ENDS.match(view, self.quoted(literal.end())[2]):
            return self.header(literal.end(), name, None) if kind == "header" else self.value(literal.end(), kind, name)
        if kind != "mention" and (name.startswith("-") or (clear and _SETS_BEFORE.search(before))):
            word = _WORD.match(view, end + 1) if view.startswith(" ", end) else None
            if word and word[0][0] != "-" and not (len(word[0]) < 4 and word[0].isalpha()):
                if clear or _looks_like_key(word[0], name, signed=True, quoted=True):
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
                if opened == quote or re.match(r"[\s,;:)\]}.]|\Z", view[closes.end() : closes.end() + 1]):
                    return None
        if kind == "header":
            return self.header(at, name, quote)
        word = _WORD.match(view, at, at + _LONG)
        if sign["sign"] == "-" or sign["compared"]:
            # "contraseña - x", `if password == other`: only a literal or something like a key.
            if self.quoted(at) or (word and _looks_like_key(word[0], name)):
                return self.value(at, kind, name, one_word=True)
            return None
        if kind == "mention" and not self.quoted(at) and view[at : at + 1] not in ("(", "["):
            return self.value(at, kind, name, one_word=True) if word and _looks_like_key(word[0], name) else None
        if name in ("TOKEN", "PASS") and sign[0] == "=":
            kind = "secret"
        return self.value(at, kind, name)

    def group(self, at: int, quote: int, kind: str, name: str) -> int | None:
        """A JSON object or list under a field: whole if the name is a secret's; if not, what looks like a key in it."""
        view = self.view
        if kind != "ordinary":
            end, closed = self.container(at, quote)
            if re.search(r"\w", view[at:end]):
                return self.hide(at, end, name)
            return end if closed else None
        if at >= self.group_end:
            self.group_end = self.container(at, quote)[0]
            joined = re.compile(r"""\[|\{[\s\0]{0,40}["']value\b""").match(view, at)
            self.near(at, self.group_end, name, joined is not None)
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
        if said and _OF_A_DIGEST.search(said[0]):  # "el token se quitó en el commit: …"
            word = _WORD.match(view, said.end(), said.end() + _LONG)
            if word and _DIGEST.fullmatch(word[0].strip(_EDGES)):
                return None
        if said and kind == "ordinary":
            read = self.value(said.end(), kind, name)
        elif said:
            at = said.end()
            word = _WORD.match(view, at, at + _LONG)
            if (word and _looks_like_key(word[0], name)) or (not said["sign"] and self.quoted(at)):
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
        if read is None and (kind in ("password", "secret") or name.lower() in ("token", "clave", "pin", "psk")):
            beside = _BESIDE.match(view, end)
            word = _TOKEN.match(view, beside.end(), beside.end() + _LONG) if beside else None
            if word and _looks_like_key(word[0], name):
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
                    if _looks_like_key(value, name) or (clear and len(value) >= 4 and " " not in value and value[0] != _HIDDEN):
                        self.hide(place, place + len(cell), name)
                place += len(cell) + 1
            at = row_end
        self.table_end = at


def _finders(text: str) -> list[_Finder]:
    """One for each way to read the text."""
    strings = _Strings(text)
    finders = [_Finder(text, _view(text), strings)]
    return finders + ([_Finder(text, _view(text, strings.written), strings, written=True)] if strings.written else [])


def _redact_once(text: str, known: list[tuple[int, int, str]] = ()) -> str:
    spans = sorted([*known, *(span for finder in _finders(text) for span in finder.find())])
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


def redact_text(text: str, known: list[tuple[int, int, str]] = ()) -> str:
    """The text with each secret replaced by `[redacted:<what it was>]`, also those already `known` to be in it."""
    # Hiding one value can bring another nearer to its name: it goes on until nothing changes.
    for _ in range(5):
        clean, known = _redact_once(text, known), ()
        if clean == text:
            break
        text = clean
    return text


# --- JSON values ---

# Fields whose whole content is a secret although their name is an ordinary word.
_FIELD_WORDS = {"token", "pin", "clave", "pass", "pwd", "psk", "cookie"}


_MARK_OR_TOKEN = re.compile(_MARK.pattern + "|(?P<token>" + _TOKEN.pattern + ")")


def _mark(name: str) -> str:
    return f"[redacted:{_label(name) if redact_text(name) == name else 'secret'}]"


def _hides(name: str, content, quoted: bool) -> bool:
    """Whether a field with this name hides its whole content."""
    kind = _kind(name)
    if kind in ("password", "secret", "header") or (kind == "mention" and _holds_secrets(name)):
        return True
    if kind != "ordinary":
        return False
    words = _name_words(name)
    holds = words[-1] in _FIELD_WORDS and not _is_counted(name) and words[-2:-1] != ["test"]
    if type(content) in (str, int, float) and not name.startswith("-"):
        # Only a number or a word alone can be something else: {"pass": 57}, {"clave": "timeout"}.
        if not holds or str(content).isdigit() or str(content).isalpha():
            return name.lower() != "key" and _looks_like_key(str(content), name, signed=True, quoted=quoted)
    return holds


def _field(name: str, content, clean, quoted: bool = True):
    """What is left of the content of a field, which is `clean` of what it says by itself."""
    if _hides(name, content, quoted):
        return _hide_all(clean, _mark(name))
    kind = _kind(name)
    if kind == "ordinary" and _name_words(name)[-1] == "auth" and isinstance(content, list) and len(content) == 2:
        if all(isinstance(v, str) for v in content):  # a user and its password
            return [clean[0], _hide_all(clean[1], _mark(name))]
    if kind == "mention" or (kind == "ordinary" and isinstance(content, (dict, list)) and name.lower() != "key"):
        return _hide_keys(clean, name, _mark(name))
    return clean


def _hide_keys(value, name: str, mark: str):
    if isinstance(value, dict):
        return {k: _hide_keys(v, name, mark) for k, v in value.items()}
    if isinstance(value, list):
        return [_hide_keys(v, name, mark) for v in value]
    if not isinstance(value, str):
        return value
    return _MARK_OR_TOKEN.sub(lambda m: mark if m["token"] and _looks_like_key(m["token"], name) else m[0], value)


def _hide_all(value, mark: str):
    if isinstance(value, dict):
        return {redact_text(k): _hide_all(v, mark) for k, v in value.items()}
    if isinstance(value, list):
        return [_hide_all(v, mark) for v in value]
    if value is None or isinstance(value, bool) or value == "" or (isinstance(value, str) and _MARK.fullmatch(value)):
        return value
    return mark


def _command_starts(text: str) -> set[int]:
    """Where the secrets begin that the commands of a text show by themselves."""
    finders = _finders(text)
    for finder in finders:
        finder.commands()
    spans = [span for finder in finders for span in finder.spans]
    return {start for start, end, _ in spans if _ARGUMENT_ENDS.match(text, end)}


def _command_spans(texts: list[str]) -> list[list[tuple[int, int, str]]]:
    """The secrets of a command in pieces, in each piece."""
    # It is read as one line, with the spaces and quotes inside each piece blanked; a long piece is a text of its own.
    line = " ".join(re.sub(r"""[\s"'`]""", _BLANK, t) if len(t) < 500 else "\n" * len(t) for t in texts)
    places = [0]
    for text in texts:
        places.append(places[-1] + len(text) + 1)
    found, alone = [[] for _ in texts], {}
    for finder in _finders(line):
        finder.commands()
        for start, end, label in finder.spans:
            for i in range(bisect_right(places, start) - 1, bisect_left(places, end)):
                first, last = max(start - places[i], 0), min(end - places[i], len(texts[i]))
                if first >= last:
                    continue
                # A script is read as such, if that also finds the secret, and whole: there its spaces separate.
                if i not in alone and not texts[i].startswith("-"):
                    alone[i] = _command_starts(texts[i])
                if first not in alone.get(i, ()):
                    found[i].append((first, last, label))
    return found


def _redact_list(values: list) -> list:
    texts = [v if isinstance(v, str) else "" for v in values]
    known = _command_spans(texts) if any(t.startswith("-") for t in texts) else [()] * len(texts)
    # All that is hidden in a piece is cut out of the original at once.
    clean = [redact_text(v, spans) if isinstance(v, str) else redact(v) for v, spans in zip(values, known)]
    for i, name in enumerate(texts[:-1]):
        # ["mysql", "--password", "x"], ["Authorization", "x"]
        paired = name.startswith("-") or (len(values) == 2 and not _kind(texts[1]))
        if paired and _NAME.fullmatch(name) and not texts[i + 1].startswith("-"):
            # Two words can be just a list: letters are not enough without an option.
            clean[i + 1] = _field(name, values[i + 1], clean[i + 1], quoted=name.startswith("-"))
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
        clean[redact_text(name)] = _field(name, content, redact(content))
    # {"name": "API_KEY", "value": "…"}
    fields = {k.lower(): k for k in value}
    for field in ("name", "key", "variable", "id", "header"):
        name = value.get(fields.get(field))
        if isinstance(name, str) and "value" in fields:
            clean[fields["value"]] = _field(name, value[fields["value"]], clean[fields["value"]])
    return clean
