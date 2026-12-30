"""The registry: every signal heard, in order, as it was heard (docs/ddd.md §3.2).

It is only added to. The database itself refuses to change a signal (I-2), and to delete one that `forget` has not
marked. What is on disk is the original, secrets included; everything read from here comes out filtered (I-6).
"""

import hashlib
import json
import os
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from gvbr.redact import redact, redact_text

_VERSION = 1
_MIN_PREFIX = 6
_PAGE = 500
_COLUMNS = "seq, id, source, repo, key, kind, happened_at, heard_at, body"

# `forgotten` keeps a hash, never the content: enough not to hear again what the person asked to forget.
_SCHEMA = (
    """CREATE TABLE signals (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        thing TEXT NOT NULL,
        source TEXT NOT NULL,
        repo TEXT NOT NULL,
        key TEXT NOT NULL,
        kind TEXT NOT NULL,
        happened_at TEXT NOT NULL,
        heard_at TEXT NOT NULL,
        body TEXT NOT NULL
    )""",
    "CREATE INDEX signals_thing ON signals (thing)",
    "CREATE TABLE forgotten (thing TEXT PRIMARY KEY, forgotten_at TEXT NOT NULL)",
    """CREATE TRIGGER signals_add BEFORE INSERT ON signals
        WHEN EXISTS (SELECT 1 FROM signals WHERE id = NEW.id)
          OR EXISTS (SELECT 1 FROM forgotten WHERE thing = NEW.thing)
        BEGIN SELECT RAISE(IGNORE); END""",
    """CREATE TRIGGER signals_never_change BEFORE UPDATE ON signals
        BEGIN SELECT RAISE(ABORT, 'a signal never changes'); END""",
    """CREATE TRIGGER signals_only_forget BEFORE DELETE ON signals
        WHEN NOT EXISTS (SELECT 1 FROM forgotten WHERE thing = OLD.thing)
        BEGIN SELECT RAISE(ABORT, 'only forget deletes a signal'); END""",
    f"PRAGMA user_version = {_VERSION}",
)


class RegistryError(Exception):
    """Something the person can act on; its message never carries the content of a signal."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _hash(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


@dataclass(frozen=True)
class Signal:
    """Something that happened, as a source told it.

    `key` names the thing inside its source and repo (a commit's sha, a message's id). `forget` forgets the thing, with
    all its versions, for good: for something that keeps changing, such as a document, put the version in the key.
    `body` is any JSON value; decoded data is filtered and searched better than a string of raw JSON.
    """

    source: str
    repo: str
    key: str
    kind: str
    happened_at: str
    body: object = field(repr=False)
    id: str = ""
    seq: int = 0
    heard_at: str = ""

    def __post_init__(self):
        for name in ("source", "repo", "key", "kind", "happened_at"):
            if not getattr(self, name):
                raise ValueError(f"a signal needs its {name}")
        when = datetime.fromisoformat(self.happened_at)
        if when.tzinfo is None:
            raise ValueError("happened_at needs its time zone")
        object.__setattr__(self, "happened_at", when.astimezone(timezone.utc).isoformat())


def _strings(value) -> Iterator[str]:
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from _strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _strings(inner)
    elif value is not None:
        yield str(value)


def _clean(row: tuple) -> Signal:
    seq, id_, source, repo, key, kind, happened_at, heard_at, body = row
    return Signal(
        source=source,
        repo=redact_text(repo),
        key=redact_text(key),
        kind=kind,
        happened_at=happened_at,
        body=redact(json.loads(body)),
        id=id_,
        seq=seq,
        heard_at=heard_at,
    )


class Registry:
    """The registry in the file `path`, created if missing. Several processes can use it at once."""

    def __init__(self, path: Path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
        # Created here, not by SQLite, so that it is never readable by others, not even for a moment.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        os.chmod(path, 0o600)
        self._db = sqlite3.connect(path, timeout=30, isolation_level=None)
        try:
            # Deleted content is overwritten with zeros in the file.
            self._db.execute("PRAGMA secure_delete = ON")
            self._prepare()
        except BaseException:
            self._db.close()
            raise

    def _prepare(self):
        with self._transaction():
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version > _VERSION:
                raise RegistryError(f"the registry is of a newer version ({version}) than this gvbr ({_VERSION}): update gvbr")
            if version == 0:
                for statement in _SCHEMA:
                    self._db.execute(statement)

    @contextmanager
    def _transaction(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def close(self):
        self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def add(self, signals: Iterable[Signal]) -> int:
        """Adds the new ones, all or none, and says how many. Known and forgotten ones are skipped."""
        heard_at = _now()
        # Read before the transaction: a slow source must not keep other writers waiting.
        rows = [
            (
                _hash(s.source, s.repo, s.key, s.body),
                _hash(s.source, s.repo, s.key),
                s.source,
                s.repo,
                s.key,
                s.kind,
                s.happened_at,
                heard_at,
                json.dumps(s.body),
            )
            for s in signals
        ]
        with self._transaction():
            before = self._db.total_changes
            self._db.executemany(
                "INSERT INTO signals (id, thing, source, repo, key, kind, happened_at, heard_at, body)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            return self._db.total_changes - before

    def _rows(self) -> Iterator[tuple]:
        # By pages, so that a slow reader does not keep the file locked.
        last = 0
        while page := self._db.execute(
            f"SELECT {_COLUMNS} FROM signals WHERE seq > ? ORDER BY seq LIMIT {_PAGE}", (last,)
        ).fetchall():
            yield from page
            last = page[-1][0]

    def signals(self) -> Iterator[Signal]:
        """Every signal, in the order it was heard."""
        return map(_clean, self._rows())

    def matching(self, text: str) -> Iterator[Signal]:
        """Signals whose key or body has this text, whatever the case. It looks in the original, secrets included."""
        wanted = text.strip().casefold()
        if not wanted:
            raise ValueError("empty text to look for")
        for row in self._rows():
            if any(wanted in s.casefold() for s in (row[4], *_strings(json.loads(row[8])))):
                yield _clean(row)

    def get(self, prefix: str) -> Signal:
        """The signal with this id, or with the only id that starts like this."""
        if len(prefix) < _MIN_PREFIX:
            raise RegistryError(f"an id needs at least {_MIN_PREFIX} characters: {prefix}")
        found = self._db.execute(
            f"SELECT {_COLUMNS} FROM signals WHERE substr(id, 1, ?) = ? LIMIT 2", (len(prefix), prefix)
        ).fetchall()
        if not found:
            raise RegistryError(f"no signal with id {prefix}")
        if len(found) > 1:
            raise RegistryError(f"more than one signal starts with {prefix}: give more characters")
        return _clean(found[0])

    def versions(self, ids: Iterable[str]) -> list[Signal]:
        """What `forget` would delete with these ids: each signal and the other versions of the same thing."""
        things = self._things(ids)
        rows = [
            row
            for thing in things
            for row in self._db.execute(f"SELECT {_COLUMNS} FROM signals WHERE thing = ?", (thing,)).fetchall()
        ]
        return [_clean(row) for row in sorted(rows)]

    def _things(self, ids: Iterable[str]) -> set[str]:
        things = set()
        for id_ in ids:
            found = self._db.execute("SELECT thing FROM signals WHERE id = ?", (id_,)).fetchone()
            if not found:
                raise RegistryError(f"no signal with id {id_}")
            things.add(found[0])
        return things

    def forget(self, ids: Iterable[str]) -> int:
        """Deletes these signals, with every version of the same thing, and never hears them again. All or none."""
        with self._transaction():
            things = [(thing,) for thing in self._things(ids)]
            self._db.executemany("INSERT INTO forgotten VALUES (?, ?)", [(t, _now()) for (t,) in things])
            return self._db.executemany("DELETE FROM signals WHERE thing = ?", things).rowcount
