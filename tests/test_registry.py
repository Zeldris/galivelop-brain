"""I-1 (no duplicates), I-2 (a signal never changes; only forget deletes it) and I-6 (reads come out filtered)."""

import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from gvbr.registry import Registry, RegistryError, Signal

ROOT = Path(__file__).resolve().parent.parent
SECRET = "gh" + "p_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"


# Says it is ready, waits for the others, and then several threads open the registry and write in it at once.
WRITER = """
import sys, threading
from gvbr.registry import Registry, Signal

path, name = sys.argv[1:]
start = threading.Barrier(4)

def signal(key):
    return Signal("chat", "demo", key, "message", "2026-12-30T10:00:00Z", "x" * 700)

def write(thread):
    start.wait()
    for i in range(8):
        try:
            with Registry(path) as registry:
                registry.add([signal(f"shared-{i}"), signal(f"{name}-{thread}-{i}")])
        except Exception as error:
            print(type(error).__name__, error)

print("ready", flush=True)
sys.stdin.readline()
threads = [threading.Thread(target=write, args=(n,)) for n in range(4)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
"""

LOCKER = """
import sqlite3, sys

db = sqlite3.connect(sys.argv[1], timeout=0, isolation_level=None)
try:
    db.execute("BEGIN IMMEDIATE")
    print("got the lock")
except sqlite3.OperationalError as error:
    print(error)
"""


def python(code, *args):
    return subprocess.Popen(
        [sys.executable, "-c", code, *map(str, args)],
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def nested(depth, inside, dicts=False):
    for _ in range(depth):
        inside = {"a": inside} if dicts else [inside]
    return inside


def signal(key="m1", body="hola", **fields):
    values = {"source": "chat", "repo": "demo", "key": key, "kind": "message", "happened_at": "2026-12-30T10:00:00Z"}
    return Signal(**{**values, **fields}, body=body)


class RegistryCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "gvbr" / "signals.db"
        self.registry = self.open()

    def open(self):
        registry = Registry(self.path)
        self.addCleanup(registry.close)
        return registry

    def bodies(self):
        return [s.body for s in self.registry.signals()]


class Adding(RegistryCase):
    def test_hearing_twice_does_not_duplicate(self):
        self.assertEqual(self.registry.add([signal("m1"), signal("m2")]), 2)
        self.assertEqual(self.registry.add([signal("m1"), signal("m2"), signal("m3")]), 1)
        self.assertEqual([s.key for s in self.registry.signals()], ["m1", "m2", "m3"])

    def test_twice_in_the_same_batch_and_after_reopening(self):
        self.assertEqual(self.registry.add([signal(), signal()]), 1)
        self.assertEqual(self.open().add([signal()]), 0)

    def test_a_reader_that_now_reads_kind_differently_does_not_duplicate(self):
        self.registry.add([signal()])
        self.assertEqual(self.registry.add([signal(kind="other")]), 0)

    def test_going_back_to_an_earlier_state_is_heard(self):
        history = [
            signal("pr-1", "open", happened_at="2026-12-30T10:00:00Z"),
            signal("pr-1", "closed", happened_at="2026-12-30T11:00:00Z"),
            signal("pr-1", "open", happened_at="2026-12-30T12:00:00Z"),
        ]
        self.assertEqual([self.registry.add([s]) for s in history], [1, 1, 1])
        self.assertEqual(self.registry.add(history), 0)
        self.assertEqual(self.bodies(), ["open", "closed", "open"])

    def test_the_same_date_in_another_time_zone_is_the_same_signal(self):
        self.registry.add([signal(happened_at="2026-12-30T10:00:00Z")])
        self.assertEqual(self.registry.add([signal(happened_at="2026-12-30T12:00:00.000+02:00")]), 0)

    def test_the_first_id_stays_when_heard_again(self):
        self.registry.add([signal()])
        first = next(iter(self.registry.signals())).id
        self.registry.add([signal()])
        self.assertEqual([s.id for s in self.registry.signals()], [first])

    def test_the_id_says_nothing_about_the_content(self):
        self.registry.add([signal()])
        other = Registry(self.path.with_name("other.db"))
        self.addCleanup(other.close)
        other.add([signal()])
        self.assertNotEqual(next(iter(other.signals())).id, next(iter(self.registry.signals())).id)

    def test_the_hash_of_the_content_never_comes_out(self):
        self.registry.add([signal()])
        raw = sqlite3.connect(self.path)
        self.addCleanup(raw.close)
        hashes = raw.execute("SELECT content, thing FROM signals").fetchone()
        read = next(iter(self.registry.signals()))
        for hash_ in hashes:
            self.assertNotIn(hash_, repr(vars(read)))

    def test_field_order_does_not_make_another_signal(self):
        self.registry.add([signal(body={"a": 1, "b": 2})])
        self.assertEqual(self.registry.add([signal(body={"b": 2, "a": 1})]), 0)

    def test_a_thing_that_changed_is_another_signal_and_both_stay(self):
        self.registry.add([signal(body="open")])
        self.assertEqual(self.registry.add([signal(body="merged")]), 1)
        self.assertEqual(self.bodies(), ["open", "merged"])

    def test_dates_are_kept_in_utc_and_need_their_zone(self):
        self.assertEqual(signal(happened_at="2026-12-30T12:00:00+02:00").happened_at, "2026-12-30T10:00:00+00:00")
        with self.assertRaisesRegex(ValueError, "time zone"):
            signal(happened_at="2026-12-30T12:00:00")

    def test_same_key_in_another_source_or_repo_is_another_signal(self):
        added = self.registry.add([signal(), signal(source="git"), signal(repo="other")])
        self.assertEqual(added, 3)

    def test_a_batch_that_fails_adds_nothing(self):
        def broken():
            yield signal()
            raise OSError("reader broke")

        with self.assertRaisesRegex(OSError, "reader broke"):
            self.registry.add(broken())
        self.assertEqual(self.bodies(), [])
        self.assertEqual(self.registry.add([signal()]), 1)

    def test_any_text_is_kept(self):
        body = {"text": "ñ 🎮 \x00 \udcff", "n": [1, 2.5, None, True]}
        self.registry.add([signal(body=body)])
        self.assertEqual(self.bodies(), [body])

    def test_any_text_is_kept_in_the_other_fields_too(self):
        for field in ("source", "repo", "key", "kind"):
            with self.subTest(field):
                odd = signal(**{"key": field, field: "a\udcff \x00 ñ"})
                self.assertEqual(self.registry.add([odd, odd]), 1)
                self.assertEqual(self.registry.add([odd]), 0)
                (read,) = self.registry.signals()
                self.assertEqual(getattr(read, field), "a\udcff \x00 ñ")
                self.assertEqual(self.registry.forget([read.id]), 1)
                self.assertEqual(self.registry.add([odd]), 0)

    def test_a_very_nested_body_does_not_break_the_registry(self):
        for depth in (1000, 3000):
            for dicts in (False, True):
                with self.subTest(depth=depth, dicts=dicts), Registry(self.path.with_name(f"{depth}{dicts}.db")) as registry:
                    deep = signal("deep", nested(depth, "el fondo ñ", dicts))
                    self.assertEqual(registry.add([signal("m1"), deep, signal("m2")]), 3)
                    self.assertEqual(registry.add([deep]), 0)
                    self.assertEqual([s.key for s in registry.signals()], ["m1", "deep", "m2"])
                    (found,) = registry.matching("fondo ñ")
                    self.assertEqual(found.key, "deep")
                    self.assertEqual(registry.forget([found.id]), 1)
                    self.assertEqual(registry.forget([s.id for s in registry.signals()]), 2)

    def test_only_what_is_too_deep_becomes_text_and_nothing_is_lost(self):
        inside = {"b": ["ñ", 1.5, None, True, {}], "a": "x"}
        fits, deep = nested(99, [1]), nested(100, inside)
        self.registry.add([signal("fits", fits), signal("deep", deep)])
        read_fits, read_deep = self.bodies()
        self.assertEqual(read_fits, fits)
        for _ in range(100):
            (read_deep,) = read_deep
        self.assertIsInstance(read_deep, str)
        self.assertEqual(json.loads(read_deep), inside)
        self.assertEqual(self.registry.add([signal("deep", nested(100, dict(reversed(inside.items()))))]), 0)

    def test_a_secret_too_deep_is_filtered(self):
        self.registry.add([signal(body=nested(200, {"text": f"usa {SECRET}", "password": "hunter2x"}))])  # gw-allow-secret
        read = json.dumps(self.bodies())
        self.assertIn("usa [redacted:", read)
        self.assertNotIn(SECRET, read)
        self.assertNotIn("hunter2x", read)

    def test_a_body_that_contains_itself_is_refused(self):
        body = []
        body += [body, body]
        with self.assertRaisesRegex(ValueError, "contains itself"):
            self.registry.add([signal(body=body)])

    def test_the_same_object_twice_in_a_body_is_fine(self):
        part = ["x"]
        self.registry.add([signal(body=[part, part])])
        self.assertEqual(self.bodies(), [[["x"], ["x"]]])

    def test_a_field_that_is_not_text_is_refused(self):
        with self.assertRaisesRegex(ValueError, "key"):
            signal(key=5)

    def test_a_signal_needs_its_origin(self):
        for field in ("source", "repo", "key", "kind", "happened_at"):
            with self.subTest(field), self.assertRaisesRegex(ValueError, field):
                signal(**{field: ""})

    def test_several_writers_at_once(self):
        def write(n):
            with Registry(self.path) as registry:
                for i in range(20):
                    registry.add([signal(f"shared-{i}"), signal(f"{n}-{i}")])

        threads = [threading.Thread(target=write, args=(n,)) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(self.bodies()), 20 + 4 * 20)


class SeveralProcesses(RegistryCase):
    def locker(self):
        done = python(LOCKER, self.path)
        return done.communicate(timeout=60)[0].strip()

    def test_creating_and_writing_all_at_once_loses_nothing(self):
        path = self.path.with_name("together.db")
        writers = [python(WRITER, path, n) for n in range(3)]
        for writer in writers:
            self.assertEqual(writer.stdout.readline(), "ready\n")
        for writer in writers:
            writer.stdin.write("\n")
            writer.stdin.flush()
        said = [writer.communicate(timeout=60)[0] for writer in writers]
        self.assertEqual(said, [""] * 3)
        raw = sqlite3.connect(path)
        self.addCleanup(raw.close)
        self.assertEqual(raw.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
        with Registry(path) as registry:
            keys = [s.key for s in registry.signals()]
        expected = [f"shared-{i}" for i in range(8)]
        expected += [f"{n}-{thread}-{i}" for n in range(3) for thread in range(4) for i in range(8)]
        self.assertEqual(sorted(keys), sorted(expected))

    def test_a_transaction_holds_the_write_lock_from_its_start(self):
        with self.registry._transaction():
            self.assertEqual(self.locker(), "database is locked")
        self.assertEqual(self.locker(), "got the lock")

    def test_no_thread_opens_it_while_another_is_creating_it(self):
        path, opened, seen = self.path.with_name("new.db"), threading.Event(), []

        def open_too():
            with Registry(path):
                opened.set()

        other, close = threading.Thread(target=open_too), os.close

        def slow_close(file):
            other.start()
            seen.append(opened.wait(0.3))
            close(file)

        with mock.patch.object(os, "close", slow_close), Registry(path):
            pass
        other.join()
        self.assertEqual((seen, opened.is_set()), ([False], True))

    def test_opening_it_again_does_not_release_the_lock_of_a_transaction(self):
        connect = sqlite3.connect
        hurried = mock.patch.object(sqlite3, "connect", lambda path, **options: connect(path, **{**options, "timeout": 0.1}))
        with self.registry._transaction():
            self.registry._db.execute("INSERT INTO forgotten VALUES ('x', 'y')")
            with hurried, self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                Registry(self.path)
            self.assertEqual(self.locker(), "database is locked")


class NeverChanges(RegistryCase):
    def setUp(self):
        super().setUp()
        self.registry.add([signal()])
        self.raw = sqlite3.connect(self.path)
        self.addCleanup(self.raw.close)

    def test_the_database_itself_refuses_to_change_a_signal(self):
        with self.assertRaisesRegex(sqlite3.DatabaseError, "a signal never changes"):
            self.raw.execute("UPDATE signals SET body = '\"other\"'")

    def test_the_database_itself_refuses_to_delete_without_forget(self):
        with self.assertRaisesRegex(sqlite3.DatabaseError, "only forget"):
            self.raw.execute("DELETE FROM signals")

    def test_replacing_a_signal_keeps_the_first_one(self):
        self.raw.execute(
            "INSERT OR REPLACE INTO signals (id, content, thing, source, repo, key, kind, happened_at, heard_at, body)"
            " SELECT id, content, thing, source, repo, key, kind, happened_at, heard_at, '\"other\"' FROM signals"
        )
        self.raw.commit()
        self.assertEqual(self.bodies(), ["hola"])


class Filtered(RegistryCase):
    def test_what_is_read_carries_no_secret(self):
        self.registry.add([signal(key=f"k {SECRET}", body={"text": f"usa {SECRET}", "password": "hunter2x"})])  # gw-allow-secret
        read = next(iter(self.registry.signals()))
        self.assertNotIn(SECRET, repr(read))
        self.assertNotIn("hunter2x", repr(read))
        self.assertIn("usa [redacted:", read.body["text"])

    def test_a_long_number_next_to_a_name_does_not_break_reading(self):
        body = "password reset " + "1" * 128
        self.registry.add([signal(), signal(key="m2", body=body)])
        last = list(self.registry.signals())[-1]
        self.assertTrue(last.body.startswith("password reset"))
        self.assertEqual([s.key for s in self.registry.matching("reset")], ["m2"])
        self.assertIsNotNone(self.registry.get(last.id))
        self.assertEqual(len(list(self.registry.versions([last.id]))), 1)
        self.assertEqual(self.registry.forget([last.id]), 1)

    def test_every_field_is_filtered(self):
        for field in ("source", "repo", "key", "kind"):
            with self.subTest(field), Registry(self.path.with_name(f"{field}.db")) as registry:
                registry.add([signal(**{field: f"x {SECRET}"})])
                (read,) = registry.signals()
                self.assertIn("x [redacted:", getattr(read, field))
                self.assertNotIn(SECRET, repr(read))

    def test_the_original_is_kept_on_disk(self):
        self.registry.add([signal(body=SECRET)])
        self.assertIn(SECRET.encode(), self.path.read_bytes())


class Forgetting(RegistryCase):
    def test_forgets_only_what_is_asked(self):
        self.registry.add([signal("m1", "uno"), signal("m2", "dos")])
        first = next(iter(self.registry.signals()))
        self.assertEqual(self.registry.forget([first.id]), 1)
        self.assertEqual(self.bodies(), ["dos"])

    def test_what_was_forgotten_is_not_heard_again(self):
        self.registry.add([signal()])
        self.registry.forget([s.id for s in self.registry.signals()])
        self.assertEqual(self.open().add([signal(), signal(body="hola, editado")]), 0)
        self.assertEqual(self.bodies(), [])

    def test_every_version_of_the_thing_goes(self):
        self.registry.add([signal(body="v1"), signal(body="v2"), signal("m2", "otra")])
        first = next(iter(self.registry.signals()))
        self.assertEqual([s.body for s in self.registry.versions([first.id])], ["v1", "v2"])
        self.assertEqual(self.registry.forget([first.id]), 2)
        self.assertEqual(self.bodies(), ["otra"])

    def test_nothing_of_it_stays_in_the_file(self):
        self.registry.add([signal("key-olvidable", "texto-olvidable " * 2000), signal("m2", "queda")])
        self.registry.forget([next(iter(self.registry.signals())).id])
        left = b"".join(p.read_bytes() for p in self.path.parent.iterdir())
        self.assertNotIn(b"olvidable", left)
        self.assertIn(b"queda", left)

    def test_an_unknown_id_forgets_nothing_at_all(self):
        self.registry.add([signal()])
        known = next(iter(self.registry.signals())).id
        with self.assertRaisesRegex(RegistryError, "no signal with id ffff"):
            self.registry.forget([known, "ffff"])
        self.assertEqual(self.bodies(), ["hola"])


class Finding(RegistryCase):
    def setUp(self):
        super().setUp()
        self.registry.add([signal("m1", {"text": f'Clave de Ana: "{SECRET}"'}), signal("m2", ["nada"]), signal("ana", 3)])

    def keys(self, text):
        return [s.key for s in self.registry.matching(text)]

    def test_finds_text_in_the_body_whatever_the_case(self):
        self.assertEqual(self.keys('clave de ana: "'), ["m1"])

    def test_finds_the_key_too(self):
        self.assertEqual(self.keys("ana"), ["m1", "ana"])

    def test_finds_text_written_in_another_unicode_form(self):
        composed, apart = "contrase\u00f1a", "contrasen\u0303a"
        self.registry.add([signal("composed", composed), signal("apart", apart), signal(f"k {apart}", 1)])
        for text in (composed, apart, composed.upper(), apart.upper()):
            with self.subTest(ascii(text)):
                self.assertEqual(len(self.keys(text)), 3)

    def test_finds_a_secret_without_showing_it(self):
        found = list(self.registry.matching(SECRET))
        self.assertEqual([s.key for s in found], ["m1"])
        self.assertNotIn(SECRET, repr(found))

    def test_empty_text_matches_nothing(self):
        with self.assertRaisesRegex(ValueError, "empty"):
            self.keys("  ")

    def test_by_id_prefix(self):
        first = next(iter(self.registry.signals()))
        self.assertEqual(self.registry.get(first.id[:12]).id, first.id)
        with self.assertRaisesRegex(RegistryError, "no signal"):
            self.registry.get("zzzzzz")
        with self.assertRaisesRegex(RegistryError, "at least"):
            self.registry.get(first.id[:3])


class OnDisk(RegistryCase):
    def test_only_the_person_can_read_it(self):
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)

    def test_loose_permissions_are_tightened(self):
        self.registry.close()
        os.chmod(self.path, 0o644)
        os.chmod(self.path.parent, 0o755)
        self.open()
        self.test_only_the_person_can_read_it()

    def test_a_registry_of_a_newer_version_is_not_touched(self):
        self.registry.close()
        raw = sqlite3.connect(self.path)
        raw.execute("PRAGMA user_version = 99")
        raw.close()
        with self.assertRaisesRegex(RegistryError, "newer"):
            Registry(self.path)

    def test_json_survives_the_round_trip(self):
        body = json.loads('{"a": [1, {"b": "\\u00f1"}]}')
        self.registry.add([signal(body=body)])
        self.assertEqual(self.bodies(), [body])


if __name__ == "__main__":
    unittest.main()
