"""I-1 (no duplicates), I-2 (a signal never changes; only forget deletes it) and I-6 (reads come out filtered)."""

import json
import os
import sqlite3
import stat
import tempfile
import threading
import unittest
from pathlib import Path

from gvbr.registry import Registry, RegistryError, Signal

SECRET = "gh" + "p_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"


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

    def test_a_reader_that_now_reads_kind_or_date_differently_does_not_duplicate(self):
        self.registry.add([signal()])
        self.assertEqual(self.registry.add([signal(kind="other", happened_at="2026-01-01T00:00:00Z")]), 0)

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
            "INSERT OR REPLACE INTO signals (id, thing, source, repo, key, kind, happened_at, heard_at, body)"
            " SELECT id, thing, source, repo, key, kind, happened_at, heard_at, '\"other\"' FROM signals"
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
