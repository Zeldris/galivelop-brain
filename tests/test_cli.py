"""`gvbr forget` as the person runs it."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from gvbr.registry import Registry, Signal

ROOT = Path(__file__).resolve().parent.parent
SECRET = "gh" + "p_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"


class Forget(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data = Path(folder.name)
        self.path = self.data / "gvbr" / "signals.db"

    def fill(self):
        with Registry(self.path) as registry:
            registry.add(
                Signal(source="chat", repo="demo", key=key, kind="message", happened_at="2026-12-30T10:00:00Z", body=body)
                for key, body in (("m1", f"mi llave {SECRET}"), ("m2", "otra cosa"))
            )

    def left(self):
        with Registry(self.path) as registry:
            return [s.key for s in registry.signals()]

    def run_cli(self, *args, stdin=""):
        env = {**os.environ, "XDG_DATA_HOME": str(self.data), "PYTHONPATH": str(ROOT)}
        return subprocess.run(
            [sys.executable, "-m", "gvbr", *args], env=env, input=stdin, capture_output=True, text=True, timeout=60
        )

    def test_without_yes_it_only_shows_what_would_go(self):
        self.fill()
        done = self.run_cli("forget", "--match", "llave")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("mi llave [redacted:", done.stdout)
        self.assertIn("--yes", done.stdout)
        self.assertNotIn(SECRET, done.stdout + done.stderr)
        self.assertEqual(self.left(), ["m1", "m2"])

    def test_it_shows_every_version_that_would_go(self):
        self.fill()
        with Registry(self.path) as registry:
            registry.add([Signal("chat", "demo", "m2", "message", "2026-12-30T11:00:00Z", "corregido")])
        done = self.run_cli("forget", "--match", "otra")
        self.assertIn("corregido", done.stdout)
        self.assertIn("2 to forget", done.stdout)

    def test_control_characters_do_not_reach_the_terminal(self):
        with Registry(self.path) as registry:
            registry.add([Signal("chat", "demo", "m1", "message", "2026-12-30T11:00:00Z", "rojo \x1b[31m")])
        self.assertNotIn("\x1b", self.run_cli("forget", "--match", "rojo").stdout)

    def test_text_that_is_not_valid_unicode_can_be_shown_and_forgotten(self):
        with Registry(self.path) as registry:
            registry.add([Signal(*["a\udcff"] * 4, "2026-12-30T11:00:00Z", "roto \udcff")])
        shown = self.run_cli("forget", "--match", "a\udcff")
        self.assertEqual(shown.returncode, 0, shown.stderr)
        self.assertIn("a\ufffd/a\ufffd  a\ufffd  roto \ufffd", shown.stdout)
        done = self.run_cli("forget", "--match", "a\udcff", "--yes", "--json")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout)["signals"][0]["key"], "a\udcff")
        self.assertEqual(self.left(), [])

    def test_a_very_nested_body_can_be_shown_and_forgotten(self):
        body = "fondo"
        for _ in range(3000):
            body = [body]
        with Registry(self.path) as registry:
            registry.add([Signal("chat", "demo", "deep", "message", "2026-12-30T11:00:00Z", body)])
        self.assertEqual(self.run_cli("forget", "--match", "fondo").returncode, 0)
        done = self.run_cli("forget", "--match", "fondo", "--yes", "--json")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.left(), [])

    def test_json_does_not_show_the_hash_of_the_content(self):
        self.fill()
        (shown,) = json.loads(self.run_cli("forget", "--match", "otra", "--json").stdout)["signals"]
        fields = {"source", "repo", "key", "kind", "happened_at", "body", "id", "seq", "heard_at"}
        self.assertEqual(set(shown), fields)
        self.assertEqual(len(shown["id"]), 32)

    def test_with_yes_it_forgets(self):
        self.fill()
        done = self.run_cli("forget", "--match", "llave", "--yes")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.left(), ["m2"])

    def test_the_text_can_come_by_stdin_to_stay_out_of_the_shell_history(self):
        self.fill()
        done = self.run_cli("forget", "--match", "-", "--yes", stdin=SECRET + "\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.left(), ["m2"])

    def test_by_id_with_json(self):
        self.fill()
        shown = json.loads(self.run_cli("forget", "--match", "otra", "--json").stdout)
        self.assertEqual((shown["forgotten"], len(shown["signals"])), (0, 1))
        done = json.loads(self.run_cli("forget", shown["signals"][0]["id"][:12], "--yes", "--json").stdout)
        self.assertEqual(done["forgotten"], 1)
        self.assertEqual(self.left(), ["m1"])

    def test_json_never_shows_a_secret(self):
        self.fill()
        done = self.run_cli("forget", "--match", "llave", "--json")
        self.assertNotIn(SECRET, done.stdout + done.stderr)

    def test_nothing_found_is_an_error_and_says_so(self):
        self.fill()
        done = self.run_cli("forget", "--match", "inexistente", "--yes")
        self.assertEqual(done.returncode, 1)
        self.assertIn("nothing matches", done.stderr)

    def test_an_unknown_id_forgets_nothing(self):
        self.fill()
        done = self.run_cli("forget", "ffffffffffff", "--yes")
        self.assertEqual(done.returncode, 1)
        self.assertIn("no signal with id", done.stderr)
        self.assertEqual(self.left(), ["m1", "m2"])

    def test_without_registry_it_says_so_and_creates_nothing(self):
        done = self.run_cli("forget", "--match", "x")
        self.assertEqual(done.returncode, 1)
        self.assertIn("no registry", done.stderr)
        self.assertFalse(self.path.exists())

    def test_ids_or_match_but_one_of_them(self):
        self.assertEqual(self.run_cli("forget").returncode, 2)
        self.assertEqual(self.run_cli("forget", "abcdef", "--match", "x").returncode, 2)


if __name__ == "__main__":
    unittest.main()
