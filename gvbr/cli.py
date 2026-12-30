"""The `gvbr` command."""

import argparse
import dataclasses
import json
import sqlite3
import sys

from gvbr import __version__
from gvbr.paths import registry_path
from gvbr.registry import Registry, RegistryError, Signal

_EXCERPT = 100


def _line(signal: Signal) -> str:
    body = signal.body if isinstance(signal.body, str) else json.dumps(signal.body, ensure_ascii=False)
    text = " ".join(body.split())
    if len(text) > _EXCERPT:
        text = text[:_EXCERPT] + "…"
    # What was heard can carry control characters, and the terminal would obey them.
    shown = f"{signal.id[:12]}  {signal.happened_at[:16]}  {signal.source}/{signal.repo}  {signal.kind}  {text}"
    return "".join(c if c.isprintable() else "�" for c in shown)


def _forget(args) -> int:
    path = registry_path()
    if not path.exists():
        raise RegistryError(f"no registry yet in {path}: nothing to forget")
    with Registry(path) as registry:
        if args.match is None:
            ids = [registry.get(prefix).id for prefix in args.ids]
        else:
            text = sys.stdin.read() if args.match == "-" else args.match
            ids = [signal.id for signal in registry.matching(text)]
            if not ids:
                raise RegistryError("nothing matches that text")
        going = registry.versions(ids)
        forgotten = registry.forget(ids) if args.yes else 0
    if args.json:
        print(json.dumps({"forgotten": forgotten, "signals": [dataclasses.asdict(s) for s in going]}))
        return 0
    for signal in going:
        print(_line(signal))
    if args.yes:
        print(f"Forgotten: {forgotten}. They will not be heard again.")
    else:
        print(f"{len(going)} to forget, for good. Nothing deleted yet: run it again with --yes.")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gvbr", description="The brain of the Galivelop workshop.")
    parser.add_argument("--version", action="version", version=f"gvbr {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")
    forget = commands.add_parser(
        "forget",
        help="delete something from the memory, for good",
        description="Shows what would be deleted; with --yes, deletes it and never hears it again.",
    )
    which = forget.add_mutually_exclusive_group(required=True)
    which.add_argument("ids", nargs="*", default=[], metavar="id", help="id of a signal, or how it starts")
    which.add_argument("--match", metavar="TEXT", help="every signal with this text; '-' reads it from standard input")
    forget.add_argument("--yes", action="store_true", help="delete them")
    forget.add_argument("--json", action="store_true", help="print JSON")
    forget.set_defaults(run=_forget)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except (RegistryError, ValueError, sqlite3.Error, OSError) as error:
        print(f"gvbr: {error}", file=sys.stderr)
        return 1
