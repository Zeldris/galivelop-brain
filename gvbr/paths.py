"""Where the brain keeps its things on this machine (docs/ddd.md §6)."""

import os
from pathlib import Path


def data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME", "")
    # The XDG specification says a relative path is ignored.
    return (Path(base) if os.path.isabs(base) else Path.home() / ".local" / "share") / "gvbr"


def registry_path() -> Path:
    return data_dir() / "signals.db"
