"""UTF-8-only file and console helpers.

Every file read/write in the package goes through these helpers so that the
encoding is always explicit (never the platform default, which is cp1252 on
many Windows machines).
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ENCODING = "utf-8"


def read_text(path: str | Path) -> str:
    # utf-8-sig transparently drops a BOM written by Windows editors.
    return Path(path).read_text(encoding="utf-8-sig")


def write_text(path: str | Path, text: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding=ENCODING, newline="\n") as fh:
        fh.write(text)


def read_json(path: str | Path) -> Any:
    return json.loads(read_text(path))


def write_json(path: str | Path, data: Any) -> None:
    write_text(path, json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n")


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def configure_utf8_stdio() -> None:
    """Reconfigure stdout/stderr to UTF-8 so non-ASCII output never crashes.

    Safe to call repeatedly and on streams that do not support
    ``reconfigure`` (e.g. pytest capture objects or redirected wrappers).
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None:
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            if (getattr(stream, "encoding", "") or "").lower().replace("_", "-") != "utf-8":
                reconfigure(encoding=ENCODING, errors="replace")
        except (ValueError, OSError):  # stream closed or not reconfigurable
            pass
