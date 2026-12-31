#!/usr/bin/env python3
"""Small helpers for writing credential-bearing files safely."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def secure_write(path: Path, content: str | bytes, mode: int = 0o600) -> None:
    """Atomically write a file with restrictive permissions (best effort on Windows)."""
    ensure_private_dir(path.parent)
    raw = content.encode("utf-8") if isinstance(content, str) else content
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        finally:
            raise


def secure_write_json(path: Path, value: object) -> None:
    secure_write(path, json.dumps(value, indent=2, ensure_ascii=False) + "\n")
