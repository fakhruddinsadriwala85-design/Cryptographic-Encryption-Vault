"""helpers.py: small tools for the disk that the rest of Folder Vault uses (done for you).

write_atomic() saves a file so that nobody ever sees half of it, sha256_hex() fingerprints bytes,
human_size() and utc_text() make sizes and times readable, and add_log() writes one line to a vault's log.
"""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path

MAX_FILE = 200 * 1024 * 1024        # each file is held in memory while it is locked, so keep it to 200 MB


def sha256_hex(data: bytes) -> str:
    """The SHA-256 of data as 64 hex characters: the same bytes always give the same fingerprint."""
    return hashlib.sha256(data).hexdigest()


def human_size(size: int) -> str:
    """1536 -> '1.5 KB'. Sizes count 1,024 bytes to the KB, as Windows Explorer does."""
    for unit in ('bytes', 'KB', 'MB'):
        if size < 1024 or unit == 'MB':
            return f'{size:,} bytes' if unit == 'bytes' else f'{size:,.1f} {unit}'
        size /= 1024
    return f'{size:,.1f} MB'


def utc_text(when: datetime | None = None) -> str:
    """A time as UTC text, such as 2026-12-07T05:30:12Z; now if no time is given."""
    when = when or datetime.now(timezone.utc)
    return when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def write_atomic(path, data: bytes, overwrite: bool = False) -> None:
    """Save data at path through a .part file and one rename, so the real name always holds either the old
    file or the whole new one. FileExistsError if path exists and overwrite is False."""
    path = Path(path)
    if path.exists() and not overwrite:
        raise FileExistsError(f'{path.as_posix()} already exists')
    part = path.with_name(path.name + '.part')
    try:
        with open(part, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(part, path)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def read_limited(path) -> bytes:
    """The bytes of a file, refusing files over MAX_FILE before reading them."""
    path = Path(path)
    if path.stat().st_size > MAX_FILE:
        raise ValueError(f'{path.as_posix()} is over {human_size(MAX_FILE)}: Folder Vault holds each file in memory')
    return path.read_bytes()


def add_log(vault, action: str, details: str) -> None:
    """Add one line to the vault's log.txt: the time in UTC, what was done, and counts. Never file names: the
    names are part of what the vault keeps hidden. A vault on a read-only drive cannot take the line, and a
    restore from it must still work, so a failure to write the log is ignored."""
    try:
        with open(Path(vault) / 'log.txt', 'a', encoding='utf-8') as f:
            f.write(f'{utc_text()}  {action:<10}{details}\n')
    except OSError:
        pass
