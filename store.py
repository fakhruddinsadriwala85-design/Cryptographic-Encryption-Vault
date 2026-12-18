"""store.py: what goes into a vault, and how it comes back out.

A vault is a folder:

    vault-key.json  the key file (keys.py): the data key, wrapped by your passphrase
    objects/        one locked file for each file locked, under a random name
    manifest.bin    the locked list of files: each one's path, object, size, SHA-256 and time
    log.txt         what was done and when, with no file names

Each file is locked on its own with AES-256-GCM, the data key and a new random nonce, with its path as the
associated data: a locked file opens only under its own path, so files swapped or renamed in the vault are
caught. The manifest is locked too, so the vault shows no file names.

Done for you: Damaged, UnsafePath, the manifest, lock_folder(), verify_vault(), restore_vault() and
compare_folders(). Yours: TODO 4 to TODO 6. Run "python check.py" after each one.
"""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from helpers import add_log, human_size, read_limited, sha256_hex, write_atomic
from keys import NONCE_SIZE, SCRYPT_N, TAG_SIZE, new_key_file, read_key_file, unwrap_key, write_key_file


class Damaged(Exception):
    """A locked file or the manifest does not open: it was changed, swapped, cut short or is missing."""


class UnsafePath(ValueError):
    """A path from a manifest that could land outside the folder it is restored into."""


def path_aad(path: str) -> bytes:
    """The associated data for a file: its path in the folder, such as b'file:finance/budget-2026.csv'."""
    return b'file:' + path.encode('utf-8')


# ------------------------------------------------------------------------------ TODO 4: find every file
def scan(folder) -> tuple[list[str], list[str]]:
    """Find every ordinary file and skipped link in the folder."""
    from pathlib import Path
    import os

    root = Path(folder)

    if not root.is_dir():
        raise NotADirectoryError(str(folder))

    files = []
    skipped = []

    for current, dirs, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)

        for name in list(dirs):
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                skipped.append(relative)
                dirs.remove(name)

        for name in filenames:
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink() or not path.is_file():
                skipped.append(relative)
            else:
                files.append(relative)

    return sorted(files), sorted(skipped)


# ------------------------------------------------------------------------------ TODO 5: lock and open one file
def seal(data_key: bytes, path: str, data: bytes) -> bytes:
    """Lock one file's bytes using AES-256-GCM."""
    nonce = secrets.token_bytes(NONCE_SIZE)
    encrypted = AESGCM(data_key).encrypt(nonce, data, path_aad(path))
    return nonce + encrypted


def unseal(data_key: bytes, path: str, blob: bytes) -> bytes:
    """Open one locked file and detect damage."""
    if len(blob) < NONCE_SIZE + 16:
        raise Damaged(f"Damaged file: {path}")

    nonce = blob[:NONCE_SIZE]
    encrypted = blob[NONCE_SIZE:]

    try:
        return AESGCM(data_key).decrypt(nonce, encrypted, path_aad(path))
    except InvalidTag:
        raise Damaged(f"Damaged file: {path}") from None


# ------------------------------------------------------------------------------ TODO 6: a safe place to restore
def safe_target(root, path: str) -> Path:
    """Return a safe resolved restore destination inside root."""
    root_path = Path(root).resolve()

    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path or ":" in path:
        raise UnsafePath(f"Unsafe path: {path}")

    parts = path.split("/")

    if any(part in ("", ".", "..") for part in parts):
        raise UnsafePath(f"Unsafe path: {path}")

    target = root_path.joinpath(*parts).resolve()

    if not target.is_relative_to(root_path):
        raise UnsafePath(f"Unsafe path: {path}")

    return target
# ------------------------------------------------------------------------------ the manifest (done)
def write_manifest(vault: Path, data_key: bytes, vault_id: str, entries: list[dict]) -> None:
    body = json.dumps({'vault_id': vault_id, 'files': entries}, indent=1).encode('utf-8')
    nonce = secrets.token_bytes(NONCE_SIZE)
    aad = b'manifest:' + vault_id.encode('ascii')
    write_atomic(vault / 'manifest.bin', nonce + AESGCM(data_key).encrypt(nonce, body, aad), overwrite=True)


def read_manifest(vault: Path, data_key: bytes, vault_id: str) -> list[dict]:
    path = vault / 'manifest.bin'
    if not path.exists():
        raise Damaged('there is no manifest.bin: the vault was never finished, or the list was deleted')
    blob = path.read_bytes()
    try:
        body = AESGCM(data_key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], b'manifest:' + vault_id.encode('ascii'))
    except (InvalidTag, ValueError):
        raise Damaged('manifest.bin was changed, or belongs to another vault') from None
    return json.loads(body)['files']


def open_vault(vault, passphrase: str) -> tuple[bytes, dict, list[dict]]:
    """(data key, key file contents, manifest entries) of the vault folder."""
    vault = Path(vault)
    key_path = vault / 'vault-key.json'
    if not vault.is_dir():
        raise NotADirectoryError(f'{vault.as_posix()} is not a vault folder')
    if not key_path.exists():
        raise FileNotFoundError(f'{key_path.as_posix()} is missing: put back a copy from your key file backups')
    info = read_key_file(key_path)
    data_key = unwrap_key(info, passphrase)
    return data_key, info, read_manifest(vault, data_key, info['vault_id'])


# ------------------------------------------------------------------------------ whole folders (done)
@dataclass
class Report:
    files: int = 0                                   # files in the manifest
    size: int = 0                                    # bytes in the files that came through
    done: list = field(default_factory=list)         # paths locked, checked or restored
    damaged: list = field(default_factory=list)      # messages: changed, swapped, cut short or missing
    unsafe: list = field(default_factory=list)       # messages: paths that would leave the folder
    skipped: list = field(default_factory=list)      # links and other things that are not files
    extra: list = field(default_factory=list)        # objects that are in no manifest entry


def lock_folder(source, vault, passphrase: str, n: int = SCRYPT_N) -> Report:
    """Lock every file in source into a new vault folder. The key file is written first and the manifest
    last: a vault without a manifest was not finished."""
    source, vault = Path(source), Path(vault)
    files, skipped = scan(source)
    if vault.exists() and any(vault.iterdir()):
        raise FileExistsError(f'{vault.as_posix()} already exists and is not empty')
    if vault.resolve().is_relative_to(source.resolve()):
        raise ValueError('the vault cannot be inside the folder it locks')
    for rel in files:
        safe_target(source, rel)                     # every path must be able to come back out
    data_key, info = new_key_file(passphrase, n)
    (vault / 'objects').mkdir(parents=True, exist_ok=True)
    write_key_file(vault / 'vault-key.json', info)
    report, entries = Report(skipped=skipped), []
    for rel in files:
        path = source.joinpath(*rel.split('/'))
        data = read_limited(path)
        name = secrets.token_hex(16) + '.bin'
        write_atomic(vault / 'objects' / name, seal(data_key, rel, data))
        entries.append({'path': rel, 'object': name, 'size': len(data), 'sha256': sha256_hex(data),
                        'mtime_ns': path.stat().st_mtime_ns})
        report.done.append(rel)
        report.size += len(data)
    write_manifest(vault, data_key, info['vault_id'], entries)
    report.files = len(entries)
    add_log(vault, 'lock', f'{report.files} files, {human_size(report.size)}; {len(skipped)} skipped')
    return report


def _open_entry(vault: Path, data_key: bytes, entry: dict) -> bytes:
    """One file's bytes, checked twice: the tag (nothing changed) and the SHA-256 (the same file as locked)."""
    obj = vault / 'objects' / entry['object']
    if not obj.exists():
        raise Damaged(f"{entry['path']}: its locked file is missing")
    data = unseal(data_key, entry['path'], obj.read_bytes())
    if len(data) != entry['size'] or sha256_hex(data) != entry['sha256']:
        raise Damaged(f"{entry['path']}: opened, but its SHA-256 differs from the one in the manifest")
    return data


def verify_vault(vault, passphrase: str) -> Report:
    """Open and check every file in the vault without writing anything."""
    vault = Path(vault)
    data_key, info, entries = open_vault(vault, passphrase)
    report = Report(files=len(entries))
    for entry in entries:
        try:
            report.size += len(_open_entry(vault, data_key, entry))
            report.done.append(entry['path'])
        except Damaged as err:
            report.damaged.append(str(err))
    known = {entry['object'] for entry in entries}
    report.extra = sorted(p.name for p in (vault / 'objects').iterdir() if p.name not in known)
    add_log(vault, 'verify', f'{len(report.done)} of {report.files} files open and match; '
                             f'{len(report.damaged)} damaged; {len(report.extra)} unknown objects')
    return report


def restore_vault(vault, folder, passphrase: str, overwrite: bool = False) -> Report:
    """Restore every file that checks out into folder, with its time. A file that fails a check is not
    written at all: never half a file, never a changed one."""
    vault, folder = Path(vault), Path(folder)
    if folder.exists() and any(folder.iterdir()) and not overwrite:
        raise FileExistsError(f'{folder.as_posix()} already exists and is not empty')
    data_key, info, entries = open_vault(vault, passphrase)
    folder.mkdir(parents=True, exist_ok=True)
    report = Report(files=len(entries))
    for entry in entries:
        try:
            target = safe_target(folder, entry['path'])
            data = _open_entry(vault, data_key, entry)
        except UnsafePath as err:
            report.unsafe.append(str(err))
            continue
        except Damaged as err:
            report.damaged.append(str(err))
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        write_atomic(target, data, overwrite)
        os.utime(target, ns=(entry['mtime_ns'], entry['mtime_ns']))
        report.done.append(entry['path'])
        report.size += len(data)
    add_log(vault, 'restore', f'{len(report.done)} of {report.files} files, {human_size(report.size)}; '
                              f'{len(report.damaged)} damaged; {len(report.unsafe)} unsafe paths')
    return report


def _every_file(folder: Path) -> dict[str, str]:
    """{path: SHA-256} for every ordinary file under folder. compare_folders() walks the folders with this,
    not with your scan(), so a bug in scan() cannot hide a missing file from the comparison."""
    if not folder.is_dir():
        raise NotADirectoryError(f'{folder.as_posix()} is not a folder')
    found = {}
    for here, _, names in os.walk(folder):
        for name in names:
            path = Path(here) / name
            if path.is_file() and not path.is_symlink():
                found[path.relative_to(folder).as_posix()] = sha256_hex(path.read_bytes())
    return found


def compare_folders(a, b) -> dict[str, list[str]]:
    """Compare two folders file by file, by SHA-256: {'same': [...], 'different': [...], 'only_a': [...],
    'only_b': [...]}. The proof that a restore gave back exactly what was locked."""
    files_a, files_b = _every_file(Path(a)), _every_file(Path(b))
    result = {'same': [], 'different': [], 'only_a': sorted(files_a.keys() - files_b.keys()),
              'only_b': sorted(files_b.keys() - files_a.keys())}
    for rel in sorted(files_a.keys() & files_b.keys()):
        result['same' if files_a[rel] == files_b[rel] else 'different'].append(rel)
    return result
