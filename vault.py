"""vault.py: Folder Vault on the command line.

    python vault.py lock data/company-docs my-vault        lock a whole folder into a new vault
    python vault.py verify my-vault                        open and check every file, writing nothing
    python vault.py restore my-vault restored              restore every file into a folder
    python vault.py compare data/company-docs restored     compare two folders file by file (SHA-256)
    python vault.py backup-key my-vault backups            copy the key file, and test the copy
    python vault.py rekey my-vault                         change the passphrase
    python vault.py info my-vault                          the key file's settings and the log, no passphrase

It asks for the passphrase without showing it. -p FILE reads it from the first line of a file instead, as the
practice commands do with data/passphrase.txt. Never type a passphrase into the command itself: it would stay
in your terminal's history. This file is done: your work is in keys.py and store.py.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from helpers import add_log, human_size
from keys import WrongPassphrase, backup_key_file, read_key_file, rekey
from store import Damaged, UnsafePath, compare_folders, lock_folder, restore_vault, verify_vault

MIN_PASSPHRASE = 12


def passphrase(file: str | None, confirm: bool, prompt: str = 'Passphrase: ') -> str:
    if file:
        lines = Path(file).read_text(encoding='utf-8').splitlines()
        text = lines[0] if lines else ''
    else:
        text = getpass.getpass(prompt)
        if confirm and getpass.getpass('Again:      ') != text:
            raise ValueError('the two passphrases are different')
    if confirm and len(text) < MIN_PASSPHRASE:
        raise ValueError(f'use a passphrase of at least {MIN_PASSPHRASE} characters: four or more random words '
                         'are best')
    return text


def show_problems(report) -> None:
    for message in report.damaged:
        print(f'  Damaged    {message}')
    for message in report.unsafe:
        print(f'  Unsafe     {message}')


def lock(args) -> int:
    report = lock_folder(args.folder, args.vault, passphrase(args.passphrase_file, confirm=True))
    vault = Path(args.vault).as_posix()
    print(f'Locked {report.files} files ({human_size(report.size)}) from {Path(args.folder).as_posix()} into '
          f'{vault}')
    print(f'  Keys       a new random data key, wrapped by your passphrase in {vault}/vault-key.json')
    print('  Files      each locked on its own under a random name, with a locked list: no names show')
    print(f'  Skipped    {", ".join(report.skipped) if report.skipped else "nothing: no links or other odd files"}')
    print(f'Back up the key file now: python vault.py backup-key {vault} backups')
    return 0


def verify(args) -> int:
    report = verify_vault(args.vault, passphrase(args.passphrase_file, confirm=False))
    vault = Path(args.vault).as_posix()
    if not report.damaged and not report.extra:
        print(f'{vault}: {report.files} of {report.files} files open, and every SHA-256 matches the manifest')
        return 0
    print(f'{vault}: {len(report.done)} of {report.files} files open and match')
    show_problems(report)
    for name in report.extra:
        print(f'  Unknown    objects/{name} is in no entry of the manifest')
    return 1


def restore(args) -> int:
    report = restore_vault(args.vault, args.folder, passphrase(args.passphrase_file, confirm=False), args.force)
    folder = Path(args.folder).as_posix()
    print(f'Restored {len(report.done)} of {report.files} files ({human_size(report.size)}) into {folder}')
    if not report.damaged and not report.unsafe:
        print('  Checked    every tag matched, and every SHA-256 matched the manifest')
        return 0
    show_problems(report)
    print('Nothing was written for those: a file that fails a check never comes out, not even in part.')
    return 1


def compare(args) -> int:
    a, b = Path(args.a).as_posix(), Path(args.b).as_posix()
    result = compare_folders(args.a, args.b)
    same = len(result['same'])
    if same and not (result['different'] or result['only_a'] or result['only_b']):
        print(f'{a} and {b}: {same} files in each, and all {same} have the same SHA-256')
        return 0
    print(f'{a} and {b}: {same} the same, {len(result["different"])} different, {len(result["only_a"])} only in '
          f'{a}, {len(result["only_b"])} only in {b}')
    for label, key in [('Different', 'different'), (f'Only in {a}', 'only_a'), (f'Only in {b}', 'only_b')]:
        for rel in result[key]:
            print(f'  {label}: {rel}')
    return 1


def backup_key(args) -> int:
    key = Path(args.vault) / 'vault-key.json'
    copy, digest = backup_key_file(key, args.folder, passphrase(args.passphrase_file, confirm=False))
    add_log(args.vault, 'backup', f'a tested copy of vault-key.json, SHA-256 {digest[:8]}')
    print(f'Backed up {key.as_posix()} to {copy.as_posix()}')
    print(f'  SHA-256    {digest}')
    print('  Tested     the copy has the same SHA-256 as the key file, and opens with this passphrase')
    print('Keep the copy off this computer, such as on a USB stick: without a key file, a vault is lost.')
    return 0


def change(args) -> int:
    key = Path(args.vault) / 'vault-key.json'
    old = passphrase(args.passphrase_file, confirm=False, prompt='Old passphrase: ')
    new = passphrase(args.new_passphrase_file, confirm=True, prompt='New passphrase: ')
    if new == old:
        raise ValueError('the new passphrase is the same as the old one')
    rekey(key, old, new)
    add_log(args.vault, 'rekey', 'the same data key, wrapped with a new passphrase')
    print(f'Changed the passphrase of {key.as_posix()}')
    print('  Data key   the same key, wrapped again with a new salt and nonce: no locked file changed')
    print('  Backups    older key file copies still open with the old passphrase: back up the new one too')
    return 0


def info(args) -> int:
    vault = Path(args.vault)
    data = read_key_file(vault / 'vault-key.json')
    kdf = data['kdf']
    objects = [p for p in (vault / 'objects').iterdir() if p.suffix == '.bin'] if (vault / 'objects').is_dir() else []
    print(f'{vault.as_posix()}: a Folder Vault, format {data["version"]}, made {data["created"]}')
    print(f'  Vault id   {data["vault_id"]}')
    print(f'  Wrapping   scrypt, N={kdf["n"]:,}, r={kdf["r"]}, p={kdf["p"]}: '
          f'{128 * kdf["n"] * kdf["r"] // 2 ** 20} MB of memory for each try of a passphrase')
    print(f'  Data key   {len(data["wrap"]["key"]) // 2} bytes wrapped with {data["wrap"]["cipher"]}: '
          'the 32-byte key and its 16-byte tag')
    print(f'  Objects    {len(objects)} locked files, {human_size(sum(p.stat().st_size for p in objects))}')
    log = vault / 'log.txt'
    if log.exists():
        print('Log:')
        for line in log.read_text(encoding='utf-8').splitlines()[-args.lines:]:
            print(f'  {line}')
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Lock whole folders into a vault, and restore them exactly.')
    commands = parser.add_subparsers(dest='command', required=True)
    specs = {'lock': ('lock a folder into a new vault', ['folder', 'vault']),
             'verify': ('open and check every file, writing nothing', ['vault']),
             'restore': ('restore every file into a folder', ['vault', 'folder']),
             'compare': ('compare two folders file by file', ['a', 'b']),
             'backup-key': ('copy the key file into a folder, and test the copy', ['vault', 'folder']),
             'rekey': ('change the passphrase', ['vault']),
             'info': ("show the key file's settings and the log", ['vault'])}
    for name, (about, places) in specs.items():
        cmd = commands.add_parser(name, help=about, description=about)
        for place in places:
            cmd.add_argument(place)
        if name not in ('compare', 'info'):
            cmd.add_argument('-p', '--passphrase-file', help='read the passphrase from the first line of this file')
        if name == 'rekey':
            cmd.add_argument('--new-passphrase-file', help='read the new passphrase from the first line of this file')
        if name == 'restore':
            cmd.add_argument('--force', action='store_true', help='replace files that are already in the folder')
        if name == 'info':
            cmd.add_argument('--lines', type=int, default=10, help='how many lines of the log to show (default 10)')
    args = parser.parse_args(argv)
    verb = {'lock': 'lock', 'verify': 'check the vault', 'restore': 'restore', 'compare': 'compare',
            'backup-key': 'back up the key file', 'rekey': 'change the passphrase',
            'info': 'read the vault'}[args.command]
    run = {'lock': lock, 'verify': verify, 'restore': restore, 'compare': compare, 'backup-key': backup_key,
           'rekey': change, 'info': info}[args.command]
    try:
        return run(args)
    except WrongPassphrase as err:
        print(f'Cannot open the vault: {str(err).rstrip(".")}.')
    except Damaged as err:
        print(f'Cannot open the vault: {str(err).rstrip(".")}.')
    except UnsafePath as err:
        print(f'Cannot lock: {str(err).rstrip(".")}. Folder Vault could not restore it safely: rename it first.')
    except FileExistsError as err:
        print(f'Not saved: {str(err).rstrip(".")}.')
        print('Choose another folder' + (', or add --force to replace the files in it.' if args.command == 'restore'
                                          else '.'))
    except NotADirectoryError as err:
        print(f'Cannot {verb}: {str(err).rstrip(".")}.')
    except FileNotFoundError as err:
        if err.filename:
            print(f'Cannot {verb}: there is nothing at {Path(err.filename).as_posix()}.')
        else:
            print(f'Cannot {verb}: {str(err).rstrip(".")}.')
    except OSError as err:                          # such as a file that another program has open
        where = Path(err.filename2 or err.filename or '.').as_posix()
        print(f'Cannot {verb}: {(err.strerror or str(err)).rstrip(".")} ({where}).')
    except ValueError as err:
        print(f'Cannot {verb}: {str(err).rstrip(".")}.')
    return 1


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
