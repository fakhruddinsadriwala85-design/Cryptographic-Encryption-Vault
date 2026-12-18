"""check.py: checks your code the way a reviewer would.

    python check.py

Each line says PASS or FAIL, and a FAIL line says what came back instead. It loads your files fresh every
time, so run it after each TODO. Checks that write files work in a temporary copy of the practice data,
so your own files stay as they are. You do not need to change this file.
"""
from __future__ import annotations

import builtins
import contextlib
import getpass
import importlib
import io
import os
import re
import shutil
import sys
import tempfile
import threading
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True          # no __pycache__ folders from the checks
OUT = sys.stdout                         # the terminal: your code's own prints are hidden during a check
LIMIT = 30                               # seconds one check may take
CHECKS: list[tuple[str, object]] = []
results: list[bool] = []


def no_typing(*args, **kwargs):
    raise EOFError('check.py cannot type into input() or getpass(): call them only inside main()')


builtins.input = no_typing
getpass.getpass = no_typing


class Skip(Exception):
    pass


class TooSlow(Exception):
    """A check ran past LIMIT (not Python's TimeoutError, which your own code may raise)."""


def check(name: str):
    """Register a check. Checks run in the order they are written."""
    def register(fn):
        CHECKS.append((name, fn))
        return fn
    return register


def expect(condition, message: str):
    if not condition:
        raise AssertionError(message)


def needs(value, what: str):
    if value is None:
        raise Skip(f'skipped: {what} did not work, so this cannot be tested yet')
    return value


def load(name: str):
    """Import one of your files fresh, so every check sees your latest code."""
    for loaded in [m for m in sys.modules if m == name or m.startswith(name + '.')]:
        del sys.modules[loaded]
    importlib.invalidate_caches()
    return importlib.import_module(name)


def workdir() -> Path:
    """A fresh temporary folder with a copy of data/, for checks that write files."""
    folder = Path(tempfile.mkdtemp(prefix='check-'))
    if (HERE / 'data').is_dir():
        shutil.copytree(HERE / 'data', folder / 'data')
    return folder


def short(value, size: int = 70) -> str:
    text = repr(value)
    return text if len(text) <= size else text[:size - 3] + '...'


def not_installed(err: BaseException) -> bool:
    """True when err is a missing package that requirements.txt lists (so pip install is the fix)."""
    path = HERE / 'requirements.txt'
    if not isinstance(err, ModuleNotFoundError) or not err.name or not path.exists():
        return False
    listed = {re.split(r'[<>=!~;\[\s]', line.strip(), maxsplit=1)[0].lower().replace('-', '_')
              for line in path.read_text(encoding='utf-8').splitlines() if line.strip() and line[0] != '#'}
    return err.name.split('.')[0].lower() in listed


def explain(err: BaseException) -> str:
    if isinstance(err, NotImplementedError):
        return f'not written yet: {err}' if str(err) else 'not written yet'
    if isinstance(err, (AssertionError, Skip, TooSlow)):
        return str(err)
    if not_installed(err):
        return f'{err}: turn on .venv, then run pip install -r requirements.txt'
    if isinstance(err, SyntaxError) and err.filename:
        return f'SyntaxError: {err.msg} ({Path(err.filename).name}, line {err.lineno})'
    frames = [f for f in traceback.extract_tb(err.__traceback__)
              if Path(f.filename).resolve().parent == HERE and Path(f.filename).name != 'check.py']
    where = f' ({Path(frames[-1].filename).name}, line {frames[-1].lineno})' if frames else ''
    return f'{type(err).__name__}: {err}{where}'


def run_one(fn) -> BaseException | None:
    """Run one check with a time limit."""
    outcome: list[BaseException | None] = []

    def target():
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fn()
            outcome.append(None)
        except BaseException as err:  # noqa: BLE001  (a check reports every kind of error)
            outcome.append(err)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(LIMIT)
    if worker.is_alive():
        return TooSlow(f'still running after {LIMIT} seconds: look for a loop that never ends')
    return outcome[0]


def say(text: str = ''):
    OUT.write(text + '\n')


# ---------------------------------------------------------------- the checks for this task
# The checks for Task 6: Folder Vault. They use a small scrypt N so they run in seconds, and they write only
# in temporary folders, with copies of data/, so your own files and vaults stay as they are.
import hashlib
import json
import os

DATA = HERE / 'data'
DOCS = DATA / 'company-docs'
FAST = 2 ** 14
WORDS = 'tiger lamp river stone'
FILES = ['README.txt', 'archive/2025/q4/summary.txt', 'archive/render-cache.bin', 'design/logo.png',
         'design/palette.json', 'finance/budget-2026.csv', 'finance/invoices/INV-2026-0042.txt',
         'finance/invoices/INV-2026-0043.txt', 'hr/leave-policy.md', 'hr/onboarding-checklist.md',
         'notes/2026-11-18-standup.txt', 'notes/empty.txt']
BROKEN = ['finance/budget-2026.csv', 'hr/leave-policy.md', 'notes/2026-11-18-standup.txt']
DATA_KEY = bytes(range(32))


def k():
    return load('keys')


def s():
    return load('store')


def practice_passphrase():
    return (DATA / 'passphrase.txt').read_text(encoding='utf-8').splitlines()[0]


def raises(kind, fn, what: str, path: str | None = None):
    """Run fn(); it must raise kind (with path in its message, if given) and hide the error it replaced."""
    try:
        fn()
    except NotImplementedError:
        raise
    except kind as err:
        if path is not None:
            expect(path in str(err), f'{what}: the message should name the path, got {short(str(err), 80)}')
        expect(err.__suppress_context__ or err.__context__ is None,
               f'{what}: end the raise line with "from None", so the old error is not shown too')
        return
    except Exception as err:
        raise AssertionError(f'{what}: expected {kind.__name__}, got {type(err).__name__}: {short(str(err), 60)}')
    raise AssertionError(f'{what} should raise {kind.__name__}')


@check('The practice files are there: 12 documents, two passphrases and two vaults (done for you)')
def _():
    missing = [name for name in FILES if not DOCS.joinpath(*name.split('/')).is_file()]
    expect(not missing, f'missing from data/company-docs: {short(missing)}')
    for name in ['passphrase.txt', 'new-passphrase.txt']:
        expect((DATA / name).is_file(), f'data/{name} is missing')
    for vault in ['practice-vault', 'broken-vault']:
        expect((DATA / vault / 'vault-key.json').is_file() and (DATA / vault / 'manifest.bin').is_file(),
               f'data/{vault} is missing its vault-key.json or manifest.bin')
        expect(len(list((DATA / vault / 'objects').glob('*.bin'))) == 12, f'data/{vault}/objects should hold 12 files')


@check('write_atomic(), read_key_file(), key_aad() and compare_folders() (done for you)')
def _():
    helpers, keys, store = load('helpers'), k(), s()
    target = workdir() / 'saved.txt'
    helpers.write_atomic(target, b'one')
    expect(target.read_bytes() == b'one' and not target.with_name('saved.txt.part').exists(), 'write_atomic() changed')
    info = keys.read_key_file(DATA / 'practice-vault' / 'vault-key.json')
    expect(info['kdf']['n'] == 2 ** 17 and len(info['vault_id']) == 32, 'read_key_file() or the practice vault changed')
    expect(keys.key_aad(info).startswith(b'folder-vault 1 '), 'key_aad() changed')
    try:
        keys.read_key_file(DOCS / 'README.txt')
        raise AssertionError('read_key_file() should refuse a file that is not a key file')
    except ValueError:
        pass
    same = store.compare_folders(DOCS, DOCS)
    expect(len(same['same']) == 12 and not same['different'], 'compare_folders() changed')


@check('derive_kek(): the same key as hashlib.scrypt(), and another one for another salt')
def _():
    keys = k()
    got = keys.derive_kek(WORDS, bytes(16), FAST, 8, 1)
    expect(isinstance(got, bytes) and len(got) == 32, f'expected 32 bytes, got {short(got)}')
    want = hashlib.scrypt(WORDS.encode(), salt=bytes(16), n=FAST, r=8, p=1, maxmem=2 ** 26, dklen=32)
    expect(got == want, 'derive_kek() should give the same 32 bytes as hashlib.scrypt() with the same settings: '
                        'use Scrypt(salt=salt, length=KEY_SIZE, n=n, r=r, p=p)')
    expect(keys.derive_kek(WORDS, b'x' * 16, FAST, 8, 1) != got, 'another salt should make another key')
    expect(keys.derive_kek(WORDS + '!', bytes(16), FAST, 8, 1) != got, 'another passphrase should make another key')
    one = keys.derive_kek('caf' + chr(0xE9) + ' at noon', bytes(16), FAST, 8, 1)
    two = keys.derive_kek('cafe' + chr(0x301) + ' at noon', bytes(16), FAST, 8, 1)
    expect(one == two, 'two ways of typing the same accented letter gave two keys: normalise to NFC first')


@check('derive_kek(): refuses an empty passphrase, a short salt and odd settings, at once')
def _():
    keys = k()
    cases = [('', bytes(16), FAST, 8, 1, 'an empty passphrase'), (WORDS, bytes(8), FAST, 8, 1, 'an 8-byte salt'),
             (WORDS, bytes(16), 3 * 2 ** 13, 8, 1, 'N = 24,576, not a power of 2'),
             (WORDS, bytes(16), 2 ** 10, 8, 1, 'N = 1,024, below MIN_N'), (WORDS, bytes(16), FAST, 0, 1, 'r = 0'),
             (WORDS, bytes(16), FAST, 8, 9, 'p = 9'), (WORDS, bytes(16), 2 ** 30, 8, 1, 'N = 2**30 (1 TB of memory)')]
    for passphrase, salt, n, r, p, what in cases:
        try:
            keys.derive_kek(passphrase, salt, n, r, p)
        except ValueError:
            continue
        except NotImplementedError:
            raise
        except Exception as err:
            raise AssertionError(f'{what}: expected ValueError, got {type(err).__name__}: {short(str(err), 50)}')
        raise AssertionError(f'{what} should raise ValueError')


@check('wrap_key(): every field of the key file, a new salt and nonce each time, no secret')
def _():
    keys = k()
    info = keys.wrap_key(DATA_KEY, WORDS, 'ab' * 16, FAST)
    try:
        text = json.dumps(info)
    except TypeError:
        raise AssertionError('the key file must be plain JSON: write every byte value as hex text (.hex())') from None
    expect(isinstance(info, dict) and info.get('format') == 'folder-vault' and info.get('version') == 1
           and info.get('vault_id') == 'ab' * 16 and 'created' in info,
           f'format, version, vault_id or created: {short(info, 100)}')
    kdf, wrap = info.get('kdf', {}), info.get('wrap', {})
    expect((kdf.get('name'), kdf.get('n'), kdf.get('r'), kdf.get('p')) == ('scrypt', FAST, 8, 1),
           f"expected kdf name scrypt, n {FAST}, r 8, p 1, got {short(kdf, 100)}")
    expect(len(bytes.fromhex(kdf.get('salt', ''))) == 16 and len(bytes.fromhex(wrap.get('nonce', ''))) == 12,
           'the salt should be 16 bytes and the nonce 12, written as hex')
    expect(wrap.get('cipher') == 'AES-256-GCM' and len(bytes.fromhex(wrap.get('key', ''))) == 48,
           "wrap['key'] should be 48 bytes as hex: the 32-byte data key and the 16-byte tag")
    expect(DATA_KEY.hex() not in text and WORDS not in text, 'the key file holds the data key or the passphrase')
    again = keys.wrap_key(DATA_KEY, WORDS, 'ab' * 16, FAST)
    expect(again['kdf']['salt'] != kdf['salt'] and again['wrap']['nonce'] != wrap['nonce'],
           'wrapping twice gave the same salt or nonce: make new ones with secrets.token_bytes() each time')
    try:
        keys.wrap_key(bytes(16), WORDS, 'ab' * 16, FAST)
        raise AssertionError('a 16-byte data key should raise ValueError')
    except ValueError:
        pass


@check('unwrap_key(): gives the data key back, and opens data/practice-vault/vault-key.json')
def _():
    keys, store = k(), s()
    info = keys.wrap_key(DATA_KEY, WORDS, 'cd' * 16, FAST)
    got = keys.unwrap_key(info, WORDS)
    expect(got == DATA_KEY, f'expected the data key back, got {short(got)}')
    practice = keys.read_key_file(DATA / 'practice-vault' / 'vault-key.json')
    try:
        key = keys.unwrap_key(practice, practice_passphrase())
    except keys.WrongPassphrase:
        raise AssertionError('data/practice-vault/vault-key.json does not open with data/passphrase.txt: '
                             'wrap and unwrap with key_aad(info) as the associated data, as the guide '
                             'shows') from None
    files = store.read_manifest(DATA / 'practice-vault', key, practice['vault_id'])
    expect(len(files) == 12, f'the practice manifest should list 12 files, got {len(files)}')


@check('unwrap_key(): a wrong passphrase or a changed key file is WrongPassphrase')
def _():
    keys = k()
    info = keys.wrap_key(DATA_KEY, WORDS, 'cd' * 16, FAST)
    other_id = dict(info, vault_id='ce' + info['vault_id'][2:])
    other_n = dict(info, kdf=dict(info['kdf'], n=2 * FAST))
    key = bytearray.fromhex(info['wrap']['key'])
    key[3] ^= 1
    other_key = dict(info, wrap=dict(info['wrap'], key=key.hex()))
    for what, data, passphrase in [('a wrong passphrase', info, WORDS + 'x'),
                                   ('a changed vault id', other_id, WORDS), ('a changed N', other_n, WORDS),
                                   ('one changed byte of the wrapped key', other_key, WORDS)]:
        raises(keys.WrongPassphrase, lambda: keys.unwrap_key(data, passphrase), what)


@check('scan(): every file in data/company-docs, in all its folders, as sorted paths with /')
def _():
    files, skipped = s().scan(DOCS)
    expect(isinstance(files, list) and all(isinstance(f, str) for f in files),
           f'scan() should return two lists of str paths, got {short(files)}')
    expect(not any('\\' in f for f in files),
           f'use / between the parts, as Path.as_posix() gives them: {short(files[:2])}')
    expect(files == sorted(files), 'return the paths sorted: sorted(files)')
    expect(files == FILES, f'expected the 12 files {short(FILES, 90)}, got {short(files, 120)}')
    expect(skipped == [], f'nothing in data/company-docs should be skipped, got {short(skipped)}')


@check('scan(): links are skipped and listed, and a file in place of a folder is refused')
def _():
    store = s()
    folder = workdir() / 'tree'
    (folder / 'a' / 'b').mkdir(parents=True)
    (folder / 'a' / 'b' / 'x.txt').write_text('x', encoding='utf-8')
    (folder / 'top.txt').write_text('top', encoding='utf-8')
    try:
        os.symlink(folder / 'top.txt', folder / 'link.txt')
        os.symlink(folder / 'a', folder / 'linked-folder', target_is_directory=True)
        links = True
    except (OSError, NotImplementedError):          # Windows lets only some users make links
        links = False
    files, skipped = store.scan(folder)
    expect(files == ['a/b/x.txt', 'top.txt'], f"expected ['a/b/x.txt', 'top.txt'], got {short(files, 100)}")
    if links:
        expect(skipped == ['link.txt', 'linked-folder'], f"expected the two links skipped, got {short(skipped, 100)}")
    try:
        store.scan(folder / 'top.txt')
        raise AssertionError('scan() of a file should raise NotADirectoryError')
    except NotADirectoryError:
        pass


@check('seal(): a nonce, the locked data and a tag, a new nonce each time; unseal() opens it')
def _():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    store = s()
    data = b'month,team,item,amount_inr\n2026-01,studio,rent,64000\n'
    blob = store.seal(DATA_KEY, 'finance/budget.csv', data)
    expect(isinstance(blob, bytes) and len(blob) == 12 + len(data) + 16,
           f'expected 12 + {len(data)} + 16 bytes, got {len(blob) if isinstance(blob, bytes) else short(blob)}')
    expect(b'studio' not in blob, 'the data shows in the locked bytes: lock it with AESGCM')
    expect(store.seal(DATA_KEY, 'finance/budget.csv', data)[:12] != blob[:12], 'a new random nonce each time')
    try:
        plain = AESGCM(DATA_KEY).decrypt(blob[:12], blob[12:], b'file:finance/budget.csv')
    except Exception:
        raise AssertionError('use the nonce first, and path_aad(path) as the associated data') from None
    expect(plain == data, 'the locked data does not open to the original')
    expect(store.unseal(DATA_KEY, 'finance/budget.csv', blob) == data, 'unseal() should give the data back')
    empty = store.seal(DATA_KEY, 'notes/empty.txt', b'')
    expect(store.unseal(DATA_KEY, 'notes/empty.txt', empty) == b'', 'an empty file should lock and open too')


@check('unseal(): a changed byte, a swapped file or the wrong key is Damaged, naming the path')
def _():
    store = s()
    path = 'hr/leave-policy.md'
    blob = store.seal(DATA_KEY, path, b'18 days of paid leave a year\n')
    changed = bytearray(blob)
    changed[15] ^= 1
    raises(store.Damaged, lambda: store.unseal(DATA_KEY, path, bytes(changed)), 'one changed byte', path)
    raises(store.Damaged, lambda: store.unseal(DATA_KEY, 'notes/standup.txt', blob), 'a file swapped in from '
           'another path', 'notes/standup.txt')
    raises(store.Damaged, lambda: store.unseal(bytes(32), path, blob), 'another data key', path)
    raises(store.Damaged, lambda: store.unseal(DATA_KEY, path, blob[:20]), 'a locked file cut to 20 bytes', path)


@check('safe_target(): ordinary paths stay inside the folder, with spaces and deep folders')
def _():
    store = s()
    root = workdir() / 'out'
    root.mkdir()
    for path in ['README.txt', 'hr/onboarding checklist.md', 'archive/2025/q4/summary.txt', '..hidden', 'v1..v2.txt']:
        try:
            got = store.safe_target(root, path)
        except store.UnsafePath:
            raise AssertionError(f"{path!r} was refused, but it is an ordinary name: refuse a part only when it is "
                                 "exactly '', '.' or '..'") from None
        want = root.resolve().joinpath(*path.split('/'))
        expect(got == want, f'{path!r}: expected {short(str(want), 60)}, got {short(str(got), 60)}')


@check('safe_target(): refuses every path that could land outside the folder')
def _():
    store = s()
    folder = workdir()
    root, outside = folder / 'out', folder / 'outside'
    root.mkdir()
    outside.mkdir()
    for path in ['', '../outside.txt', 'notes/../../outside.txt', '/etc/passwd', 'C:/Windows/win.ini',
                 'C:outside.txt', 'notes\\..\\..\\outside.txt', 'notes//x.txt', './x.txt', 'notes/.', 'a.txt:hidden']:
        try:
            store.safe_target(root, path)
        except store.UnsafePath:
            continue
        except NotImplementedError:
            raise
        except Exception as err:
            raise AssertionError(f'{path!r}: expected UnsafePath, got {type(err).__name__}: {short(str(err), 50)}')
        raise AssertionError(f'{path!r} should raise UnsafePath')
    try:
        os.symlink(outside, root / 'docs', target_is_directory=True)
    except (OSError, NotImplementedError):
        return
    try:
        store.safe_target(root, 'docs/x.txt')
    except store.UnsafePath:
        return
    raise AssertionError("'docs/x.txt', where docs is a link out of the folder, should raise UnsafePath: resolve() it")


@check('Lock and restore data/company-docs: all 12 files come back exactly, no name shows')
def _():
    store = s()
    folder = workdir()
    vault, out = folder / 'vault', folder / 'restored'
    report = store.lock_folder(DOCS, vault, WORDS, FAST)
    expect(report.files == 12, f'lock_folder() locked {report.files} files, not 12')
    everything = b''.join(p.read_bytes() for p in vault.rglob('*') if p.is_file())
    for word in [b'budget', b'standup', b'Tidewater', b'onboarding']:
        expect(word not in everything, f'{word.decode()} shows in the vault: every file and the list must be locked')
    back = store.restore_vault(vault, out, WORDS)
    expect(len(back.done) == 12 and not back.damaged and not back.unsafe,
           f'restored {len(back.done)} of 12; damaged {short(back.damaged)}; unsafe {short(back.unsafe)}')
    result = store.compare_folders(DOCS, out)
    expect(len(result['same']) == 12, f'compare_folders(): {short(result, 120)}')
    late = [name for name in FILES if abs(DOCS.joinpath(*name.split('/')).stat().st_mtime
                                          - out.joinpath(*name.split('/')).stat().st_mtime) > 2]
    expect(not late, f'these came back with other times: {short(late)}')


@check('The practice vault restores exactly; the broken vault gives back 9 files and refuses 3')
def _():
    store = s()
    folder = workdir()
    copy = folder / 'data'
    back = store.restore_vault(copy / 'practice-vault', folder / 'practice-out', practice_passphrase())
    result = store.compare_folders(DOCS, folder / 'practice-out')
    expect(len(back.done) == 12, f'practice-vault: restored {len(back.done)} of 12; first problem: '
                                 f'{short((back.damaged + back.unsafe)[:1], 90)}')
    changed = result['different'] + result['only_a'] + result['only_b']
    expect(not changed, f'practice-vault restored, but these differ from data/company-docs: {short(changed, 80)}. '
                        'Was a practice file changed? Unzip the kit again for the originals')
    out = folder / 'broken-out'
    back = store.restore_vault(copy / 'broken-vault', out, practice_passphrase())
    expect(sorted(back.done) == sorted(set(FILES) - set(BROKEN)),
           f'broken-vault: expected 9 files restored, got {len(back.done)}: {short(back.done, 90)}')
    expect(len(back.damaged) == 3 and all(any(path in m for m in back.damaged) for path in BROKEN),
           f'broken-vault: expected 3 damaged ({short(BROKEN, 80)}), got {short(back.damaged, 120)}')
    expect(not out.joinpath('finance', 'budget-2026.csv').exists(), 'a damaged file must not be written at all')


@check('rekey() changes the passphrase and no locked file; a key file backup opens')
def _():
    keys, store = k(), s()
    folder = workdir()
    vault = folder / 'vault'
    store.lock_folder(DOCS, vault, WORDS, FAST)
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (vault / 'objects').iterdir()}
    keys.rekey(vault / 'vault-key.json', WORDS, 'a whole new passphrase')
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (vault / 'objects').iterdir()}
    expect(before == after, 'rekey() changed the locked files: it should only wrap the same data key again')
    raises(keys.WrongPassphrase, lambda: keys.unwrap_key(keys.read_key_file(vault / 'vault-key.json'), WORDS),
           'the old passphrase after rekey')
    expect(len(store.verify_vault(vault, 'a whole new passphrase').done) == 12, 'the new passphrase should open all 12')
    copy, digest = keys.backup_key_file(vault / 'vault-key.json', folder / 'backups', 'a whole new passphrase')
    expect(copy.read_bytes() == (vault / 'vault-key.json').read_bytes(), 'the backup differs from the key file')

# ---------------------------------------------------------------- run them
if __name__ == '__main__':
    say('Checking your code\n')
    for name, fn in CHECKS:
        err = run_one(fn)
        results.append(err is None)
        say(f'  {"PASS" if err is None else "FAIL"}  {name}')
        if err is not None:
            say(f'        {explain(err)}')
    passed = sum(results)
    say(f'\n{passed} of {len(results)} checks passed.')
    if passed == len(results):
        say('Your code does everything the checker tests. Now work through the test plan in the guide.')
    OUT.flush()
    os._exit(0 if passed == len(results) else 1)
