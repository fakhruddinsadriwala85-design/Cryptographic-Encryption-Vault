# Folder Vault

A command-line vault that locks whole folders with AES-256-GCM under a key wrapped by a passphrase with scrypt, keeps tested backups of its key file, and restores every file exactly or not at all.

**Built for:** Workora Cyber Security, Task 6 (Cryptographic Encryption Vault)

![The tool running in a terminal](screenshot.png)

![Key Backup and Rekey](screenshot-keys.png)

![All 16 Checks Passed](screenshot-checks.png)

## What it does

- Locks every file in a folder and all its folders, each on its own with AES-256-GCM, a new random nonce and its path as associated data
- Two keys: a random 256-bit data key locks the files, and a key made from the passphrase with scrypt (128 MB of memory a try) locks the data key
- Shows no file names: random object names and a locked list of files
- Restores only files that pass their tag and their SHA-256, and only inside the chosen folder: a changed, swapped or escaping file is never written
- Backs up the key file and tests the copy, and changes the passphrase separately without touching a locked file
- Keeps a log of every lock, check, restore, key backup and passphrase change, with counts and no file names

## Run it

1. Install Python 3.10 or newer.
2. Make a virtual environment and turn it on: `python -m venv .venv`, then `.venv\Scripts\activate` on Windows or `source .venv/bin/activate` on macOS and Linux.
3. Install the package: `pip install -r requirements.txt`.
4. Lock the practice folder: `python vault.py lock data/company-docs my-vault -p data/passphrase.txt`.
5. Restore it and compare the two folders: `python vault.py restore my-vault restored -p data/passphrase.txt`, then `python vault.py compare data/company-docs restored`.
6. Back up the key file: `python vault.py backup-key my-vault backups -p data/passphrase.txt`.
7. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- Manually tested locking, restoring, SHA-256 comparison, wrong-passphrase rejection, key backups and passphrase changes. Also tested the broken vault, which restored 9 files and refused 3 damaged or swapped files.

## Passphrases and keys

The practice passphrases are in data/passphrase.txt and data/new-passphrase.txt only so that the commands run without typing, and every practice file is made up. Without -p, Folder Vault asks for the passphrase and shows nothing as you type. A real passphrase never goes on the command line, in a file next to the vault, or on GitHub, and real vaults and key file backups stay off GitHub too.

- Data key: A random 256-bit key used to encrypt files.
- Passphrase: Used with scrypt to protect the data key.
- Key file: Stores the protected data key.
- Backups: Tested copies of the key file.

## What this project taught me

I learned how AES-256-GCM encrypts files and how scrypt protects encryption keys. Implementing file integrity checks and safe file restoration was challenging. I would like to improve this project with a graphical interface in the future.
