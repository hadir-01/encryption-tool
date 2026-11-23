# lockbox

A small command-line tool that encrypts a file with a passphrase. Built for Linux, short enough to read in one sitting.

- **AES-256-GCM** for encryption and integrity, in 64 KiB chunks, so large files never need to fit in memory
- **scrypt** turns your passphrase into the key (memory-hard, slows down guessing)
- **Tamper-evident**: a wrong passphrase, a changed byte, reordered chunks or a file cut short all fail with a clear error
- **No half-written output**: results go to a private temp file and are renamed only after everything checks out
- **No passphrase on the command line**, so it never shows up in `ps` or shell history

## Install

Needs Python 3.9+ and the [`cryptography`](https://pypi.org/project/cryptography/) package.

```bash
git clone https://github.com/hadir-01/encryption-tool.git
cd encryption-tool
python3 -m venv .venv && . .venv/bin/activate
pip install .
```

## Use

```bash
# Encrypt: creates report.pdf.lbx (asks for a passphrase twice)
lockbox encrypt report.pdf

# Decrypt: creates report.pdf
lockbox decrypt report.pdf.lbx

# Choose the output name, or overwrite an existing file
lockbox encrypt notes.txt -o vault/notes.enc
lockbox decrypt vault/notes.enc -o notes.txt --force
```

For scripts, give the passphrase through a file or an environment variable instead of typing it:

```bash
lockbox encrypt data.db --passphrase-file ~/.secrets/lockbox.pass
LOCKBOX_PASSPHRASE='...' lockbox decrypt data.db.lbx
```

Your original file is never deleted or changed. Remove it yourself once you have checked the decrypted copy.

## How it works

```
file ──► scrypt(passphrase, random salt) ──► 256-bit key
          │
          ├─ split into 64 KiB chunks
          └─ each chunk: AES-256-GCM, unique nonce, header as authenticated data
```

The nonce of each chunk contains its position and a "this is the last chunk" flag. That is what lets lockbox notice reordered or cut-off files, not only changed bytes. The exact byte layout is in [docs/FORMAT.md](docs/FORMAT.md).

## Limits (please read)

lockbox is a learning project, written to understand file encryption properly. It has not been audited by anyone.

- Anyone who guesses your passphrase can read the file. Use a long one.
- The file size is visible (original size plus 31 bytes of header and 16 bytes per 64 KiB chunk), and so is the file name you give the output.
- It does not securely wipe the original file and cannot promise to on modern disks.
- Keys live in Python memory while the program runs.

More detail in [docs/SECURITY.md](docs/SECURITY.md).

## Develop

```bash
pip install -e '.[test]'
pytest
```

The tests cover empty files, chunk-boundary sizes, wrong passphrases, tampering, truncation, reordering and the command-line behavior.

## License

MIT. See [LICENSE](LICENSE).
