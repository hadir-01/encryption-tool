# encryption-tool

Command line tool for encrypting files on Linux. You give it a file and a passphrase, it gives you an encrypted `.lbx` file. The command is called `lockbox`.

It uses AES-256-GCM, and the key comes from your passphrase through scrypt. Big files are fine because it works in 64 KB pieces.

## Install

Needs Python 3.9+ and the `cryptography` package.

```
python3 -m venv .venv
. .venv/bin/activate
pip install .
```

## Use

```
lockbox encrypt report.pdf        # makes report.pdf.lbx
lockbox decrypt report.pdf.lbx    # makes report.pdf

lockbox encrypt notes.txt -o notes.enc
lockbox decrypt notes.enc -o notes.txt --force
```

It asks for the passphrase (twice when encrypting). For scripts you can use a file or an environment variable:

```
lockbox encrypt data.db --passphrase-file ~/pass.txt
LOCKBOX_PASSPHRASE=... lockbox decrypt data.db.lbx
```

There is no `--passphrase` option because anything typed on the command line stays in your shell history.

The original file is never touched or deleted. It won't overwrite an existing file unless you use `--force`.

## How it works

The passphrase and a random salt go through scrypt to make a 256-bit key. The file is cut into 64 KB chunks and each chunk is encrypted with AES-GCM. The nonce has the chunk number and a flag for the last chunk, so if someone reorders chunks or cuts the end off the file, decryption fails instead of giving you wrong data. The header is authenticated too.

Output goes to a temp file and is renamed only when everything checked out, so a wrong passphrase never leaves a half-written file.

File layout is in [docs/format.md](docs/format.md).

## Things to know

- A weak passphrase is still weak. scrypt only makes guessing slower.
- File size is not hidden.
- It doesn't wipe the original file.
- Nobody has audited this. For anything serious use age or gpg.
- I tested on Windows with Python 3.12 only. Linux is the target but I haven't run the tests there yet.

## Tests

```
pip install -e ".[test]"
pytest
```
