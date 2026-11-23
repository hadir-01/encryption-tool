import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__
from .crypto import LockboxError, decrypt_file, encrypt_file

EXT = ".lbx"


def get_passphrase(args, confirm):
    # no --passphrase flag on purpose, it would show up in ps and shell history
    if args.passphrase_file:
        pw = Path(args.passphrase_file).read_bytes().rstrip(b"\r\n")
    elif "LOCKBOX_PASSPHRASE" in os.environ:
        pw = os.environ["LOCKBOX_PASSPHRASE"].encode()
    else:
        first = getpass.getpass("Passphrase: ")
        if confirm and getpass.getpass("Again: ") != first:
            raise LockboxError("passphrases don't match")
        pw = first.encode()
    if not pw:
        raise LockboxError("passphrase is empty")
    return pw


def default_output(action, src):
    if action == "encrypt":
        return src.with_name(src.name + EXT)
    if src.suffix == EXT:
        return src.with_suffix("")
    return src.with_name(src.name + ".decrypted")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="lockbox", description="encrypt files with a passphrase")
    parser.add_argument("--version", action="version", version="lockbox " + __version__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name)
        p.add_argument("file", type=Path)
        p.add_argument("-o", "--output", type=Path)
        p.add_argument("-f", "--force", action="store_true", help="overwrite output if it exists")
        p.add_argument("--passphrase-file", help="read the passphrase from this file")
    args = parser.parse_args(argv)

    src = args.file
    try:
        if not src.is_file():
            raise LockboxError(f"{src} is not a file")
        dst = args.output or default_output(args.action, src)
        if dst.resolve() == src.resolve():
            raise LockboxError("output is the same as input")
        pw = get_passphrase(args, confirm=args.action == "encrypt")
        if args.action == "encrypt":
            encrypt_file(src, dst, pw, args.force)
        else:
            decrypt_file(src, dst, pw, args.force)
    except LockboxError as e:
        print("lockbox:", e, file=sys.stderr)
        return 1
    except OSError as e:
        print("lockbox:", e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    print(f"{src} -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
