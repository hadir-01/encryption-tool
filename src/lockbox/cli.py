"""Command-line interface: `lockbox encrypt|decrypt FILE`."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__
from .crypto import LockboxError, decrypt_file, encrypt_file

SUFFIX = ".lbx"
ENV_VAR = "LOCKBOX_PASSPHRASE"


def _read_passphrase(args: argparse.Namespace, confirm: bool) -> bytes:
    """Passphrase sources, in order: file, environment variable, prompt.

    There is deliberately no --passphrase option: command-line arguments are
    visible to other users through `ps` and end up in shell history.
    """
    if args.passphrase_file:
        data = Path(args.passphrase_file).read_bytes().rstrip(b"\r\n")
    elif ENV_VAR in os.environ:
        data = os.environ[ENV_VAR].encode()
    else:
        first = getpass.getpass("Passphrase: ")
        if confirm and getpass.getpass("Repeat passphrase: ") != first:
            raise LockboxError("passphrases do not match")
        data = first.encode()
    if not data:
        raise LockboxError("passphrase must not be empty")
    return data


def _default_output(action: str, src: Path) -> Path:
    if action == "encrypt":
        return src.with_name(src.name + SUFFIX)
    if src.suffix == SUFFIX:
        return src.with_suffix("")
    return src.with_name(src.name + ".decrypted")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockbox",
        description="Encrypt and decrypt files with a passphrase "
        "(AES-256-GCM, scrypt).",
    )
    parser.add_argument("--version", action="version", version=f"lockbox {__version__}")
    sub = parser.add_subparsers(dest="action", required=True)
    for name, text in (
        ("encrypt", "encrypt FILE into FILE.lbx"),
        ("decrypt", "decrypt FILE.lbx back into FILE"),
    ):
        p = sub.add_parser(name, help=text, description=text)
        p.add_argument("file", type=Path)
        p.add_argument("-o", "--output", type=Path, help="output path")
        p.add_argument(
            "-f", "--force", action="store_true", help="overwrite the output if it exists"
        )
        p.add_argument(
            "--passphrase-file",
            metavar="PATH",
            help=f"read the passphrase from a file (or set {ENV_VAR})",
        )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    src: Path = args.file
    try:
        if not src.is_file():
            raise LockboxError(f"{src} is not a file")
        dst = args.output or _default_output(args.action, src)
        if dst.resolve() == src.resolve():
            raise LockboxError("output would overwrite the input file")
        passphrase = _read_passphrase(args, confirm=args.action == "encrypt")
        if args.action == "encrypt":
            encrypt_file(src, dst, passphrase, args.force)
        else:
            decrypt_file(src, dst, passphrase, args.force)
    except LockboxError as err:
        print(f"lockbox: error: {err}", file=sys.stderr)
        return 1
    except OSError as err:
        print(f"lockbox: error: {err.strerror or err}: {err.filename or ''}".rstrip(": "), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("lockbox: interrupted", file=sys.stderr)
        return 130
    print(f"{args.action}ed {src} -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
