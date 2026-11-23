"""Core file format and streaming encryption for lockbox.

Format (see docs/FORMAT.md):

    header  = MAGIC(4) | VERSION(1) | LOG2_N(1) | R(1) | P(1) | SALT(16) | NONCE_PREFIX(7)
    body    = one or more chunks, each AES-256-GCM(plaintext_chunk) + 16 byte tag

The key comes from the passphrase through scrypt. Every chunk is
authenticated together with the header, its position and a "last chunk"
flag, so reordering, cutting off the end or editing the header is detected.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"LBX1"
VERSION = 1
SALT_LEN = 16
NONCE_PREFIX_LEN = 7
KEY_LEN = 32
TAG_LEN = 16
CHUNK_SIZE = 64 * 1024

# Default scrypt cost: N = 2**15, r = 8, p = 1 (about 32 MiB of memory).
DEFAULT_LOG2_N = 15
DEFAULT_R = 8
DEFAULT_P = 1

# Upper bounds accepted when reading a file, so a hostile header cannot make
# us allocate gigabytes of memory.
MAX_LOG2_N = 20
MAX_R = 16
MAX_P = 4

HEADER_STRUCT = struct.Struct(f">4sBBBB{SALT_LEN}s{NONCE_PREFIX_LEN}s")
HEADER_LEN = HEADER_STRUCT.size


class LockboxError(Exception):
    """Any user-facing failure (bad file, wrong passphrase, I/O problem)."""


def _derive_key(passphrase: bytes, salt: bytes, log2_n: int, r: int, p: int) -> bytes:
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=2**log2_n, r=r, p=p)
    return kdf.derive(passphrase)


def _nonce(prefix: bytes, counter: int, last: bool) -> bytes:
    # 7 byte random prefix | 4 byte big-endian counter | 1 byte last-chunk flag
    return prefix + struct.pack(">IB", counter, 1 if last else 0)


def _read_full(src: BinaryIO, size: int) -> bytes:
    """Read exactly `size` bytes, or fewer only at end of file."""
    parts = []
    remaining = size
    while remaining:
        block = src.read(remaining)
        if not block:
            break
        parts.append(block)
        remaining -= len(block)
    return b"".join(parts)


def encrypt_stream(src: BinaryIO, dst: BinaryIO, passphrase: bytes) -> None:
    salt = os.urandom(SALT_LEN)
    prefix = os.urandom(NONCE_PREFIX_LEN)
    header = HEADER_STRUCT.pack(
        MAGIC, VERSION, DEFAULT_LOG2_N, DEFAULT_R, DEFAULT_P, salt, prefix
    )
    aead = AESGCM(_derive_key(passphrase, salt, DEFAULT_LOG2_N, DEFAULT_R, DEFAULT_P))
    dst.write(header)

    counter = 0
    current = _read_full(src, CHUNK_SIZE)
    while True:
        # Look one chunk ahead so we know which chunk is the last one.
        upcoming = _read_full(src, CHUNK_SIZE) if len(current) == CHUNK_SIZE else b""
        last = not upcoming
        if counter >= 2**32:
            raise LockboxError("file is too large")
        dst.write(aead.encrypt(_nonce(prefix, counter, last), current, header))
        if last:
            return
        counter += 1
        current = upcoming


def decrypt_stream(src: BinaryIO, dst: BinaryIO, passphrase: bytes) -> None:
    header = _read_full(src, HEADER_LEN)
    if len(header) != HEADER_LEN:
        raise LockboxError("not a lockbox file (too short)")
    magic, version, log2_n, r, p, salt, prefix = HEADER_STRUCT.unpack(header)
    if magic != MAGIC:
        raise LockboxError("not a lockbox file (wrong magic bytes)")
    if version != VERSION:
        raise LockboxError(f"unsupported file version {version}")
    if not (1 <= log2_n <= MAX_LOG2_N and 1 <= r <= MAX_R and 1 <= p <= MAX_P):
        raise LockboxError("file header has unreasonable key-derivation settings")

    aead = AESGCM(_derive_key(passphrase, salt, log2_n, r, p))
    wire_chunk = CHUNK_SIZE + TAG_LEN

    counter = 0
    current = _read_full(src, wire_chunk)
    if len(current) < TAG_LEN:
        raise LockboxError("file is truncated")
    while True:
        upcoming = _read_full(src, wire_chunk) if len(current) == wire_chunk else b""
        last = not upcoming
        try:
            plain = aead.decrypt(_nonce(prefix, counter, last), current, header)
        except InvalidTag:
            raise LockboxError(
                "wrong passphrase, or the file is damaged or incomplete"
            ) from None
        dst.write(plain)
        if last:
            return
        counter += 1
        current = upcoming


def _atomic_write(target: Path, writer, force: bool) -> None:
    """Run `writer(fileobj)` into a temp file next to `target`, then rename.

    The target never contains a half-written or unauthenticated result.
    """
    if target.exists() and not force:
        raise LockboxError(f"{target} already exists (use --force to overwrite)")
    tmp = target.with_name(target.name + f".tmp{os.getpid()}")
    try:
        # 0o600: the temp file is private from the first byte.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            writer(out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


def encrypt_file(src: Path, dst: Path, passphrase: bytes, force: bool = False) -> None:
    with open(src, "rb") as fin:
        _atomic_write(dst, lambda out: encrypt_stream(fin, out, passphrase), force)


def decrypt_file(src: Path, dst: Path, passphrase: bytes, force: bool = False) -> None:
    with open(src, "rb") as fin:
        _atomic_write(dst, lambda out: decrypt_stream(fin, out, passphrase), force)
