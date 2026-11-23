import os
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"LBX1"
VERSION = 1
SALT_LEN = 16
PREFIX_LEN = 7
TAG_LEN = 16
CHUNK = 64 * 1024

# scrypt settings written into every file. n = 2**15 uses about 32 MB
LOG2_N = 15
R = 8
P = 1

# limits when reading, so a fake header can't ask for crazy memory
MAX_LOG2_N = 20
MAX_R = 16
MAX_P = 4

HEADER = struct.Struct(">4sBBBB16s7s")
HEADER_LEN = HEADER.size  # 31


class LockboxError(Exception):
    pass


def make_key(passphrase, salt, log2_n, r, p):
    return Scrypt(salt=salt, length=32, n=2**log2_n, r=r, p=p).derive(passphrase)


def nonce(prefix, counter, last):
    # 7 bytes prefix + 4 bytes counter + 1 byte "last chunk" flag
    return prefix + struct.pack(">IB", counter, 1 if last else 0)


def read_n(f, n):
    # f.read can return less than n, so loop until we have n or the file ends
    out = b""
    while len(out) < n:
        data = f.read(n - len(out))
        if not data:
            break
        out += data
    return out


def encrypt_stream(src, dst, passphrase):
    salt = os.urandom(SALT_LEN)
    prefix = os.urandom(PREFIX_LEN)
    header = HEADER.pack(MAGIC, VERSION, LOG2_N, R, P, salt, prefix)
    aes = AESGCM(make_key(passphrase, salt, LOG2_N, R, P))
    dst.write(header)

    counter = 0
    cur = read_n(src, CHUNK)
    while True:
        # read ahead one chunk, that's how we know which one is the last
        nxt = read_n(src, CHUNK) if len(cur) == CHUNK else b""
        last = not nxt
        dst.write(aes.encrypt(nonce(prefix, counter, last), cur, header))
        if last:
            return
        counter += 1
        cur = nxt


def decrypt_stream(src, dst, passphrase):
    header = read_n(src, HEADER_LEN)
    if len(header) != HEADER_LEN:
        raise LockboxError("not a lockbox file (too short)")
    magic, version, log2_n, r, p, salt, prefix = HEADER.unpack(header)
    if magic != MAGIC:
        raise LockboxError("not a lockbox file (wrong magic bytes)")
    if version != VERSION:
        raise LockboxError(f"unsupported file version {version}")
    if not (1 <= log2_n <= MAX_LOG2_N and 1 <= r <= MAX_R and 1 <= p <= MAX_P):
        raise LockboxError("bad scrypt settings in header")

    aes = AESGCM(make_key(passphrase, salt, log2_n, r, p))
    size = CHUNK + TAG_LEN

    counter = 0
    cur = read_n(src, size)
    if len(cur) < TAG_LEN:
        raise LockboxError("file is cut off")
    while True:
        nxt = read_n(src, size) if len(cur) == size else b""
        last = not nxt
        try:
            plain = aes.decrypt(nonce(prefix, counter, last), cur, header)
        except InvalidTag:
            raise LockboxError("wrong passphrase, or the file is damaged") from None
        dst.write(plain)
        if last:
            return
        counter += 1
        cur = nxt


def write_safely(target, fill, force):
    # write to a temp file first and rename at the end,
    # so a failed decrypt never leaves a half file behind
    if target.exists() and not force:
        raise LockboxError(f"{target} already exists, use --force")
    tmp = target.with_name(target.name + f".tmp{os.getpid()}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            fill(out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


def encrypt_file(src, dst, passphrase, force=False):
    with open(src, "rb") as f:
        write_safely(Path(dst), lambda out: encrypt_stream(f, out, passphrase), force)


def decrypt_file(src, dst, passphrase, force=False):
    with open(src, "rb") as f:
        write_safely(Path(dst), lambda out: decrypt_stream(f, out, passphrase), force)
