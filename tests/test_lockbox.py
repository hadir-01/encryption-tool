import io
import os

import pytest

from lockbox import crypto
from lockbox.cli import main
from lockbox.crypto import CHUNK_SIZE, HEADER_LEN, LockboxError

PASS = b"correct horse battery staple"


def roundtrip(data: bytes) -> bytes:
    enc, dec = io.BytesIO(), io.BytesIO()
    crypto.encrypt_stream(io.BytesIO(data), enc, PASS)
    enc.seek(0)
    crypto.decrypt_stream(enc, dec, PASS)
    return dec.getvalue()


@pytest.mark.parametrize(
    "size",
    [0, 1, 100, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE, 3 * CHUNK_SIZE + 7],
)
def test_roundtrip_sizes(size):
    data = os.urandom(size)
    assert roundtrip(data) == data


def encrypt_bytes(data: bytes) -> bytes:
    out = io.BytesIO()
    crypto.encrypt_stream(io.BytesIO(data), out, PASS)
    return out.getvalue()


def decrypt_bytes(blob: bytes, passphrase: bytes = PASS) -> bytes:
    out = io.BytesIO()
    crypto.decrypt_stream(io.BytesIO(blob), out, passphrase)
    return out.getvalue()


def test_wrong_passphrase():
    blob = encrypt_bytes(b"secret")
    with pytest.raises(LockboxError):
        decrypt_bytes(blob, b"wrong")


def test_same_input_gives_different_output():
    assert encrypt_bytes(b"same") != encrypt_bytes(b"same")


def test_plaintext_not_visible():
    assert b"very recognisable text" not in encrypt_bytes(b"very recognisable text" * 50)


def test_tampered_body_detected():
    blob = bytearray(encrypt_bytes(os.urandom(1000)))
    blob[HEADER_LEN + 5] ^= 1
    with pytest.raises(LockboxError):
        decrypt_bytes(bytes(blob))


def test_tampered_header_detected():
    blob = bytearray(encrypt_bytes(b"data"))
    blob[HEADER_LEN - 1] ^= 1  # nonce prefix byte, covered as associated data
    with pytest.raises(LockboxError):
        decrypt_bytes(bytes(blob))


def test_truncation_at_chunk_boundary_detected():
    blob = encrypt_bytes(os.urandom(3 * CHUNK_SIZE + 10))
    wire = CHUNK_SIZE + crypto.TAG_LEN
    with pytest.raises(LockboxError):
        decrypt_bytes(blob[: HEADER_LEN + 2 * wire])


def test_chunk_reordering_detected():
    blob = encrypt_bytes(os.urandom(3 * CHUNK_SIZE + 10))
    wire = CHUNK_SIZE + crypto.TAG_LEN
    body = blob[HEADER_LEN:]
    swapped = body[wire : 2 * wire] + body[:wire] + body[2 * wire :]
    with pytest.raises(LockboxError):
        decrypt_bytes(blob[:HEADER_LEN] + swapped)


def test_not_a_lockbox_file():
    with pytest.raises(LockboxError):
        decrypt_bytes(b"hello world, definitely not encrypted at all")
    with pytest.raises(LockboxError):
        decrypt_bytes(b"short")


def test_hostile_kdf_params_rejected():
    blob = bytearray(encrypt_bytes(b"x"))
    blob[5] = 40  # log2(N) far above the accepted maximum
    with pytest.raises(LockboxError):
        decrypt_bytes(bytes(blob))


def test_cli_roundtrip_and_no_partial_output(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOCKBOX_PASSPHRASE", "pw")
    plain = tmp_path / "notes.txt"
    plain.write_bytes(b"hello lockbox")

    assert main(["encrypt", str(plain)]) == 0
    enc = tmp_path / "notes.txt.lbx"
    assert enc.exists() and enc.read_bytes()[:4] == b"LBX1"

    # Refuses to overwrite without --force.
    assert main(["encrypt", str(plain)]) == 1

    plain.unlink()
    assert main(["decrypt", str(enc)]) == 0
    assert plain.read_bytes() == b"hello lockbox"

    # Wrong passphrase: error, and no output file left behind.
    plain.unlink()
    monkeypatch.setenv("LOCKBOX_PASSPHRASE", "nope")
    assert main(["decrypt", str(enc)]) == 1
    assert not plain.exists()
    assert not list(tmp_path.glob("*.tmp*"))


def test_cli_missing_file(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCKBOX_PASSPHRASE", "pw")
    assert main(["encrypt", str(tmp_path / "missing")]) == 1
