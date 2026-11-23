import io
import os

import pytest

from lockbox import crypto
from lockbox.cli import main
from lockbox.crypto import CHUNK, HEADER_LEN, TAG_LEN, LockboxError

PW = b"correct horse battery staple"
WIRE = CHUNK + TAG_LEN  # size of one full chunk in the encrypted file


def enc(data):
    out = io.BytesIO()
    crypto.encrypt_stream(io.BytesIO(data), out, PW)
    return out.getvalue()


def dec(blob, pw=PW):
    out = io.BytesIO()
    crypto.decrypt_stream(io.BytesIO(blob), out, pw)
    return out.getvalue()


@pytest.mark.parametrize("size", [0, 1, 100, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 7])
def test_roundtrip(size):
    data = os.urandom(size)
    assert dec(enc(data)) == data


def test_wrong_passphrase():
    with pytest.raises(LockboxError):
        dec(enc(b"secret"), b"wrong")


def test_same_input_different_output():
    assert enc(b"same") != enc(b"same")


def test_plaintext_not_in_output():
    assert b"recognisable" not in enc(b"recognisable text " * 50)


def test_changed_byte_in_body():
    blob = bytearray(enc(os.urandom(1000)))
    blob[HEADER_LEN + 5] ^= 1
    with pytest.raises(LockboxError):
        dec(bytes(blob))


def test_changed_byte_in_header():
    blob = bytearray(enc(b"data"))
    blob[HEADER_LEN - 1] ^= 1
    with pytest.raises(LockboxError):
        dec(bytes(blob))


def test_cut_at_chunk_boundary():
    blob = enc(os.urandom(3 * CHUNK + 10))
    with pytest.raises(LockboxError):
        dec(blob[: HEADER_LEN + 2 * WIRE])


def test_chunks_swapped():
    blob = enc(os.urandom(3 * CHUNK + 10))
    body = blob[HEADER_LEN:]
    swapped = body[WIRE:2 * WIRE] + body[:WIRE] + body[2 * WIRE:]
    with pytest.raises(LockboxError):
        dec(blob[:HEADER_LEN] + swapped)


def test_not_a_lockbox_file():
    with pytest.raises(LockboxError):
        dec(b"hello world, this is not encrypted with lockbox")
    with pytest.raises(LockboxError):
        dec(b"short")


def test_crazy_scrypt_settings():
    blob = bytearray(enc(b"x"))
    blob[5] = 40
    with pytest.raises(LockboxError):
        dec(bytes(blob))


def test_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCKBOX_PASSPHRASE", "pw")
    plain = tmp_path / "notes.txt"
    plain.write_bytes(b"hello")

    assert main(["encrypt", str(plain)]) == 0
    locked = tmp_path / "notes.txt.lbx"
    assert locked.read_bytes()[:4] == b"LBX1"

    # second time should refuse, file exists
    assert main(["encrypt", str(plain)]) == 1

    plain.unlink()
    assert main(["decrypt", str(locked)]) == 0
    assert plain.read_bytes() == b"hello"

    # wrong passphrase: error and nothing left behind
    plain.unlink()
    monkeypatch.setenv("LOCKBOX_PASSPHRASE", "nope")
    assert main(["decrypt", str(locked)]) == 1
    assert not plain.exists()
    assert not list(tmp_path.glob("*.tmp*"))


def test_cli_missing_file(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCKBOX_PASSPHRASE", "pw")
    assert main(["encrypt", str(tmp_path / "nope")]) == 1
