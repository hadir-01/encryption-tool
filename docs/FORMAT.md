# File format (version 1)

All numbers are big-endian.

## Header (31 bytes)

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0 | 4 | magic | ASCII `LBX1` |
| 4 | 1 | version | `1` |
| 5 | 1 | log2(N) | scrypt cost, default `15` (N = 32768) |
| 6 | 1 | r | scrypt block size, default `8` |
| 7 | 1 | p | scrypt parallelism, default `1` |
| 8 | 16 | salt | random, new for every file |
| 24 | 7 | nonce prefix | random, new for every file |

The header is stored in the clear. It is passed to every chunk as AES-GCM *associated data*, so changing any header byte makes decryption fail.

## Body

The plaintext is split into chunks of 64 KiB (65,536 bytes). The last chunk may be shorter, and may be empty only when the whole file is empty. Each chunk is stored as:

```
ciphertext (same length as the plaintext chunk) | GCM tag (16 bytes)
```

## Nonce (12 bytes) per chunk

```
nonce prefix (7) | chunk counter, uint32 (4) | last-chunk flag (1)
```

- The counter starts at 0 and goes up by one per chunk, so no two chunks share a nonce.
- The flag is `1` for the final chunk and `0` for the others. If someone removes chunks from the end, the new final chunk was encrypted with flag `0` and fails to verify.
- A chunk moved to another position fails because its counter no longer matches.

This follows the idea of the STREAM construction for online authenticated encryption.

## Key

```
key = scrypt(passphrase, salt, N = 2^log2N, r, p, length = 32)
```

When reading, lockbox rejects headers with `log2N > 20`, `r > 16` or `p > 4`, so a crafted file cannot force a huge memory allocation.

## Decryption rules

1. Read and check the header (magic, version, scrypt limits).
2. Decrypt chunk by chunk. Any authentication failure stops decryption with an error.
3. Plaintext is written to a temporary file that is renamed to the final name only after the last chunk has verified.
