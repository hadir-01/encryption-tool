# File format

All numbers are big-endian.

Header, 31 bytes:

| offset | size | what |
|-------:|-----:|------|
| 0 | 4 | magic, `LBX1` |
| 4 | 1 | version, 1 |
| 5 | 1 | log2 of scrypt N (15) |
| 6 | 1 | scrypt r (8) |
| 7 | 1 | scrypt p (1) |
| 8 | 16 | random salt |
| 24 | 7 | random nonce prefix |

After the header come the chunks. Each one is up to 64 KiB of plaintext encrypted with AES-256-GCM, followed by its 16 byte tag. The last chunk can be shorter. An empty file is just one chunk with no data and a tag.

Nonce for each chunk, 12 bytes:

```
prefix (7) | chunk number (4) | last flag (1)
```

The chunk number starts at 0. The flag is 1 only for the last chunk. That is why cutting chunks off the end fails: the new last chunk was encrypted with flag 0.

The whole header is passed to AES-GCM as associated data for every chunk, so changing any header byte breaks decryption.

Key = scrypt(passphrase, salt, N=2^log2n, r, p, 32 bytes).

When reading a file, the tool refuses log2n above 20, r above 16 and p above 4, so a fake header can't make it use huge memory.
