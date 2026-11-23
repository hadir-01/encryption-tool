# Security notes

## What lockbox is meant to protect against

- Someone who gets the encrypted file but not the passphrase (stolen laptop, cloud backup, shared drive).
- Accidental or deliberate changes to the encrypted file: modified bytes, swapped chunks, a truncated copy. These are detected, not silently decrypted into wrong data.
- Reuse of the same passphrase: every file gets a fresh random salt and nonce prefix, so two encryptions of the same file look unrelated.

## What it does not protect against

- **Weak passphrases.** scrypt slows guessing down, but a short or common passphrase will still fall. Use several random words or a password manager.
- **Malware or someone with access to your running session.** The key and plaintext exist in memory while the tool runs.
- **Leaking metadata.** The file length is visible, and the header shows that the file is a lockbox file and which scrypt settings it uses.
- **Leftover plaintext.** The original file stays where it is. Deleting a file normally does not erase it from disk, and on SSDs and copy-on-write file systems secure erasing is unreliable.
- **Interrupted decryption leaking data.** Plaintext is only written to a private (`0600`) temp file and renamed after the final chunk verifies. If the program is killed with a hard signal, that temp file (`*.tmp<pid>`) can remain and should be deleted.

## Design choices

| Choice | Reason |
|--------|--------|
| AES-256-GCM from the `cryptography` library | Standard, reviewed implementation. lockbox does not implement any cipher itself. |
| scrypt (N = 2^15, r = 8, p = 1) | Memory-hard KDF available everywhere; about 32 MiB per guess. |
| Chunked format with counter and last-flag in the nonce | Streaming for big files, plus detection of reordering and truncation. |
| No `--passphrase` flag | Arguments are visible to other local users and stored in shell history. |
| Output via temp file and rename | You never end up with a half-written or unauthenticated "decrypted" file. |
| Refuse to overwrite without `--force` | Avoids destroying data by mistake. |

## Known limitations

- Not independently audited. Do not rely on it for high-stakes secrets; use a mature tool such as `age` or GPG for that.
- Python cannot reliably wipe secrets from memory.
- Each file is protected on its own; there is no key file, public-key mode or multi-user sharing.
- Format version 1 has no way to change the cipher; a future version would use a new magic or version byte.

## Reporting a problem

Open an issue on the repository. Please do not post real passphrases or private files.
