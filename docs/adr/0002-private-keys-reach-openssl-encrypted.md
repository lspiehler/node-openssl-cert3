# ADR 0002: Private keys reach OpenSSL encrypted

Status: accepted, 2026-12-23, amended 2026-12-24 (keys opened by node:crypto, then by node-pki-schema's openCheckedKey)

## Context

`openssl req` reads the key it signs with only from a named file: `-key` and `-CAkey` refuse `-`, `stdin:`, `fd:0`
and `file:-`. Arguments can't carry a key, and every user on the machine can read them. Environment variables carry
passphrases, but OpenSSL can't load a key from one. Node gives a child process its extra channels as sockets, which
Linux won't open as `/dev/fd/3`, so pipes can't stand in for the file either. The goal is to write as little to the
file system as possible, and never a private key that can be read without its passphrase.

## Decision

1. A command that can read the key from stdin gets it there (`key.publicKey`).
2. OpenSSL never gets the caller's PEM or passphrase. node:crypto opens the key from the bytes node-pki-schema checked,
   after the schema has capped what decrypting it costs, with the schema's `openCheckedKey` (node-pki-schema ADR
   0004), which node-pki-signer2 uses too, so both libraries have one implementation and one refusal text. Then the key is written again, in memory, with Node's crypto
   (PKCS#8, AES-256-CBC) and a random one-time passphrase, which reaches OpenSSL only in an environment variable.
   That write and the public key are refused with node:crypto's code if they fail, as the host's OpenSSL
   configuration can make them, never with its message. That is what goes on stdin or in the file, whether the key came encrypted or not. A PEM with
   more than one private key is refused. Opening the key comes after every other option is checked, and not at all
   when the call's signal has already aborted. It comes before OpenSSL runs for anything, the one-time list of the
   object names OpenSSL knows included, so OpenSSL runs for no key that is refused.
3. `key.generate` returns the private key on stdout, so it is never written to a file.
4. On Linux, working folders are made in `/dev/shm`, which is memory, when it is there; elsewhere in the system's
   temporary folder. When `/dev/shm` can't take a working folder (it is full, or systemd's RemoveIPC emptied it),
   the system's temporary folder is used instead. A `tmpdir` the caller gives has no fallback.

## Consequences

- A killed process can leave a working folder behind, but never a key that can be read without a passphrase that
  only lived in memory.
- An unencrypted key Node can't read is refused with `INVALID_OPTION` before OpenSSL runs, in every operation, naming
  node:crypto's code only; it used to be `OPENSSL_FAILED`. So is a key node:crypto opens but can't write again, such
  as an EC key whose public key is the point at infinity or an RSA-PSS key restricted to MD5.
- Only keys that sign are read (node-pki-schema ADR 0004 decision 9): RSA with two primes and at most 16,384 bits, EC
  on P-256, P-384 or P-521 with a private key from 1 to one less than the curve's order, Ed25519, Ed448, ML-DSA and SLH-DSA, from at most 64 KiB of PEM. Others are refused with
  `INVALID_OPTION` before OpenSSL runs, an encrypted one once node:crypto has opened it. Key types only the oqs
  provider knows are refused too, until the schema lists them.
- The recipe shows the one-time passphrase as a placeholder. Replaying it with an unencrypted key works with any
  value there, because OpenSSL ignores a passphrase for a key that isn't encrypted. With an encrypted key, give its
  own passphrase there.
- node:crypto decrypts an encrypted key on the event loop, for as long as its KDF asks, and the signal and the timeout
  can't stop it. node-pki-schema refuses a key whose derivation asks for more than its cap before anything decrypts
  it, so the time is bounded: about 0.3 s at the cap with HMAC-SHA256, as node-pki-signer2 measured, and up to about
  1 s with HMAC-SHA512 under load. A wrong passphrase costs the same. A caller that takes keys from others should
  expect that much per call. It used to be spent in openssl, in a child process the timeout stops.
- A wrong passphrase is refused with `INVALID_OPTION` before OpenSSL runs. It used to be `OPENSSL_FAILED`. A key
  that decrypts but that node:crypto can't read is refused with the same text, which names node:crypto's code and asks
  for both fixes: a wrong passphrase leaves valid padding about one time in 300, and then fails with another code, so
  two texts would mislead. The text is the schema's, and node-pki-signer2 gives it too. A traditionally encrypted key around an EncryptedPrivateKeyInfo is one of these: OpenSSL would decrypt the outer layer and then run the inner
  KDF with no cap, and node:crypto refuses it in a millisecond.
- Every passphrase OpenSSL reads is the one-time one, which is plain ASCII, so the ANSI code page OpenSSL on Windows
  reads variables in can't change it. `key.generate` still gives OpenSSL the caller's passphrase. On Windows one that
  isn't ASCII goes on stdin (`-pass stdin`), which OpenSSL reads as bytes, so the key is encrypted with its UTF-8 bytes
  as every other reader takes them. `OPENSSL_WIN32_UTF8` doesn't change how `-pass env:` is read (measured in CI).
  OpenSSL reads one line of text there, into a buffer of 1024 bytes with its NUL, so on Windows a passphrase that
  isn't ASCII is refused when it holds a line break or other control character, or more than 1023 bytes as UTF-8.
  Those are OpenSSL-only refusals.
- A CSR's challenge password reaches OpenSSL in a variable the config names (`$ENV::`), which OpenSSL on Windows also
  reads in the ANSI code page: `é` made it fail, and `😀` was issued as `?`. That variable is read through
  `ossl_safe_getenv`, which gives UTF-8 when `OPENSSL_WIN32_UTF8` is set, where `-pass env:` calls `getenv`. So
  `csr.create` sets it for a challenge password that isn't ASCII, as `certificate.sign` does for such a subject on the
  command line. The password stays out of every file and needs no refusal of its own.
