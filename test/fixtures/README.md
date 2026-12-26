# Fixtures

Test inputs only, made for the tests except where it says otherwise.

- **ed25519.pem** - A throwaway Ed25519 key made for the tests. It protects nothing, and it signed the CRLs beside it
  (`crl*.pem`), whose bytes the tests pin
- **certificates/** - Self-made certificates with an RSA, an EC and an Ed25519 key
- **csrs/** - Self-made CSRs with the same key types, and two CSRs whose version is 2 where RFC 2986 says 0. Clients that
  send such CSRs exist, and `openssl req` reads them
  - `csr-version-2-meraki.pem` is as posted in
    [OpenSSL issue 28761](https://github.com/openssl/openssl/issues/28761)
  - `csr-version-2-scep-ca.pem` is made for the tests in the form a SCEP client asks for a CA certificate, with
    basicConstraints and keyUsage and signed with SHA-1. The subject is a placeholder, the key a throwaway one that
    isn't kept, and its own signature is valid

The reader's tests count what is in `certificates/` and `csrs/`, so a file added there changes a number in
`src/parse.test.ts`.
