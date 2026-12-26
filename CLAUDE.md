# CLAUDE.md

An OpenSSL-native X.509 toolkit for Node.js, the successor to node-openssl-cert2. Its signing output is the reference the
native signer, node-pki-signer2 (`lspiehler/node-pki-signer2`), is compared against. Decisions and their reasons are in
`docs/adr/`; read them before changing the design. How it fits with node-pki-schema and node-pki-signer2 is in
`docs/maintainer-notes.md`.

## Changes
- Make every change on a branch and open a pull request against `master`. Don't push to `master`.
- If you notice anything urgent while working (security, crashes, data loss), report it, even if it's outside the task.
- Prepare version bumps with their CHANGELOG.md entry and check the tarball (`npm run build`, then
  `node scripts/check-pack.mjs`). The maintainer publishes.

## Code
- TypeScript, erasable syntax only (tests run with Node's type stripping); `async`/`await`, promises only. The package is published as compiled ES modules plus types (`npm run build` → `dist/`).
- Every operation runs OpenSSL through `OpenSSL.run()` (`src/openssl.ts`): argv arrays, a fresh working folder, a timeout, the concurrency cap. Never spawn OpenSSL anywhere else.
- Every result carries its recipe, and the recipe must replay: test it.
- OpenSSL 3.5 or later only; no branches for older versions.
- Prefer Node built-ins over dependencies. No new runtime dependencies; the only one is node-pki-schema
  (ADR 0005), pinned to one exact version.
- Option types, option checks with their refusal texts, the extension order and the limits live in node-pki-schema,
  shared with node-pki-signer2. Change them there; only checks OpenSSL alone needs and the per-operation field lists live here. Every operation is
  wrapped in `withCert3Errors`, which turns the schema's `Refusal` into a `Cert3Error`.
- Never mutate the caller's input.

## Secrets
- Never log or put in errors or recipes: private keys, passphrases, PINs, challenge passwords, CSRs (they can contain the SCEP challenge). Pass them as `Input` or `SecretValue` with `secret` set; the runner keeps them out of recipes and stderr.
- Write to the file system as little as possible. Secrets never go in arguments; passphrases go in environment variables. A private key goes on stdin, or, where OpenSSL only reads a file, encrypted with a one-time passphrase (`keyInput`, ADR 0002); never unencrypted. Any other secret that must be a file lives only in the working folder (0600) and is removed with it.

## Errors
- Every failure is a `Cert3Error` with a code from `ErrorCode`, the step that failed and, when OpenSSL ran, its stderr and the recipe. Messages say what is wrong and how to fix it.

## Tests
- `node:test` against OpenSSL 3.5. Before committing, run `npm run typecheck`, `npm run lint`, `npm run format:check` and `npm test`.
- `test/verifiers.test.ts` checks issued certificates with Go's verifier too, when `go` is on the PATH. Without Go installed, run the suite in Go's image: `docker run --rm -v "$PWD":/src:ro golang:1.27.5-alpine3.24 sh -c 'apk add -q openssl nodejs npm bash && cp -r /src /w && cd /w && npm test'`.
- A pull request from a fork must never run on a self-hosted runner: in a public repository CI uses GitHub-hosted ones.

## Dependencies
- Exact versions published at least 14 days earlier (`npm install --before=<date>`). node-pki-schema is exempt. TypeScript stays on 5.9.x, as in
  node-pki-schema and node-pki-signer2.
