# Notes for maintainers

For whoever works on this package (cert3 below), [node-pki-schema](https://github.com/lspiehler/node-pki-schema) or
[node-pki-signer2](https://github.com/lspiehler/node-pki-signer2) (signer2 below). Applications need none of it. The
reasons are in [the ADRs](adr/).

## How the three packages fit

- **node-pki-schema** - The option types, their checks and refusal texts, the order of subjects and extensions, the
  limits, and the shape of a parse result. It signs and reads nothing
- **cert3** - Turns options into openssl commands and reads certificates and CSRs through openssl. It is the reference:
  what OpenSSL writes is right by definition
- **signer2** - Does the same natively. Its differential test signs and reads the same input with both and compares the
  bytes, the results and the refusals. It pins a commit of cert3 for that

## Where a rule lives

- **A rule both libraries need** is in node-pki-schema. Change it there, then pin the new version here and in signer2
- **A refusal only OpenSSL needs** is here. node-pki-schema's
  [library notes](https://github.com/lspiehler/node-pki-schema/blob/master/docs/library-notes.md) list them, and
  signer2's differential test asserts each as a known difference. So a refusal that is added, moved or dropped here
  changes both
- **A refusal text** is compared too where both libraries refuse. signer2's test also recognises some of cert3's own by
  how they start, such as `ca.certificate isn't a certificate OpenSSL reads without a passphrase`. Keep the start, or
  change that test with it

## node-pki-schema's version

cert3 pins one exact version, since it imports `node-pki-schema/internal`, which has no stability promise
([ADR 0005](adr/0005-options-and-checks-from-node-pki-schema.md)). signer2 has to pin the
same one, or its tests compare two sets of rules.

## The two readers stay apart

cert3's reader and signer2's are compared to find mistakes, so neither uses the other's code
([ADR 0008](adr/0008-openssl-reader.md)). Both take values and formats from node-pki-schema's helpers.
`openssl asn1parse` confirms every element cert3's reader walks.

## Tests

- **Golden CRLs** - `test/fixtures/crl*.pem` are signed with the Ed25519 key beside them, and signer2 makes the same
  bytes. A change to them is a change to what both libraries issue
- **OpenSSL versions** - OpenSSL 3.5.9 reads some input that 3.5.0 to 3.5.8 refuse or crash on. The tests ask which one
  runs and expect its answer, so run them with one of each before a release. `node:24-alpine3.23` with
  `apk add openssl bash` has a later one, Ubuntu 26.04 an earlier one
- **Go's verifier** - Without Go installed, the suite runs in Go's image. CLAUDE.md has the command
- **Your own certificates** - `node test/corpus-count.ts cert:<folder> csr:<folder>` reads every PEM file in a folder
  and prints only counts: how many were read, refused, and what came back raw. A change to the reader should not change
  them

## A release

Publish node-pki-schema first, then cert3, then signer2, each only when it changed.

1. For a new node-pki-schema, set its exact version in `package.json` and run `npm install`. Set the version in `package.json` and the lock file, and the date in [CHANGELOG.md](../CHANGELOG.md), in a pull request
2. After it is merged, tag that commit `v` and the version, such as `v0.4.0`, and push the tag
3. Approve the run of `.github/workflows/publish.yml`. It publishes to npm as a trusted publisher, without a token

`npm publish` tests the public types, builds and runs `scripts/check-pack.mjs` first, which refuses a dependency that
isn't an exact version. Publishing a packed `.tgz` file runs no script, so don't publish one.
