# Contributing

Bug reports and pull requests are welcome. Report a vulnerability privately instead, as [SECURITY.md](SECURITY.md) says.

## Before you start

The option types, their checks and refusal texts live in
[node-pki-schema](https://github.com/lspiehler/node-pki-schema), shared with node-pki-signer2, so a change to one of
those starts there. For anything larger than a fix, open an issue first. The reasons behind the design are in
[docs/adr/](docs/adr/), and notes on how the two libraries fit together in
[docs/maintainer-notes.md](docs/maintainer-notes.md).

## Set up

Node.js 24.11 or later, OpenSSL 3.5 or later on the PATH, and bash for one test file (skipped on Windows).

```sh
npm ci
npm run typecheck
npm run lint
npm run format:check
npm test
npm run build && node scripts/check-pack.mjs
```

`npm run format` formats the source. With `go` on the PATH, the tests check certificates and CRLs with Go's verifier too.
Without it those checks are skipped.

## What a change needs

- **One purpose** - Leave unrelated refactoring to a pull request of its own
- **Tests against OpenSSL** - `node:test`, beside the source file. OpenSSL is the proof: a claim about what it writes or
  refuses gets a test that asks it
- **A recipe that replays** - Every result carries the commands that made it, and a test runs them again
- **No secret outside the runner** - Every command goes through `run` in `src/openssl.ts`, which takes a secret only as
  an `Input` or `SecretValue` with `secret` set and leaves it out of recipes and errors
- **No new runtime dependencies** - node-pki-schema is the only one. TypeScript in erasable syntax, since the tests run
  on Node's type stripping
- **Refusals that help** - What OpenSSL can't issue exactly is refused, never changed. A message says what is wrong,
  names the option's path and ends with the fix
- **A changelog entry** - Under the version not released yet in [CHANGELOG.md](CHANGELOG.md), for anything a user of the
  package notices

Contributions are under the [MIT licence](LICENSE), like the rest of the package.
