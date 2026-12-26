# ADR 0001: OpenSSL-native operations that return their recipe

Status: accepted, 2026-12-07

## Context

node-openssl-cert2 builds certificates by running the openssl command line, which makes OpenSSL the independent
reference that node-pki-signer is compared against, and lets an application show its users the commands. Its shapes
grew around OpenSSL's config file, though: SANs keyed by type, subjects re-sorted by a signing policy, extensions in
`customOIDs` strings, callbacks, errors as strings, and a shown command that is patched after it runs and can't be
replayed. A new package whose options mirror X.509, written fresh in TypeScript, replaces it. node-openssl-cert2 stays
maintained for its users.

## Decision

1. Every operation runs OpenSSL commands. A structure is built in code only where OpenSSL's config can't express it
   (the fallback), and such output is marked and never used as a reference.
2. OpenSSL 3.5 or later only, for exact dates and the post-quantum algorithms. `createOpenSSL()` checks the version once and refuses anything older
   with `OPENSSL_TOO_OLD`.
3. Each command runs in a fresh working folder that holds only its input files, with relative names, and the
   folder is removed afterwards (on Linux and macOS the folder is 0700 and its files 0600; on Windows they take the
   parent folder's permissions). Arguments are an argv array, never a shell string. OpenSSL runs in its own process
   group without a terminal, so it can't stop to ask for a passphrase, and a timeout kills the whole group.
4. Every result carries a recipe: the files, then each command's argv, stdin and environment, so a person can
   replay it with the openssl command line. OpenSSL gets only PATH from the caller's environment plus what the
   recipe lists; `OPENSSL_CONF` points to an empty config unless the command sets its own, so no system config
   changes the output. Secret content (keys, passphrases, challenge passwords), whether a file, stdin, an argument
   or a variable, is replaced by a placeholder naming it, and is removed from OpenSSL's stderr, which can echo
   input.
5. Promises only. Every failure is a `Cert3Error` with a `code` from a fixed list, the `step` that failed,
   OpenSSL's `stderr` and the recipe. Callers branch on the code, never on the message. The codes are shared with
   node-pki-signer2.
6. A command that runs past its timeout, or whose caller aborts, is killed. A concurrency cap limits how many
   commands run at once. Settings belong to an instance (`createOpenSSL(options)`), never to the module.
7. OpenSSL's warnings on success are returned, not dropped: OpenSSL skips some input (an unknown subject attribute)
   with only a warning, and later operations turn the ones that change the output into errors.

## Consequences

- Machines that run cert3 need OpenSSL 3.5. Ubuntu 24.04 has 3.0.13, for one, so an application there needs a newer
  base or its own OpenSSL.
- Callback callers stay on node-openssl-cert2 or wrap calls with `util.callbackify`.
