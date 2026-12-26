# ADR 0005: Options and checks come from node-pki-schema

Status: accepted, 2026-12-24

## Context

node-pki-signer2 is built beside cert3 and is compared with it byte for byte. Both must take the same options and
refuse the same mistakes with the same code and message. The option types and checks lived here, mixed with the code
that writes OpenSSL's config file.

## Decision

1. The option types, the option checks with their refusal texts, the subject and extension order, the default
   critical flags and string types, the limits and the error codes come from node-pki-schema. cert3 keeps the code
   that turns options into OpenSSL's config and arguments, and the checks only OpenSSL needs. What only the two
   libraries need comes from `node-pki-schema/internal`, which has no stability promise, so cert3 pins one exact version
   (node-pki-schema ADR 0005). cert3's entry exports every
   type its own API uses from there, and the way from a parse result back to options (`signOptionsFrom`,
   `csrOptionsFrom`, `findExtension`), so an application never installs a second copy. A test holds it to that.
2. A schema check refuses with `Refusal`. Every operation, and `run`, is wrapped in `withCert3Errors`, which turns it
   into a `Cert3Error` with the same code, step and message, so callers see no difference.
3. node-pki-schema is pinned to one exact version, so a change to a shared rule is taken on purpose.

## Consequences

- Nothing a caller sees changes: the same options are taken and refused with the same messages, which this
  repository's tests prove through OpenSSL. Two refusals are stricter in node-pki-schema: a list with a
  hole is refused even when it carries other properties (cert3 then skipped the missing item, threw a TypeError or
  failed in OpenSSL), and an RSA-PSS key counts as
  unrestricted only without any of its three parameters (Node reports none or all of them, so no real key changes;
  node-pki-schema's tests hold that case).
- The signature arguments for OpenSSL come from `chooseSignature`'s typed result; a hash or padding is passed only
  where the caller asked for it, as before.
- A change to a shared rule is made in node-pki-schema and reaches cert3 when it pins the new version.
- The OpenSSL-only refusals are listed in node-pki-schema's `docs/library-notes.md`; node-pki-signer2's differential test asserts them.
