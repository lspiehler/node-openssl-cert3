# ADR 0003: Certificates are signed with `openssl req -x509`

Status: accepted, 2026-12-17

## Context

Signing takes a CSR, a CA and the content the caller chose. OpenSSL has three commands for it. `openssl ca` needs a
database folder and a policy section, which is where node-openssl-cert2's re-sorted subjects came from.
`openssl x509 -req` has no `-config` option and ignores `string_mask`, so it can't write PrintableString where the
value allows it. `openssl req -x509 -CA` takes the CSR, the CA, exact dates and a serial number, and reads everything
else from the same config file as CSRs do.

## Decision

1. `certificate.sign` runs `req -x509 -in - -verify -CA ca.pem -CAkey key.pem` with the CSR on stdin, and
   `certificate.selfSign` runs `req -x509 -new -key key.pem`. Both use the config that CSRs use. `req` reads a private
   key only from a file, so the key is written encrypted with a one-time passphrase, as ADR 0002 decides.
2. Nothing but the public key comes from the CSR: the subject is passed with `-subj` and `-copy_extensions none` is
   always given. `-verify` is always given, because without it OpenSSL signs a CSR with a bad signature and only warns.
3. A certificate holds exactly the extensions listed. OpenSSL adds both key identifiers by itself, so the ones not
   listed are written as `none`: the subject's first and the authority's last, because OpenSSL swaps the two lines
   when they come the other way round.
4. `-subj` skips an attribute type OpenSSL doesn't know, so such types are declared in the config's `oid_section`.
   Declaring a type OpenSSL does know is an error, so the known ones are read once per instance with
   `openssl list -objects`, and only when a type is given as an object identifier.
5. An attribute's own `encoding` is written with OpenSSL's `stbl_section`. It applies to an attribute type, in the
   subject and in every directory name. For types outside `SUBJECT_TYPES` it is always written, because OpenSSL has
   its own choice for some (NumericString for a Russian INN). The exception is 1.2.840.113549.1.9.7, which OpenSSL
   gives the string types of unstructuredName: as for a type in `SUBJECT_TYPES`, an `encoding` that is the value's
   own string type is not written. A certificate that needs one type written two ways is refused rather than built in
   code. A CSR's challengePassword and unstructuredName attributes share the entry of their type
   (1.2.840.113549.1.9.7 and .2) with names, and the config has no way to give them a string type of their own. So a
   CSR is refused where a name's `encoding` would change the string type `stringEncoding` gives them, or
   `challengePasswordEncoding` asks for (ADR 0009).
6. Where OpenSSL can't issue what was asked for, the option is refused: with `ordering: 'asGiven'`,
   `authorityKeyIdentifier` before `subjectKeyIdentifier` is refused. The attributes within one multi-valued RDN are
   the exception: DER requires them sorted, so OpenSSL sorts them and they are issued sorted, not refused.

## Consequences

- A recipe is one command, and a person can replay it.
- The subject is on the command line, which Windows limits to 32,767 characters; a subject over 24,000 is refused.
- Tests compare whole certificates with node-openssl-cert2's, byte for byte. An application that moves from it must
  list both key identifiers and pass the subject: node-openssl-cert2 added the identifiers, and used the CSR's
  subject when none was given.
- The CA certificate is in the recipe, so it has to be one PEM certificate alone: a file that also holds the private
  key is refused.
