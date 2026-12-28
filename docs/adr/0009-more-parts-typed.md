# ADR 0009: How OpenSSL writes the parts node-pki-schema 0.4 types

Status: accepted, 2026-12-28

## Context

node-pki-schema 0.4 ([its ADR 0006](https://github.com/lspiehler/node-pki-schema/blob/master/docs/adr/0006-more-parts-typed.md))
names six more extensions, takes a policy notice in a BMPString and a challenge password in any of seven string types
of up to 16,384 bytes. cert3 issues through OpenSSL's config, which has its own syntax for few of these.

## Decision

1. **The six extensions are written as der**: `oid = critical,DER:...`, as a custom extension is (ADR 0007 decision 1).
   OpenSSL 3.5's config has a syntax only for OCSP no-check (`noCheck = ignored`), which is written as der like the others
   to keep one way for all six. The der comes from `extensionValue` (`src/encode.ts`), the function the
   reader writes a typed form with to compare it with the bytes read, so what is issued reads back typed.
2. **Policies with a notice in a BMPString are written as der too**, the whole extension. The config takes
   `explicitText = BMP:text`, but OpenSSL 3.5 then puts the text's UTF-8 octets in the BMPString as they are, so `hé`
   comes out as `68c3a9`, which isn't even whole characters. Policies without such a notice are written as before.
3. **The challenge password's string type is set in OpenSSL's string table** (`stbl_section`), as a name's `encoding` is
   (ADR 0003 decision 5), with all seven types. The table has one entry for a type, so a name of type
   1.2.840.113549.1.9.7 that would come out in another string type is refused, with a fix that works at once.
4. **The password still reaches OpenSSL in an environment variable.** 16,384 bytes fit in one on every system, and in
   the 64 KiB OpenSSL's config expands a value to.
5. **The reader** gives the new forms with its own code, and `openssl asn1parse` confirms their elements as it does for
   every other extension. The timestamp list isn't DER, so asn1parse confirms only the OCTET STRING around it.

## Consequences

- No refusal is only OpenSSL's here but the one of decision 3, which names already had.
- OpenSSL prints the six by its own names where it has one. Nothing in cert3 depends on that.
