# ADR 0007: Raw forms, written by OpenSSL's config or refused

Status: accepted, 2026-12-24

## Context

node-pki-schema 0.2 (its ADR 0003) gives a parse result back as signing options, and anything a typed form can't
hold comes back raw: an attribute as `{ type, der }`, a general name as `{ type: 'raw', der }`, an otherName value
as `{ der }`, and a named extension as `{ oid, critical, der }`. Signing takes all four, so a parsed certificate can
be signed again. cert3 issues through OpenSSL's config file (ADR 0001, ADR 0003), so it can write a raw form only
where that file can carry bytes as they are. Where it can't, it must refuse, never write something else.

## Decision

1. **A named extension as der is written with `DER:`.** OpenSSL's config takes any extension, by name or identifier,
   as `oid = critical,DER:...`, and writes the bytes as they are. It takes the place of its name in the recommended
   order (`orderExtensions`), and every rule that looks an extension up does it through the schema's
   `findExtension`, so one given by identifier counts as its name: an authorityKeyIdentifier before the
   subjectKeyIdentifier with `asGiven` is refused either way.
2. **A key identifier as der is the one issued.** `openssl req -x509` adds a subjectKeyIdentifier and an
   authorityKeyIdentifier to a certificate that has none (`do_X509_sign`), looked up by identifier. One given as der
   is found, so OpenSSL computes none beside it, and cert3 writes no `none` line for it. OpenSSL takes a key
   identifier extension of 2 bytes or less for `none` and deletes it, so one given as der that short is refused in a
   certificate. A CSR keeps it, since nothing deletes it there.
3. **An otherName value as der is written through ASN1_generate_nconf.** The config takes an otherName as
   `oid;<generate string>`, and `generateString` (`src/generate.ts`) turns the der into one: each primitive element
   an OCTET STRING with the element's own tag put on it (`IMPLICIT:<number><class>`), each constructed element a
   SEQUENCE of its elements with its own tag put on it, in a section of its own. A SET is written that way too, so it
   keeps its order, where OpenSSL's SET would sort it.
4. **What ASN1_generate_nconf would change is refused.** OpenSSL reads what it generated back as an ASN1_TYPE
   (`d2i_ASN1_TYPE`, then `asn1_ex_c2i`) before it goes into the certificate, so some universal types are decoded
   and written again by their own rules. cert3 refuses, with the reason, a value holding any of them that would not
   come out the same: a BOOLEAN that isn't one octet, an INTEGER or ENUMERATED that is empty or has a needless leading
   octet, a BIT STRING whose unused bits are out of range or not zero, a NULL with content, an OBJECT IDENTIFIER that
   isn't DER, a primitive SEQUENCE or SET, a UTCTime under 13 octets, a GeneralizedTime under 15, a UniversalString or
   BMPString that isn't whole characters, a constructed universal element other than SEQUENCE or SET (a string is
   joined into one, the rest are refused), and a constructed element whose content isn't a series of DER elements.
   Nesting deeper than 32 is refused too: that is cert3's own cap, below OpenSSL's 50. A test runs each universal tag
   from 1 to 36 with many contents through `openssl asn1parse -genconf`, and holds both ways: what cert3 writes comes
   out byte for byte, and every element it refuses, written the only way the config can, OpenSSL fails on or changes.
   The count of each reason is pinned. Sections get their numbers from a counter per prefix, so the largest value
   node-pki-schema takes (64 KiB, tens of thousands of elements) is written in milliseconds.
5. **A name's value or a general name as der is refused.** OpenSSL makes a name's values from text, in the config
   or in `-subj`, and a general name from its typed form (`a2i_GENERAL_NAME`), with no way to give bytes. So an
   attribute as `{ type, der }` (in a subject, a directory name or a CRL's relative name) and a general name as
   `{ type: 'raw', der }` (wherever general names are, CRLs included) are refused with the path. The fix offered is
   the typed form, or, inside a certificate's or CSR's extension, the whole extension as `{ oid, critical, der }`,
   which decision 1 writes. An x400Address or ediPartyName has no typed form, so there only the whole extension is
   offered. A value given as der that no name can hold for OpenSSL (`0500`, `0c01ff`) is refused before that, with
   node-pki-schema's text for both libraries (its ADR 0003 decision 25).
6. **In a CRL, only fixes that work are offered.** node-pki-schema takes issuingDistributionPoint and freshestCRL
   only by name, never as `{ oid, critical, der }`, so a refusal inside them offers the typed form alone. Where there
   is none (an x400Address or ediPartyName given as der, an otherName value OpenSSL's config can't write exactly), the
   refusal says it can't be issued in a CRL and to leave the name out.
7. **A self-signed authorityKeyIdentifier copies only an OCTET STRING.** In a self-signed certificate, an
   authorityKeyIdentifier by name with no keyIdentifier copies the certificate's own subjectKeyIdentifier, which
   OpenSSL reads back as an OCTET STRING. One given as der that isn't one makes OpenSSL 3.5.5 fail ('unable to get
   issuer keyid') or crash (a BOOLEAN), so it is refused first: give authorityKeyIdentifier a keyIdentifier, or as
   der. node-pki-signer2 refuses the same case the same way. The same goes for a CA certificate whose first
   subjectKeyIdentifier OpenSSL can't decode as an OCTET STRING (`X509V3_EXT_d2i`): OpenSSL before 3.5.9 dies on a
   signal signing a certificate with it, whatever the extensions (3.5.9 refuses it, as the Windows job shows), so `certificate.sign` refuses that CA certificate, and
   `crl.create` refuses an authorityKeyIdentifier by name without a keyIdentifier, the only case that crashes there.
   The rule, held against OpenSSL in the tests: OpenSSL decodes an element of universal tag 4 at the value's start, in
   any tag form (04, 1f04, 1f8004), primitive or constructed, its pieces of any tag joined as `asn1_collect` joins them
   (at most six constructed levels, no end-of-contents octets inside a definite length), every header one
   `ASN1_get_object` reads. Another type (0101ff, 020101), one cut short (04, 0481, 04140102, a piece cut short) and
   the indefinite form for a primitive one (0480) crash, and so does a zero length in the long form with nothing after
   it inside its limit (048100, 04820000, 2403048100, 1f048100, and 2403048100ff, whose limit is the constructed one's end): OpenSSL before 3.5.9 asks for one byte more than the length
   octets there. cert3 refuses all of these on every version. An OCTET STRING with no content (0400, 2400) is left to OpenSSL, which refuses it.
   Bytes after the OCTET STRING are left out of the copy, as OpenSSL leaves them out. The certificate is read as
   OpenSSL reads the file (`load_cert` through OSSL_STORE: a file BIO, so its lines as fgets reads them, a NUL ending a
   line's text and a line starting with one ending the file; then pem2der, which ignores a header of up to 10 bytes,
   `A: b`, and takes a longer one as encrypted), then its extensions in any form OpenSSL takes, a primitive Extensions
   or a constructed extnValue included. A CA certificate that can't be read so is refused, in `certificate.sign` and
   in `crl.create`, by one check, whatever the extensions: whether OpenSSL dies on it can't be told, and OpenSSL
   refuses to load the ones the tests hold (an 11 byte header, a line starting with a NUL, base64 or DER it can't
   read). `crl.create` first checked only where it copies the identifier. But `openssl ca` wipes the key's passphrase
   once it has the key and then opens the CA certificate with what is left, the empty passphrase, so it made CRLs with
   a CA certificate encrypted with that one, which `certificate.sign` refuses. An encrypted CA certificate is refused
   in both now.
   A CA certificate with an extnValue that has a long-form zero length ending a piece or ending the extension, sent
   primitive or constructed (048100, 04820000, 1f048100, 248100, 3f048100, 2403048100), in an Extensions list sent
   constructed or primitive, is refused too, on every OpenSSL version. OpenSSL 3.5.0 to 3.5.8 refuse to load it, and
   3.5.9 loads it and signs with it, so refusing it on every patch gives the same answer whichever 3.5 patch runs.
   The text for a CA certificate that can't be read names this length too, since OpenSSL 3.5.9 and later read it. Written
   again by OpenSSL it keeps the length, so the fix is to issue the certificate again.
   This is a signing refusal in `certificate.sign` and `crl.create`, not a parse rule: one of the OpenSSL-only
   refusals of decision 8, held against each OpenSSL version in the tests. Only the subjectKeyIdentifier crashes: putting long-form zero lengths at their limit in the values of 36 other extensions (11340 CA certificates, signing and making CRLs with and without the identifier copied) crashed OpenSSL 3.5.5 only where they were the subjectKeyIdentifier, and in CSRs (8928 of them, in attributes, the subject and requested extensions, read, printed and signed with and without `-copy_extensions copyall`) not at all.
   Any OpenSSL that dies on a signal, or on Windows on an exception, is reported as `OPENSSL_FAILED` naming it.
8. **The refusals are OpenSSL-only.** They exist because of how OpenSSL's config works, so they stay here, with the
   others listed in node-pki-schema's `docs/library-notes.md`, and node-pki-signer2's differential test asserts them.

## Consequences

- A parse result whose raw parts are named extensions or otherName values signs back through cert3. One with a raw
  general name or a name value given as der doesn't: the caller gives the whole extension as der, or the typed form.
  A subject value given as der can't be signed by cert3 at all, while node-pki-signer2 writes it.
- A later version could write some name values given as der through OpenSSL's string table (`stbl_section` masks for
  TeletexString, BMPString, UniversalString and NumericString), where the content maps back to text exactly. That
  would move a refusal, so it goes through node-pki-schema's list and the differential test first.
- `generateString` reads DER headers only to write them again. It is no reader: what it can't write it refuses, and
  OpenSSL's own output is the proof.
