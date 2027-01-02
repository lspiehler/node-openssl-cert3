# ADR 0008: Reading certificates and CSRs with OpenSSL

Status: accepted, 2026-12-24

## Context

node-pki-schema 0.2 (its ADR 0003) defines what a parsed certificate and a parsed CSR hold (`ParsedCertificate`,
`ParsedCsr`), and node-pki-signer2 builds a native reader to that shape. The two readers are a parser differential:
each must read on its own, so a mistake in one shows up as a difference, not twice. The schema's first rule is that a
parse fails only where OpenSSL 3.5 fails. Its second is typed or raw: a part is typed only when it passes its own
check and its typed form, written by the schema's DER table, gives back the bytes that were sent. Otherwise the
smallest part that holds it is raw, as sent. cert3 is the OpenSSL half.

## Decision

1. **OpenSSL decides what is read.** `certificate.parse(input)` runs `openssl x509 -outform DER` and
   `csr.parse(input)` runs `openssl req -inform PEM -outform DER` on the CSR block it reads, or with `-inform DER`
   on the bytes after where its PEM read stopped (decision 8). Both take what node-pki-signer2's readers take, by the same
   rules: a string, sent as its UTF-8 bytes, or a Uint8Array, sent as it is, so `openssl x509` finds the first
   certificate, PEM or DER, as it does on standard input, and `openssl req` reads the first CSR block, or where its
   PEM read fails, a DER CSR right after where it stopped (a DER CSR alone is refused, saying to pass it in PEM
   form: looking for a BEGIN line, the PEM read reads it to the end). `openssl req` is given just the CSR it reads
   (decision 8). Empty input is `INVALID_OPTION`. OpenSSL never waits for a passphrase:
   `openssl x509` gets an empty one (`-passin pass:`), so an encrypted block it meets is not read and the next
   certificate is, and a CSR whose block is encrypted is refused before `openssl req` runs. Encrypted is a header
   `PEM_get_EVP_CIPHER_INFO` takes: `Proc-Type: 4,ENCRYPTED` ending its line, then `DEK-Info:` naming a cipher the
   openssl binary finds by `EVP_get_cipherbyname` and, where it takes one, its IV in hex. The ciphers are the binary's,
   asked once with `openssl list -cipher-algorithms` (its legacy ciphers and their aliases, the provider names grouped
   with one of them) and `openssl list -objects` (their object identifiers), only when a header names one. Not the
   OpenSSL Node links, which can be another version or built with other ciphers (AES-128-CBC-HMAC-SHA1 is one the
   binary takes and Node's 3.5 doesn't list, IDEA is left out of some builds, SM4-GCM has a NID in Node but no legacy
   cipher in the binary), and not a fixed table, which would be right for one build only. Held against `openssl req`
   over every name `list -objects` and the listing give, 3112 of them, with no difference. The IV length is Node's for
   the same cipher. The binary can't say it (`openssl enc` refuses the AES-CBC-HMAC ciphers as AEAD, and the listing
   has no values), so for the four AES-CBC-HMAC ciphers, which Node's OpenSSL doesn't list, cert3 keeps their length
   itself: 16 bytes, an AES block, held against `openssl req` in the tests. They exist only on x86-64 with AES
   instructions, so the tests ask the binary whether it lists them. RC5, which OpenSSL builds leave out unless enabled
   and Node's leaves out, gets 8 bytes and none in ECB from OpenSSL's definition (`crypto/evp/e_rc5.c`), unverified
   against a binary as none here has it. Every other legacy cipher of OpenSSL 3.5 (`crypto/evp/c_allc.c`) Node knows,
   IDEA included (8 bytes, none in ECB), so a binary built with IDEA gets its lengths from Node. For a cipher neither knows any IV counts
   as taken, so cert3 refuses a header the binary might refuse too, which is safe, where running OpenSSL on one it
   takes would wait for a passphrase. Any other header,
   `Proc-Type` or not (no DEK-Info, an unknown cipher, an IV cut short, `ENCRYPTED x`), OpenSSL refuses without asking,
   and the DER read follows. The encrypted block is refused because `openssl req` can't be given a passphrase, with
   the text of OpenSSL refusing it (node-pki-signer2 gives
   `UNSUPPORTED` there). Asked for one, OpenSSL waits on a terminal, reads the rest of the input as the passphrase
   without one, and can wait on a hidden console on Windows, so this is the same on every system. It is a deliberate
   exception to the letter of the schema's first rule: piped to `openssl req` with no terminal, an encrypted CSR
   followed by its passphrase as the rest of the input is read, and cert3 refuses it, since what OpenSSL does there
   depends on the terminal. Every OpenSSL child
   gets the input or nothing on standard input, no console on Windows and no terminal elsewhere. The input goes in on standard input and the DER comes back on standard output: nothing
   is written to a file. What OpenSSL refuses (it exits with a code other than 0) is `UNREADABLE_INPUT` at the
   schema's step (`parse certificate`,
   `parse CSR`), with OpenSSL's stderr in the error and a message that never quotes the input. A crash (a signal, or
   an exception on Windows) is no refusal: it stays `OPENSSL_FAILED`. That command is the
   result's recipe, so replaying it gives the DER the reader walked. The input is a placeholder in it: a CSR
   (`CSR`) is a secret, and text given as a certificate (`certificate`) can hold a private key's PEM block too. For
   a CSR it stands for the bytes `openssl req` was given (decision 8).
2. **The reader walks only what OpenSSL reads as structure, and asn1parse confirms exactly that.** `openssl x509`
   keeps the signed part as it was sent, BER included, so `src/tree.ts` reads headers as OpenSSL's
   `ASN1_get_object` does (indefinite lengths found as `asn1_find_end` finds them, long forms, high tags). A
   constructed element's elements are read only when the reader asks for them, so a value OpenSSL keeps opaque (a
   name's value, an algorithm's parameters, an otherName's or a CSR attribute's value) is never walked, whatever it
   holds. A SEQUENCE OF or SET OF is read in either form, as OpenSSL reads it. The walked elements are then
   confirmed by `openssl asn1parse`, element for element in order: offset, depth, header length, length, form and
   tag name, and no line besides. An opaque value is replaced by an OCTET STRING of zeros of the same size before
   asn1parse sees it, and a list sent primitive, which asn1parse doesn't look into, is confirmed as its own region.
   asn1parse's output is split by the lengths it prints itself, so a string's value, which it prints as it is, is
   skipped by its length and can never pass for a line, and an object identifier too long for its text is the hex
   dump it prints instead, line by line, checked against its length. Elements of universal tag 0 are elements
   wherever OpenSSL reads an element (only the octets 00 00 end contents), and asn1parse prints them so. The input
   and every typed extension's value go to one asn1parse run on standard input; where it fails, each tier (the
   input, a CSR's extension request, the extensions) is run apart, so a parse costs at most four asn1parse runs. An
   extension that isn't confirmed is raw; a certificate or request that isn't is `OPENSSL_FAILED`, since OpenSSL read
   it and the reader would be wrong.
3. **Values come from the schema's helpers, never from node-pki-signer.** Strings, times, versions, serial numbers,
   IP addresses, key sizes and algorithm names are made by node-pki-schema (`nameValueForm`, `readStringValue`,
   `readTime`, `readVersion`, `serialText`, `ipText`, `modulusBits`, `signatureAlgorithmFrom`,
   `publicKeyAlgorithmFrom`). cert3 decodes only object identifiers and small integers itself, by the rules of
   OpenSSL's `c2i` functions, in time in proportion to their length. An RSA or RSA-PSS key's size comes from Node's own
   OpenSSL (`createPublicKey`, the modulus it exports, see `src/rsa-modulus.ts`), and a key it can't load, or whose modulus is zero, has no size
   and is `other`, as the schema's ADR 0003 decision 8 says. Nothing from node-pki-signer's decoders is used, so the differential stays two
   readers.
4. **Typed or raw is decided by writing it back.** `src/encode.ts` writes each typed form by the schema's DER table,
   and a part is typed only when that gives the bytes that were sent and the schema's own check
   (`checkExtension`, `checkGeneralName`) takes it. That check sees a small stand-in for every raw part, since the
   rules about raw bytes (one DER element, its size) are signing's and never decide a parse. The stand-ins are the
   schema's (`withRawStandIns`), since they have to be values its checks take. A general name gets the check of the
   place it is in: the subjectAltName's own in a subjectAltName, `checkGeneralName` in a distribution point's
   fullName or crlIssuer and an access location. So an email `copy` or `move`, which OpenSSL reads as an instruction
   only in a subjectAltName, is raw there and typed anywhere else, where cert3 issues it and couldn't write it raw
   (node-pki-schema ADR 0003 decision 24). Raw general names and otherName values are tried first, the
   smallest part each time: an otherName value as `{ der }`, a general name as `{ type: 'raw', der }`, then the whole
   extension as `{ oid, critical, der }`. A name value that isn't text is `{ type, der }`. OpenSSL decodes an extension
   only when asked, so inside its value end-of-contents octets in a definite length are a part like any other: as an
   item of a SAN they are the raw name `{ type: 'raw', der: '0000' }`.
5. **What isn't written as signing writes it is kept as sent.** A time that isn't canonical (a GeneralizedTime
   before 2050, a UTCTime without seconds or with an offset, a fraction) gives `notBeforeDer`/`notAfterDer` beside
   its moment, and one OpenSSL reads but whose moment doesn't exist gives only the DER. A version that isn't a safe
   integer gives `versionDer`. A version left out is 1. Unique identifiers are their whole fields as sent. The
   signature algorithm's parameters go to `signatureAlgorithmFrom` as sent. A CSR's signature algorithm is the one
   outside the request info, as sent (node-pki-signer2 reads it so too): `openssl req` writes it again in DER, so it
   is taken from the bytes OpenSSL was given (decision 8), the CSR block's or those after where the PEM read stopped.
   It is used when its request info is the one OpenSSL read, and asn1parse confirms it with the rest.
6. **A CSR's extension request is the one OpenSSL 3.5 reads.** The first PKCS #9 extension request is used. One with
   no value, a value that isn't a SEQUENCE, or extensions OpenSSL can't read (an extension value whose constructed
   pieces nest more than six deep, or hold end-of-contents octets inside a definite length, as `asn1_collect`
   refuses) gives no extensions, and Microsoft's is
   then not looked at. OpenSSL reads the extension request only when it is asked for the extensions, with the
   `ASN1_get_object` its asn1parse uses, so the request is confirmed on its own: one asn1parse can't read gives no
   extensions, as `openssl req` on that OpenSSL shows none (before 3.5.9, an extension value with a long-form zero
   length that ends its extension, `048100`, is one). The minimum OpenSSL stays 3.5.0. An empty one falls through to Microsoft's. The first value of a request with several is used,
   and that attribute is kept whole in `other`. A challenge password or unstructured name is text only when it is
   sent once, with one value of a string type its check takes. Everything else is in `other` as sent.
7. **A parsed CSR is a secret.** Its challenge password and other attributes can hold the SCEP challenge, so it is
   never logged or put in an error. The asn1parse run takes the CSR's DER on standard input as a secret too.
8. **`openssl req` is given the CSR it reads, not the input.** On Windows `openssl req` reads standard input in
   text mode for its PEM read (apps/lib/apps.c `dup_bio_in` with `BIO_FP_TEXT`), where a byte 0x1a ends the input
   and CR LF becomes LF, so the same bytes read otherwise there than on Linux: a CSR block whose lines end in 0x1a is
   refused there. So `src/pem.ts` reads the input as OpenSSL 3.5
   reads it on Linux (`load_csr_autofmt`): its PEM read line by line as `PEM_read_bio_X509_REQ` reads it on a file
   BIO, the base64 decoded as `EVP_DecodeUpdate` decodes it, and where it fails, where it stopped. The input is read in
   pieces of at most 254 bytes, a NUL ending a piece's text. A UTF-8 BOM is taken off the first piece read looking for
   each block. The trailing bytes `sanitize_line` takes off are the control bytes, the space and, where char is signed
   as on x86-64 (Linux, macOS, Windows) and Apple's arm64, every byte from 0x80. Where char is unsigned (Linux on
   arm64, POWER, s390x), `openssl req` given the input keeps those bytes, and a line ending in one reads otherwise
   there, so cert3 reads as signed char on every system. A BEGIN line starts its piece, a block of another name is
   read to its END line and passed over, header lines go up to an empty line, and the END line's name is compared. The CSR block's bytes go to
   `openssl req -inform PEM` as PEM, and where OpenSSL doesn't read them as a CSR, or the PEM read fails, the input
   from where it stopped goes to `openssl req -inform DER`, which reads standard input in binary mode. Whether the
   bytes are a CSR stays OpenSSL's. `certificate.sign` gives `req -x509 -in -` the CSR block's bytes as PEM the same
   way, and refuses the CSR where the PEM read reads no CSR block (option `csr` is PEM, and given the text, OpenSSL on
   Windows would read it in text mode) or an encrypted one, as `csr.parse` does. `openssl x509` and `openssl asn1parse -inform DER` read
   standard input in binary mode, so they are given the input as it is. Tests compare what OpenSSL reads given the
   input on Linux with what it reads given the bytes this finds, in fixed layouts and in layouts changed at random,
   and the fixed ones run on Windows.

## Consequences

- The reader reads exactly what `openssl x509` and `openssl req` read from standard input, PEM quirks included.
  The tests hold each case against the openssl binary.
- **A warning for callers.** Bytes are given to `openssl x509` as they are, and it reads the first certificate it
  finds, PEM or DER, wherever it is. So DER bytes that hold a PEM certificate somewhere inside (in an extension, a
  name, any value) parse as that certificate, not as the DER around it. A caller that must have the certificate the
  bytes are, as DER, checks that the bytes start with it, or passes PEM it built.
- A parse costs two OpenSSL runs, and at most five where asn1parse refuses one run over everything.
- **Parse time grows with the input, and callers cap its size.** A parse takes up to a few seconds per MiB of input.
  On a 3.1 GHz Xeon E-2324G a certificate of about 1 MiB took 0.6 s with one opaque value, 0.7 to 0.8 s with 1,000
  object identifiers of 1,000 bytes or 100,000 short ones, and 1.1 s with 50,000 DNS names. The library caps neither
  the input's size nor an object identifier's length: by node-pki-schema's first rule a parse fails only where
  OpenSSL fails. A caller that takes input from others caps its size before it calls
  `parse`.
- The confirmation proves the reader's structure, not its values; those are the schema's, shared with the native
  reader, which is what the differential compares.
- The result is `{ certificate, recipe }` or `{ csr, recipe }`, because `signOptionsFrom` and `csrOptionsFrom` refuse
  fields they don't know.
