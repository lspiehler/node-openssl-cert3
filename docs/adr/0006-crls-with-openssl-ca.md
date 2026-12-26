# ADR 0006: CRLs are signed with `openssl ca -gencrl`

Status: accepted, 2026-12-24

## Context

node-openssl-cert2's `crl.generate` took a CA database the caller wrote, a number of days, a fixed hash, and no CRL
number or authority key identifier. Its CRLs are version 2 only because the entries carry reason codes. The CRL options
and their RFC 5280 checks live in node-pki-schema (its ADR 0002). Partitioned CRLs are needed from the start, and room
for delta and indirect CRLs. OpenSSL 3.5's `openssl ca` has `-crl_lastupdate` and
`-crl_nextupdate`, so both times can be exact.

## Decision

1. `crl.create` runs `openssl ca -gencrl` with `-cert ca.pem -keyfile key.pem`, the key encrypted with a one-time
   passphrase as ADR 0002 decides, and `-crl_lastupdate` and `-crl_nextupdate` set to the times given.
2. cert3 writes the CA database (`index.txt`) from `entries` in the fresh working folder, one revoked line per entry,
   and never reads a caller's database. The line's expiry and subject are unused by a CRL, so they are fixed values.
   The CRL number is written to the `crlnumber` file, and OpenSSL issues it as the last CRL extension.
3. `default_md = default` leaves the hash to the key, as `req` does, and `-md` and `-sigopt` carry the signature
   options, from the same choice as certificates.
4. OpenSSL sorts the entries by serial number as unsigned integers, so the CRL lists them that way whatever the
   order given. node-pki-schema's `checkCrl` returns them in that order too.
5. These are issued exactly, each checked byte for byte in the tests:
   - every entry, with reasonCode for unspecified, keyCompromise, cACompromise, affiliationChanged, superseded,
     cessationOfOperation, certificateHold and removeFromCRL
   - invalidityDate, through the database's `keyTime` and `CAkeyTime`, so only with keyCompromise and cACompromise
   - authorityKeyIdentifier, copied (`keyid:always`) or given (`DER:`)
   - issuingDistributionPoint with every field, from OpenSSL's `issuingDistributionPoint = critical,@section`.
     onlySomeReasons is the minimal BIT STRING DER asks for, and a false flag is left out
   - deltaCRLIndicator, which OpenSSL can't set by name, written as `DER:` with the INTEGER cert3 encodes from the
     base number `checkCrl` returns, which has no leading zero octets
   - freshestCRL, from the same sections as crlDistributionPoints
   - custom extensions as `DER:`
6. These are refused, because `openssl ca -gencrl` can't issue them exactly:
   - the reasons privilegeWithdrawn and aACompromise (the database doesn't know them)
   - an invalidityDate with any other reason, or none
   - a revocation date before 1950 or after 2049 (the database takes UTCTime only)
   - an entry's certificateIssuer, so an indirect CRL can't name other issuers yet. Code that builds the DER
     (ADR 0001 decision 1) can write it later
   - text outside ASCII in a nameRelativeToCRLIssuer or in a directory name, which OpenSSL reads as ASCII
7. `openssl ca` prints "Using configuration from crl.cnf" on stderr every time, so that line isn't a warning. Any
   other line on stderr refuses the CRL, as for certificates.
8. The shared checks run before the ones only OpenSSL needs, as in `certificate.sign`, so both libraries refuse the
   same options with the same text first.
9. The CA certificate isn't checked for `cRLSign`. CA certificates are the caller's, and older CAs may lack it, but
   verifiers reject the CRLs of a CA whose keyUsage has no `cRLSign` ("key usage does not include CRL signing").

## Consequences

- An application that moves from node-openssl-cert2 gets three differences: the CRL has a number, which the application
  must count per CA, thisUpdate is the time given instead of the moment OpenSSL runs, and an authorityKeyIdentifier is
  added only when it is listed (RFC 5280 asks for one in every CRL).
  The fields node-openssl-cert2 issues are compared with its output in `test/cert2.test.ts`.
- Delta CRLs are verified with `openssl verify -crl_check -use_deltas`: a delta revoking a certificate makes it
  revoked, and removeFromCRL takes a held certificate off. OpenSSL looks for a delta only when the certificate or
  the complete CRL has freshestCRL.
- Partitions are verified with `openssl verify -crl_check`: a certificate is checked only against the CRL whose
  issuingDistributionPoint names its crlDistributionPoints, a CRL for the other partition gives "different CRL
  scope", and CRLs split by reason are combined only with `-extended_crl`. To use partitions, each
  certificate's crlDistributionPoints has to name its partition's URL when it is issued, and the application has to
  decide which partition a revoked serial number lands in (by certificate type, by template, or by serial range) and
  serve each partition at its URL. A CRL partitioned by reason (`onlySomeReasons`) can hold only entries with those
  reasons, so certificates revoked without a reason, or with unspecified, need a partition that covers all reasons.
  A certificate issued before partitions keeps the old URL, so the full CRL stays until the last of those expires.
- node-pki-signer2 matches these bytes: CRLs signed with the Ed25519 fixture key are pinned in
  `test/fixtures/`: `crl.pem`, `crl-partition.pem`, `crl-relative.pem` (a nameRelativeToCRLIssuer), and
  `crl-delta-base.pem` with its delta `crl-delta.pem`. Its differential test lists the refusals above as
  OpenSSL's own.
