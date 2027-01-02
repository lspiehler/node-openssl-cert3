# Changelog

Before 1.0 a minor release can hold breaking changes, and they are marked here. The README says which unions grow
without that being a breaking change.

## 0.3.1, unreleased

- Parsing a certificate or CSR takes time in proportion to its size, whatever RSA key it holds. Before, a very
  long public exponent kept the process busy, as the key's size came from node:crypto's `asymmetricKeyDetails`, whose
  time grows with the square of the exponent's length

## 0.3.0, 2026-12-28

- With node-pki-schema 0.4.0, whose changelog has the whole list. Its two new types, `SignedCertificateTimestamp` and
  `TemplateNameEncoding`, are exported here too
- New named extensions, issued and read: `microsoftTemplateInformation`, `microsoftTemplateName`,
  `microsoftApplicationPolicies`, `microsoftSid`, `ocspNoCheck` and `signedCertificateTimestamps` ([ADR 0009](docs/adr/0009-more-parts-typed.md)). A parse result gave
  them as `{ oid, critical, der }` before, so look them up with `findExtension`
- **Breaking**: with `ordering: 'recommended'`, the default, those six come after subjectAltName and before other custom
  extensions, also when they are given as `{ oid, critical, der }`. They kept the order given among the custom ones before
- **Breaking**: a parse result types a path length without `ca: true`, and a usage, policy or TLS feature listed twice.
  Signing refuses them as options, so a result's extensions given to signing as they are can be refused where they were
  der before. `signOptionsFrom` and `csrOptionsFrom` still give them as der
- A policy notice in a BMPString, `encoding: 'bmp'`, in options and in parse results
- A challenge password of up to 16,384 bytes, 255 characters before, and `challengePasswordEncoding`, its string type, in
  options and in what a CSR reads as. A CSR made again keeps the password's string type, unless that type doesn't allow
  the characters it holds

## 0.2.0, 2026-12-26

The first version on npm, under the MIT licence. It needs Node.js 24.11 and OpenSSL 3.5, or later.

- Keys: `key.generate` and `key.publicKey`. OpenSSL gets a private key only encrypted with a one-time passphrase
  ([ADR 0002](docs/adr/0002-private-keys-reach-openssl-encrypted.md))
- CSRs: `csr.create`
- Certificates: `certificate.sign` for a CSR and `certificate.selfSign` ([ADR 0003](docs/adr/0003-signing-with-req.md)),
  with the CA constraints and RSA-PSS ([ADR 0004](docs/adr/0004-ca-constraints-and-rsa-pss.md))
- CRLs: `crl.create`, with partitioned and delta CRLs ([ADR 0006](docs/adr/0006-crls-with-openssl-ca.md))
- Reading: `certificate.parse` and `csr.parse` ([ADR 0008](docs/adr/0008-openssl-reader.md)), and raw forms, so what
  they give signs again ([ADR 0007](docs/adr/0007-raw-forms.md))
- The option types and checks come from [node-pki-schema](https://github.com/lspiehler/node-pki-schema), which
  node-pki-signer2 shares, and what an application needs of it is exported here too
  ([ADR 0005](docs/adr/0005-options-and-checks-from-node-pki-schema.md))

## 0.1.0, not on npm

- `createOpenSSL` with the version check, `run` with its working folder, timeout and concurrency limit, `Cert3Error` and
  its codes, and recipes ([ADR 0001](docs/adr/0001-openssl-native-with-recipes.md))
