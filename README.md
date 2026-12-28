# node-openssl-cert3

Create keys and CSRs, sign certificates and CRLs, and read certificates and CSRs in Node.js with the openssl command
line. Options mirror X.509, errors have codes, and every result carries its **recipe**: the files and openssl commands
that made it, with secrets left out, so you can run them yourself.

It is the successor to [node-openssl-cert2](https://github.com/lspiehler/node-openssl-cert2), with a new API of
promises. [node-pki-signer2](https://github.com/lspiehler/node-pki-signer2) takes the same options and signs natively,
without running OpenSSL.

## Install

```sh
npm install node-openssl-cert3
```

- **Node.js** 24.11 or later. The package is an ES module with its own TypeScript types
- **OpenSSL** 3.5 or later, the `openssl` command, which this package doesn't bring. `openssl version` shows yours. An
  older one is refused with `OPENSSL_TOO_OLD`, and so are pre-releases and LibreSSL
- **Linux and Windows** are tested. macOS isn't

## First call

A root CA, and a server certificate it signs:

```js
import { createOpenSSL } from 'node-openssl-cert3';

const openssl = await createOpenSSL(); // checks that `openssl` is 3.5 or later

const caKey = await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' });
const root = await openssl.certificate.selfSign({
  key: { pem: caKey.privateKey },
  subject: [[{ type: 'commonName', value: 'Example Root CA' }]],
  validity: { notBefore: '2027-01-01T00:00:00Z', notAfter: '2037-01-01T00:00:00Z' },
  extensions: [
    { name: 'subjectKeyIdentifier' },
    { name: 'basicConstraints', ca: true },
    { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
  ],
});

const serverKey = await openssl.key.generate({ algorithm: 'EC', curve: 'P-256' });
const { csr } = await openssl.csr.create({
  key: { pem: serverKey.privateKey },
  subject: [[{ type: 'commonName', value: 'www.example.com' }]],
});
const { certificate, recipe } = await openssl.certificate.sign({
  csr, // only its public key is used
  ca: { certificate: root.certificate, key: { pem: caKey.privateKey } },
  subject: [[{ type: 'commonName', value: 'www.example.com' }]],
  validity: { notBefore: '2027-01-01T00:00:00Z', notAfter: '2027-04-01T00:00:00Z' },
  extensions: [
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier' },
    { name: 'extendedKeyUsage', usages: ['serverAuth'] },
    { name: 'subjectAltName', names: [{ type: 'dns', value: 'www.example.com' }] },
  ],
});

console.log(certificate); // -----BEGIN CERTIFICATE----- ...
console.log(recipe.steps[0].argv.slice(0, 5)); // [ 'openssl', 'req', '-x509', '-config', 'certificate.cnf' ]
console.log(recipe.files['key.pem']); // { secret: 'private key' }
```

`createOpenSSL(options)` takes these, all optional:

- **bin** - The openssl binary. Default `openssl` from the PATH
- **timeout** - Milliseconds one command may run before it is stopped. Default 30000
- **maxConcurrent** - How many commands run at once. Default the number of CPUs
- **tmpdir** - Where working folders are made. Default `/dev/shm`, which is memory, on Linux when it is there, else the
  system's temporary folder

Operations take a `signal` (an `AbortSignal`) among their options, and `parse` takes it in a second argument.

## What is refused

Options are checked before anything runs. What can't be issued exactly as asked is refused with `INVALID_OPTION`, never
dropped or changed, and the message names the option and the fix:

```js
import { Cert3Error } from 'node-openssl-cert3';

try {
  await openssl.csr.create({ key: { pem: serverKey.privateKey }, subject: [[{ type: 'countryName', value: 'USA' }]] });
} catch (error) {
  if (!(error instanceof Cert3Error)) throw error;
  console.log(error.code); // INVALID_OPTION
  console.log(error.message); // create CSR: subject[0][0].value must be exactly 2 characters for countryName
}
```

The checks shared with node-pki-signer2 are in
[node-pki-schema's README](https://github.com/lspiehler/node-pki-schema#what-is-refused): unknown fields, subject values
beyond their type's limits, extensions that contradict each other, keys that can't sign. **The syntax of a DNS name,
email or URI in a subjectAltName isn't checked.** These are refused only here, because OpenSSL can't issue or use them:

- **Text that isn't ASCII** inside a directory name in an extension
- **Attributes on a CSR** with an empty subject
- **One attribute type with two string types** in one certificate or CSR
- **A subject over 24,000 characters** in `certificate.sign`, since it goes on OpenSSL's command line
- **An authorityKeyIdentifier listed before the subjectKeyIdentifier** with `ordering: 'asGiven'`
- **An otherName value given as der** that OpenSSL would write differently
- **A name's value or a general name given as der** - Give the typed form, or the whole extension as
  `{ oid, critical, der }`
- **A subject or authority key identifier given as der in 2 bytes or less** in a certificate, which OpenSSL leaves out
- **An authorityKeyIdentifier that would copy a subjectKeyIdentifier OpenSSL can't read**, in a self-signed certificate
- **A CA certificate OpenSSL can't read or crashes on** - One with a header in its PEM block, with base64 or DER it
  can't read, with an extension value OpenSSL 3.5.0 to 3.5.8 can't read (a zero length in the long form, `048100`), or
  whose subjectKeyIdentifier isn't an OCTET STRING
- **In a CRL**, what `openssl ca` can't write. The [CRLs](#crls) section lists it

A CSR whose signature doesn't match its public key is refused with `CSR_SIGNATURE_INVALID`. Limits of your own, such as
a certificate that must not outlive its CA, are up to you.

## How secrets are handled

- **Private keys** - OpenSSL never gets the PEM or passphrase you pass. node:crypto opens the key, and it is written
  again in memory, encrypted with a one-time passphrase. That goes to OpenSSL on standard input or, where OpenSSL only
  reads a file, in a working folder that is removed after the command. A generated key comes back on standard output and
  is never in a file ([ADR 0002](docs/adr/0002-private-keys-reach-openssl-encrypted.md))
- **Passphrases and challenge passwords** - In environment variables of the openssl process, never in arguments or
  files. On Windows a passphrase that isn't ASCII goes on standard input
- **Working folders** - Only your user can read them on Linux and macOS (0700, files 0600). On Windows they take the
  permissions of the folder they are in. A process that is killed can leave one behind, but no key in it that can be
  read
- **Recipes and errors** - A secret is a placeholder such as `{ secret: 'private key' }`, and is taken out of `stderr`
  (unless it is under 4 characters long). A CSR counts as a secret, since it can hold a challenge password. Everything
  else is there, names and the CA certificate included
- **OpenSSL's environment** - `PATH` (and `SystemRoot` on Windows) and what the recipe lists. No configuration of the
  system is read: OpenSSL gets an empty config or the one in the recipe

**Yours to protect**: the private key `key.generate` returns, which is encrypted only when you give a `passphrase`, and
what `csr.parse` returns, which can hold a challenge password. Never log either.

## Running other commands

`openssl.run(step, command)` runs any openssl command the same way, in a fresh working folder:

```js
const result = await openssl.run('list curves', { args: ['ecparam', '-list_curves'] });
console.log(result.stdout.toString().includes('prime256v1')); // true
```

`files` are written before it runs and `outputs` read back after. Mark what is secret, and it stays out of the recipe
and `stderr`: a file or `stdin` as `{ content, secret: 'private key' }`, an argument or environment variable as `{
value, secret: 'key passphrase' }`. An argument is visible to every user of the machine while the command runs, so give
secrets in `env`. In a config file, name such a variable (`field = INT:$ENV::FIELD`) instead of writing the secret
there: OpenSSL reads quotes, escapes and comments in the file, and can repeat what it made of them in `stderr`, where
only the text as you wrote it is recognised. A file is written as you give it, so encrypt a private key you put in one.
The arguments are yours: nothing checks them, so don't build them from input you don't trust.

## Keys

```js
const { privateKey, publicKey } = await openssl.key.generate({ algorithm: 'RSA', bits: 3072 });
// or { algorithm: 'EC', curve: 'P-256' | 'P-384' | 'P-521' }, { algorithm: 'ED25519' },
// { algorithm: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' }; passphrase encrypts the key (PKCS#8, AES-256-CBC)
const { publicKey: again } = await openssl.key.publicKey({ key: { pem: privateKey } });
```

Keys are PEM in and out: `{ pem, passphrase? }` wherever a key is used.

Only keys that sign are read, and any other is refused with `INVALID_OPTION` before OpenSSL runs:

- RSA with two primes and at most 16,384 bits
- EC on P-256, P-384 or P-521, with a private key from 1 to one less than the curve's order
- Ed25519, Ed448, ML-DSA and SLH-DSA

The PEM holds the key alone, in at most 64 KiB. An encrypted key that would take too long to decrypt is refused too,
with the limits in node-pki-schema's
[ADR 0004](https://github.com/lspiehler/node-pki-schema/blob/master/docs/adr/0004-encrypted-key-cost-and-caller-values.md).

On Windows, OpenSSL reads a passphrase that isn't ASCII as one line of at most 1023 bytes. So there `key.generate`
refuses such a passphrase when it holds a line break or other control character, or is longer than 1023 bytes as UTF-8.
ASCII passphrases, and every passphrase on other systems, take the full 1024 bytes
([ADR 0002](docs/adr/0002-private-keys-reach-openssl-encrypted.md)).

## CSRs

```js
const { csr, recipe } = await openssl.csr.create({
  key: { pem: privateKey },
  subject: [
    [{ type: 'countryName', value: 'US' }],
    [{ type: 'organizationName', value: 'Example' }],
    [{ type: 'commonName', value: 'host01.example.com' }],
  ],
  extensions: [
    { name: 'subjectAltName', names: [{ type: 'dns', value: 'host01.example.com' }] },
    { name: 'keyUsage', usages: ['digitalSignature'] },
    { name: 'extendedKeyUsage', usages: ['serverAuth'] },
    { oid: '1.2.3.4', critical: false, der: '0500' },
  ],
  attributes: { challengePassword: 'kept out of the recipe' },
});
```

- **Subject** - An ordered list of RDNs, each a list of `{ type, value }`. A type is one of `SUBJECT_TYPES` or an object
  identifier; any type may repeat; several attributes in one RDN make a multi-valued RDN. An empty list is an empty
  subject.
- **Ordering** - `'recommended'` (the default) issues the subject in the CA/Browser Forum order of `SUBJECT_TYPES`
  (types given as object identifiers come after, in the order given) and the extensions in `EXTENSION_ORDER` (custom
  extensions last). `'asGiven'` issues both exactly as listed, except that the attributes within one multi-valued RDN
  are always sorted, as DER requires. Names in subjectAltName always keep their order.
- **String encoding** - `'default'` writes PrintableString for countryName, jurisdictionCountryName, serialNumber and
  dnQualifier, IA5String for domainComponent and emailAddress, UTF8String for the other named types; a type given as
  another object identifier gets OpenSSL's choice, nearly always UTF8String. `'printableWherePossible'` writes
  PrintableString wherever the value allows it, as AD CS does, and UTF8String otherwise. One attribute can ask for
  another type with `encoding: 'utf8' | 'printable' | 'ia5'`; OpenSSL sets it per attribute type, so attributes of the
  same type that would come out differently are refused.
- **Extensions** - `subjectAltName` (`dns`, `ip`, `email`, `uri`, `registeredId`, `dirName` and `otherName` names),
  `keyUsage`, `extendedKeyUsage`, `basicConstraints`, `subjectKeyIdentifier`, `certificatePolicies`,
  `crlDistributionPoints`, `authorityInfoAccess`, `tlsFeature`, for a CA `nameConstraints`, `policyConstraints` and
  `inhibitAnyPolicy`, in certificates `authorityKeyIdentifier`, Microsoft's `microsoftTemplateInformation`,
  `microsoftTemplateName`, `microsoftApplicationPolicies` and `microsoftSid`, `ocspNoCheck`,
  `signedCertificateTimestamps`, and any other as `{ oid, critical, der }` with `der` the extnValue's content in hex. Leaving `critical` out keeps the default: subjectAltName is critical on an empty subject,
  basicConstraints for a CA, keyUsage and the three CA constraints always.
- **Raw forms** - What a parse result gives raw is issued byte for byte where OpenSSL's config can write it
  ([ADR 0007](docs/adr/0007-raw-forms.md)). A named extension can be given as `{ oid, critical, der }` too, and a
  subject or authority key identifier given that way is the one issued, with no other computed beside it. An otherName's
  value can be `{ der }`, written through OpenSSL's ASN1_generate_nconf, which writes most elements exactly. OpenSSL's
  config writes a name's values only from text and a general name only from its typed form, so an attribute given as
  `{ type, der }` and a general name given as `{ type: 'raw', der }` are refused, with the fix: give the typed form, or
  the whole extension as `{ oid, critical, der }`. In a CRL only the typed form is offered, since
  issuingDistributionPoint and freshestCRL can't be given as der; what has no typed form there can't be issued in a CRL.
- **Attributes** - `challengePassword` (a secret, at most 16,384 bytes as UTF-8) and `unstructuredName`, written as
  PrintableString or UTF8String as `stringEncoding` decides. `challengePasswordEncoding` asks for another string type for
  the password: `'utf8'`, `'printable'`, `'ia5'`, `'teletex'`, `'bmp'`, `'universal'` or `'numeric'`. A name in the CSR
  with an attribute of the same type (1.2.840.113549.1.9.7 or `unstructuredName`) that would come out in another string
  type is refused.
- **Signature** - `signature: { hash, padding }`, both optional. Left out, RSA and EC keys sign with sha256, whatever
  the curve.
  - `hash` is `sha256`, `sha384` or `sha512`, for RSA and EC keys. Other keys (Ed25519, Ed448, ML-DSA, SLH-DSA) sign
    without a separate hash, so a hash given for them is refused.
  - `padding` is `'pkcs1'` (the default) or `'pss'`, for RSA keys only. PSS uses the same hash for MGF1 and a salt as
    long as the hash (sha256 when no hash is given), the only encodings the CA/Browser Forum allows and Go's crypto/x509
    verifies. A key restricted to PSS (an RSA-PSS key) always signs PSS: with the hash it is restricted to, or, when the
    key holds no restriction, as `padding: 'pss'` does. A key restricted to any other encoding is refused, and so is PSS
    with a hash too long for the key. Go can't verify what an RSA-PSS key signs, so prefer a plain RSA key with
    `padding: 'pss'`.

## Certificates

```js
const CA_YEARS = { notBefore: '2026-12-17T18:00:00Z', notAfter: '2036-12-17T18:00:00Z' };
const root = await openssl.certificate.selfSign({
  key: { pem: caKey.privateKey }, // a private key, as in Keys
  subject: [[{ type: 'commonName', value: 'Example Root CA' }]],
  validity: CA_YEARS,
  extensions: [
    { name: 'subjectKeyIdentifier' },
    { name: 'basicConstraints', ca: true },
    { name: 'keyUsage', usages: ['keyCertSign', 'cRLSign'] },
  ],
});

const ca = { certificate: root.certificate, key: { pem: caKey.privateKey } };
const { certificate, recipe } = await openssl.certificate.sign({
  csr,
  ca,
  subject: [[{ type: 'commonName', value: 'host01.example.com' }]],
  validity: { notBefore: '2026-12-17T18:00:00Z', notAfter: '2027-12-17T18:00:00Z' },
  extensions: [
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier' },
    { name: 'subjectAltName', names: [{ type: 'dns', value: 'host01.example.com' }] },
    { name: 'certificatePolicies', policies: [{ oid: '2.23.140.1.2.1' }] },
    {
      name: 'crlDistributionPoints',
      points: [{ fullName: [{ type: 'uri', value: 'http://pki.example.com/ca.crl' }] }],
    },
    {
      name: 'authorityInfoAccess',
      access: [{ method: 'caIssuers', location: { type: 'uri', value: 'http://pki.example.com/ca.crt' } }],
    },
  ],
});
```

- **The CSR gives only its public key.** The subject and extensions are the ones you pass; what the CSR asks for is
  ignored. A CSR whose signature doesn't match its public key is refused with `CSR_SIGNATURE_INVALID`.
- **Only the extensions you list are issued**, key identifiers included: most certificates should list
  `subjectKeyIdentifier` and `authorityKeyIdentifier`.
- **Validity** is two UTC times to the second. A certificate may outlive its CA; limiting that is up to you.
- **Serial number** - `serialNumber` in hex, above zero and at most 20 bytes. Left out, 20 random bytes.
- `subject`, `ordering`, `stringEncoding` and `signature` work as they do for CSRs.
- **Certificate policies** take qualifiers in order: `{ cps: 'https://…' }` and
  `{ userNotice: { explicitText, encoding, organization, noticeNumbers } }`.
- **CA constraints** need `basicConstraints` with `ca: true` in the same list, in certificates and CSRs alike, since
  verifiers don't check this themselves.
  - `nameConstraints: { permitted, excluded }` limits the names in the certificates below the CA, at least one list,
    each in the order given. A `dns` value such as `example.com` covers that name and every name under it; a leading dot
    is refused. `email` is a mailbox, a host or, with a leading dot, the hosts under a domain, and a mailbox's local
    part is an RFC 5322 dot-atom, as Go reads it; `uri` is a host or the hosts under one; a host is never an IP address;
    `ip` is a CIDR range such as `10.0.0.0/8`, with no bits beyond its prefix, and an IPv4 range is written as IPv4; and
    `dirName` is a directory name. `otherName` and `registeredId` are refused, because OpenSSL and Go reject the
    certificates under such a CA. An empty excluded DNS name, meaning no DNS names at all, isn't supported yet.
  - `policyConstraints: { requireExplicitPolicy, inhibitPolicyMapping }` (at least one) and
    `inhibitAnyPolicy: { skipCerts }` take whole numbers from 0 to 255. OpenSSL applies them only when policy checking
    is on (`openssl verify -policy_check`); Go always does.
  - OpenSSL and Go enforce name constraints differently. Go rejects every certificate below a CA whose critical name
    constraints include a directory name; with `critical: false` it ignores that one constraint. Go doesn't check a
    common name without subjectAltName, which OpenSSL checks as a DNS name. And Go takes an email or uri host constraint
    to cover the hosts under it too, where OpenSSL takes that host only. Other name types are not constrained by a list
    of one type: a CA limited to DNS names should exclude IP ranges too, such as `0.0.0.0/0` and `::/0`.

## CRLs

```js
const { crl, recipe } = await openssl.crl.create({
  ca,
  thisUpdate: '2026-12-24T18:00:00Z',
  nextUpdate: '2027-01-24T18:00:00Z',
  number: '2a', // hex; give each CRL of the CA a higher number
  entries: [
    { serialNumber: '0a1b2c', revocationDate: '2026-12-01T12:00:00Z', reason: 'keyCompromise' },
    { serialNumber: '7d', revocationDate: '2026-12-02T08:30:00Z' },
  ],
  extensions: [{ name: 'authorityKeyIdentifier' }],
});
```

The CRL is PEM. `openssl ca -gencrl` signs it, with a CA database cert3 writes from `entries` in a fresh working folder
([ADR 0006](docs/adr/0006-crls-with-openssl-ca.md)).

- **Every CRL has a CRL number**, so it is always version 2. Entries come out sorted by serial number, as OpenSSL sorts
  them. An empty `entries` list makes a CRL that revokes nothing.
- **Times** are UTC to the second. Before 1950 and from 2050, thisUpdate and nextUpdate are GeneralizedTime. A
  revocation date must be from 1950 to 2049, because OpenSSL's database takes UTCTime only.
- **Reasons** are RFC 5280's names. `privilegeWithdrawn` and `aACompromise` are refused because `openssl ca` can't write
  them. `unspecified` is written as code 0, but RFC 5280 asks for no reason instead. `removeFromCRL` only goes in a
  delta CRL. An `invalidityDate` needs reason `keyCompromise` or `cACompromise`, the only two OpenSSL writes it with.
- **Extensions** are issued in the order given, with the CRL number after them.
  - `authorityKeyIdentifier` copies the CA certificate's subjectKeyIdentifier, or takes a `keyIdentifier`.
  - `issuingDistributionPoint` makes a partitioned CRL: `fullName` (usually the URL the certificates'
    crlDistributionPoints name) or `nameRelativeToCRLIssuer`, `onlyContainsUserCerts`, `onlyContainsCACerts`,
    `onlyContainsAttributeCerts`, `onlySomeReasons` and `indirectCRL`. It is always critical.
  - `deltaCRLIndicator: { baseCrlNumber }` makes a delta CRL, and `freshestCRL: { points }` tells where the delta CRLs
    of a complete CRL are.
  - Any other extension is `{ oid, critical, der }`.
- **Indirect CRLs** can be marked with `indirectCRL: true`, but an entry's `certificateIssuer` is refused, because
  `openssl ca` can't write it.
- `signature` works as it does for certificates.
- **The CA certificate** is used as it is given, and refused where `certificate.sign` can't read it either, an encrypted
  one included. Verifiers reject a CRL whose CA certificate has a keyUsage without `cRLSign`, so give such a CA one with
  it.
- OpenSSL checks a certificate against the partition its crlDistributionPoints names (`openssl verify -crl_check`), and
  combines CRLs partitioned by reason only with `-extended_crl`. In a CRL with `onlySomeReasons`, every entry has one of
  those reasons. OpenSSL uses a delta CRL with `-use_deltas`, and looks for one only when the certificate or the
  complete CRL has freshestCRL. Go reads these CRLs and checks their signatures, but not their partitions or deltas.

## Reading

```js
import { signOptionsFrom } from 'node-openssl-cert3';

const { certificate: parsed } = await openssl.certificate.parse(certificate); // PEM text, or PEM or DER bytes
console.log(parsed.subject); // [ [ { type: 'commonName', value: 'host01.example.com', encoding: 'utf8' } ] ]

// the same content for another key: csr and ca as above
const renewed = await openssl.certificate.sign({ ...signOptionsFrom(parsed), csr, ca });

const { csr: request } = await openssl.csr.parse(csr); // a secret: it can hold the challenge password
```

- **What is read** - What `openssl x509` and `openssl req` read from standard input: the first certificate, PEM or DER,
  and the first CERTIFICATE REQUEST block. A CSR in DER alone is refused, so give a CSR as PEM. Both take a string or a
  `Uint8Array`. What OpenSSL refuses is `UNREADABLE_INPUT`, and empty input is `INVALID_OPTION`. The exact rules are in
  [ADR 0008](docs/adr/0008-openssl-reader.md)
- **Check what was read** - `openssl x509` reads a PEM certificate that starts a line anywhere in the bytes, so DER
  bytes that hold one inside can parse as that one. Check that the bytes start with the certificate you mean when that
  matters
- **The recipe** - The openssl command that read the input, with the input as a placeholder, since it can hold a private
  key or a challenge password. Nothing is written to a file
- **The result** - A `ParsedCertificate` or `ParsedCsr`. `findExtension` finds an extension in it, typed or raw. Each
  part is typed only when it passes its check and writing it back gives the bytes that were sent. Text in a subject, an issuer or a CSR attribute is typed too when its length or tag is written longer than DER allows, and is signed again in DER. An `unstructuredName`, and a challenge password with characters its string type doesn't allow, are signed again in the string type `csr.create` chooses. Otherwise the smallest
  part that holds it comes back raw, as sent: an otherName value as `{ der }`, a general name as `{ type: 'raw', der }`,
  a name value as `{ type, der }`, or the whole extension as `{ oid, critical, der }`. A path length without `ca: true` and a usage, policy or TLS feature listed twice are typed, but signing refuses them as options, so sign a result again as the next point says. A time or version not written as
  signing writes it is kept as sent beside its value.
- **Signing it again** - `signOptionsFrom` and `csrOptionsFrom` turn a result into options. A certificate gets a new
  random serial number unless you add `serialNumber: parsed.serialNumber`, and a negative or zero one can't be kept. An
  authorityKeyIdentifier with only a key identifier gets that of the CA that signs. One that came back raw is copied as
  it is, such as one that also names the old CA and its serial number, so replace it when another CA signs. What can't
  be signed again is refused, by one of two errors that both have a `code`, `step` and `message`: these two functions throw
  a `Refusal`, which isn't a `Cert3Error`, and signing rejects with a `Cert3Error` for what OpenSSL can't write, such as
  a name value that came back as `der`
- **Size** - A parse takes up to a few seconds per MiB of input. There is no cap on the input's size or on an object
  identifier's length, since a parse fails only where OpenSSL fails. **Cap the size of input you take from others**
  before you parse it.

## Errors

Every operation that fails rejects with a `Cert3Error` with a `code`, the `step` that failed, and where OpenSSL ran its
`stderr` and the `recipe`. Branch on the code, never on the message: texts can change in any release. The codes and the
shared checks come from [node-pki-schema](https://github.com/lspiehler/node-pki-schema), so node-pki-signer2 refuses the
same options with the same code and message.

| Code                    | Meaning                                                                               |
| ----------------------- | ------------------------------------------------------------------------------------- |
| `OPENSSL_NOT_FOUND`     | the openssl binary couldn't be started                                                |
| `OPENSSL_TOO_OLD`       | the binary isn't OpenSSL 3.5 or later                                                 |
| `OPENSSL_FAILED`        | OpenSSL exited with an error or crashed; see `stderr`                                 |
| `TIMEOUT`               | a command ran past the timeout and was stopped                                        |
| `ABORTED`               | the caller's `AbortSignal` stopped it                                                 |
| `WORKING_FOLDER_FAILED` | the working folder couldn't be made, written or read                                  |
| `CSR_SIGNATURE_INVALID` | the CSR's signature doesn't match its public key                                      |
| `INVALID_OPTION`        | an option was refused before anything was made                                        |
| `UNREADABLE_INPUT`      | OpenSSL can't read the input given to `parse`, or the CSR given to `certificate.sign` |

## What grows in minor releases

New algorithms, extensions and error codes come in minor releases, so these unions get new members there, and the lists
beside them (`EXTENDED_KEY_USAGES`, `EXTENSION_ORDER`, `SUBJECT_TYPES`) new entries:

- `ErrorCode`
- `Hash`, `Padding` and `KeyAlgorithm`, and the algorithms of a parse result's `publicKey` and `signatureAlgorithm`
- `Extension`, `ParsedExtension`, `ExtensionName` and `CrlExtension`
- `GeneralName`, `ParsedGeneralName` and `OtherNameValue`
- `SubjectType`, `ExtendedKeyUsage` and `TlsFeature`
- The string types an `encoding` names, such as that of a policy's `userNotice`

A new member is not a breaking change here. Give a `switch` over one of them a `default` case. What a parse result gives
as `other` or raw today can get a name the same way. An option type can also get a new optional field, and what is
refused only because of OpenSSL's command line can be taken later.

The commands and files of a recipe can change in any release. Store a recipe to show or replay it, but don't parse it.

Removing a public name or a member, or refusing what was taken, is a breaking change. Before 1.0 that comes in a minor
release too, and the changelog marks it as breaking. The exceptions are refusing what OpenSSL refuses or writes
differently than asked, and closing a security problem: those are fixes and can come in any release.

## Licence

[MIT](LICENSE). Changes are in [CHANGELOG.md](CHANGELOG.md), how to contribute in [CONTRIBUTING.md](CONTRIBUTING.md),
and how to report a vulnerability in [SECURITY.md](SECURITY.md). The reasons behind the design are in
[docs/adr/](docs/adr/).
