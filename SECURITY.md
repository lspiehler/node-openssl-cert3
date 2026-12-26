# Security policy

## Reporting a vulnerability

Report it privately through GitHub: on this repository's **Security** tab, choose **Report a vulnerability**
([direct link](https://github.com/lspiehler/node-openssl-cert3/security/advisories/new)). Please don't open a public
issue or pull request for it.

Say which version you use, which OpenSSL and system it runs on, what you pass in and what happens. Use keys, names and
CSRs made for the report, never real ones.

## What counts

This package runs the openssl command line with private keys and signs what it is asked to. Examples of what to report:

- a certificate, CSR or CRL that says something else than the options asked for
- an option that adds an argument, a config line or a file OpenSSL reads, beyond what the option means
- a private key, passphrase, challenge password or CSR that shows up in an error, a recipe, a warning or an argument, or
  a private key written to a file without its encryption
- a parse result that differs from what OpenSSL reads, or leaves out something the certificate or CSR holds
- a certificate signed for a CSR whose signature doesn't match its public key

A problem in how an option is checked can be in [node-pki-schema](https://github.com/lspiehler/node-pki-schema), which
holds the shared checks. Report it to either. Report a flaw in OpenSSL itself to
[the OpenSSL project](https://openssl-library.org/policies/general/security-policy/).

## Supported versions

Fixes go into the latest release. Keep OpenSSL on the latest patch of its release too: this package runs the one you
install and brings none of its own.
