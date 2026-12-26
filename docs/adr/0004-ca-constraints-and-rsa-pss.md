# ADR 0004: CA constraints and RSA-PSS signatures

Status: accepted, 2026-12-24

## Context

A CA certificate can limit what is issued below it: the names (nameConstraints, RFC 5280 4.2.1.10) and how
policies apply (policyConstraints and inhibitAnyPolicy, 4.2.1.11 and 4.2.1.14). OpenSSL's config file writes all
three, but it also issues forms that verifiers then reject or read differently, and it takes numbers RFC 5280
doesn't allow. OpenSSL signs with RSA-PSS through `-sigopt`, with any salt length and MGF1 hash, while the CA/Browser
Forum allows three encodings only, and Go verifies only those.

## Decision

1. The three constraints are typed extensions, allowed only beside `basicConstraints` with `ca: true`, and critical
   by default, as RFC 5280 asks. A caller can set `critical: false`.
2. A name constraint is a DNS name, an email mailbox or host, a URI host, a CIDR range or a directory name. The
   forms RFC 5280 doesn't define are refused: a DNS name with a leading dot, a minimum or maximum. So are the forms
   verifiers reject outright: the otherName and registeredId types, and mailboxes and hosts Go can't parse. An
   empty excluded DNS name, which forbids DNS names altogether, is refused until a caller needs it, though OpenSSL
   can write it (`excluded;DNS.0 = ""`).
3. The policy numbers are whole numbers from 0 to 255.
4. `hash` becomes `signature: { hash, padding }`. PSS always uses the hash for MGF1 and a salt as long as the hash,
   so there is no salt option. A key restricted to PSS signs PSS with its own parameters, so they must be one of
   those encodings; the key is read on every signature to check, and a request for anything else is refused before
   OpenSSL runs.
5. Tests check what OpenSSL's and Go's verifiers make of the constraints, asserting each difference between them.

## Consequences

- Go rejects every certificate below a CA whose critical name constraints include a directory name. A caller that
  needs a directory name constraint and Go clients sets `critical: false`.
- The README lists where OpenSSL and Go enforce name constraints differently.
- The Linux CI job installs Go for the verifier tests. Locally they run with Go when it is installed, or in Go's
  Docker image (CLAUDE.md); without Go they run with OpenSSL alone.
