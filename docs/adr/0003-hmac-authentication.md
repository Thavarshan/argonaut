# ADR 0003: HMAC request authentication

## Status

Accepted.

## Context

The caller runs outside Google Cloud. Requests need caller authentication
without account records in Argonaut.

## Decision

Sign the versioned canonical request with HMAC-SHA256. Include the
timestamp, method, path, and digest of the raw body.

## Consequences

The caller needs a protected shared secret and clock synchronisation.
Requests can be replayed inside the timestamp window. Cloud Run IAM is
not implemented by this application.
