# ADR 0005: Cloud Run host

## Status

Accepted.

## Context

The service needs to run Argon2id outside the Worker CPU limit. The
project targets container deployment on Google Cloud Run.

## Decision

Package Argonaut as a container and document manual deployment to
Cloud Run.

## Consequences

Cloud Run supplies HTTPS termination and managed scaling. Operators must
configure the service identity, secret access, memory, concurrency, and
cost controls.
