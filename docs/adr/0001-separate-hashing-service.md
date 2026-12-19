# ADR 0001: Separate hashing service

## Status

Accepted.

## Context

The auth service uses a Cloudflare Worker with a 10 ms CPU limit. The
password hashing work needs more CPU time than that limit allows.

## Decision

Run Argon2id password hashing in a separate HTTP service. The auth service
calls it with a signed request.

## Consequences

The Worker can keep its database and account logic. The service adds network
latency, deployment work, and a shared-secret lifecycle.
