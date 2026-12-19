# ADR 0006: One crate and no workspace

## Status

Accepted.

## Context

The service has one Rust library and one binary. Its modules share types
for settings, signing, hashing, and HTTP handling.

## Decision

Keep the library and binary in one Cargo package. Do not add a workspace
until the project has an independent package with a clear need.

## Consequences

The project has one lockfile and one release unit. Module boundaries
remain internal to the crate where possible.
