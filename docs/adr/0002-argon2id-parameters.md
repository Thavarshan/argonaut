# ADR 0002: Argon2id parameters

## Status

Accepted.

## Context

New hashes need a strong, versioned password-hashing configuration. The
existing auth integration uses `m=19456 KiB`, `t=2`, and `p=1`.

## Decision

Use Argon2id version 19 with a 32-byte output and a random 16-byte salt.
Use `m=19456 KiB`, `t=2`, and `p=1` as the default target. Enforce bounds
on both target and stored parameters.

## Consequences

Existing hashes can verify with their own safe parameters. The caller can
rehash a valid password when `needs_rehash` is true. The chosen limits
need operational review for each deployment.
