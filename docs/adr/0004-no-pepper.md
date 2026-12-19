# ADR 0004: No password pepper

## Status

Accepted.

## Context

A pepper adds another secret to password verification and recovery. The
current auth integration stores Argon2id hashes and does not use one.

## Decision

Hash the password with Argon2id and a random salt. Do not add a pepper.
The HMAC request secret is not a password pepper.

## Consequences

A stolen hash database can be attacked offline. The service avoids a
second secret lifecycle and keeps hash compatibility with the caller.
