# Threat model

This document describes the current design. It is not an audit report.

## Assets

- Plaintext passwords in request memory.
- Stored password hashes sent by the caller.
- The shared HMAC secret.
- The CPU, memory, and service budget.
- The integrity of authentication results.
- Logs and operational configuration.

## Trust boundaries

The caller and Argonaut communicate over TLS. Cloud Run terminates public
TLS and forwards the request to the container. The caller and Argonaut
must protect the shared HMAC secret. Argonaut trusts neither request
headers nor stored PHC strings until it validates them.

## Threats and controls

### Stolen password database

Argon2id makes each password guess costly. Unique random salts stop
identical passwords from producing identical hashes. A database theft
still exposes hashes to offline guessing. Argonaut does not use a pepper.

### Forged requests

HMAC-SHA256 authenticates method, path, timestamp, and body digest.
Argonaut compares tags in constant time and rejects timestamps outside
the configured window. A stolen HMAC secret permits signed requests
until the secret is rotated.

### Replay

The signature protocol is stateless. It has no nonce cache. A captured
valid request can be replayed inside the accepted time window. TLS and
the short window reduce exposure but do not prevent replay.

### Flooding and cost

An attacker with a valid key can consume hash capacity. A public attacker
can also consume network and request parsing resources. The body limit,
password limit, queue timeout, semaphore, and Cloud Run instance limits
bound work. These controls do not stop all traffic or cost abuse.

### Timing

The unknown-account path verifies a startup dummy hash. It returns the
same invalid result as a wrong password. Network, scheduling, and system
load can still affect observed timing.

### Log leaks

The request logger records request IDs, routes, status, and duration.
It does not log request bodies, passwords, hashes, signatures, or secrets.
Operators must keep proxy and platform logs free of sensitive request
data too.

### Bad stored hashes

Argonaut accepts Argon2id PHC strings only. It validates versions,
parameters, salt, and output, then rejects values over configured safety
caps. A valid but expensive hash can still use up to those caps.

## Known limits

- There is no replay cache.
- A compromised caller or HMAC secret can send valid requests.
- A stolen database remains open to offline guessing.
- Argonaut does not add a pepper or protect a compromised host.
- The project has not had an independent security audit.
- The limits do not replace monitoring, rate controls, backups, or
  operational review.
