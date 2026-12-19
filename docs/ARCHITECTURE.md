# Architecture

## Components

- The auth service stores account records and calls Argonaut.
- Argonaut is a stateless Rust HTTP service.
- The HMAC key authenticates requests from the caller.
- Argon2id hashes new passwords and verifies stored PHC strings.
- Cloud Run hosts the container. It terminates public TLS.

Argonaut has no database. It does not store accounts, passwords, or hashes.

## Request flow

```mermaid
sequenceDiagram
    participant Caller as Auth service
    participant Run as Cloud Run
    participant App as Argonaut
    participant Hash as Argon2id worker
    Caller->>Run: TLS request with HMAC headers
    Run->>App: Forward request
    App->>App: Read bounded body and check signature
    App->>App: Parse JSON and validate fields
    App->>Hash: Queue bounded hash work
    Hash-->>App: Hash or verification result
    App-->>Caller: JSON response
```

## Concurrency and memory

The HTTP handler runs Argon2id in `tokio::task::spawn_blocking`. A semaphore
limits active hash operations per instance. The default limit is four.
Each hash uses the configured Argon2id memory cost. The default cost is
19456 KiB. Four active operations therefore reserve about 76 MiB for
Argon2id memory, before runtime and container overhead.

Requests wait up to `ARGONAUT_QUEUE_TIMEOUT_MS` for a slot. If the wait
expires, Argonaut returns 503 and `Retry-After: 1`. A request timeout also
returns 503. Cloud Run concurrency, instance memory, and the application
semaphore must be tuned together.

## Failure handling

The caller must fail closed when Argonaut returns 503 or is unavailable.
Do not treat an unavailable verification service as a successful login.
Retry only within the caller's request budget. Add backoff and jitter in
the caller. Do not retry without a limit.

An invalid password is a normal result. It returns HTTP 200 with
`valid: false`. A 401 means request authentication failed. A 422 means
the request or stored hash failed validation. A 500 means Argonaut had
an internal failure. Do not turn these failures into successful
authentication.
