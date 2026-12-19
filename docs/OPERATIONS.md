# Operations

## Secret rotation

Keep the request secret in a secret manager. Do not put it in source
control, logs, or a command history.

To rotate the key without an authentication gap:

1. Set the current secret to the new key.
2. Set `ARGONAUT_HMAC_SECRET_PREVIOUS` to the old key.
3. Deploy the new configuration.
4. Update every caller to sign with the new key.
5. Remove the previous key after all callers use the new key.

Argonaut accepts either configured key. A previous key must also have at
least 32 bytes.

## Logs

Argonaut writes structured JSON logs to standard output. Request records
include the request ID, route, status, total duration, and hash duration.
The service does not log passwords, hashes, signatures, or HMAC keys.
Check platform and proxy logs for the same data-leak risk.

Use `request_id` to connect a client report to a log record. A non-zero
`hash_duration_ms` marks time spent in Argon2id work. It does not include
queue wait time.

## Concurrency and memory

Set `ARGONAUT_MAX_CONCURRENT_HASHES` to a value that fits the instance
memory and CPU budget. The default Argon2id memory cost is 19456 KiB.
Multiply the memory cost by the active hash limit, then allow additional
memory for the runtime, buffers, and container.

Set Cloud Run concurrency at or below the capacity you have tested.
If the queue fills, requests can return 503. Do not increase concurrency
or Argon2id cost without checking the memory budget.

## Parameter upgrades

New hashes use the configured target parameters. Verification uses
parameters stored in the PHC string, subject to safety caps. After a
successful verification, `needs_rehash` is true when the hash parameters
differ from the current target. The caller can create a new hash and
replace the old one after successful authentication.

Do not lower the current target to make an upgrade easier. Test parameter
changes with the caller and production-like resource limits.

## Runbook

### The service does not start

Check `ARGONAUT_HMAC_SECRET`, its byte length, numeric settings, and
`ARGONAUT_LOG`. Check that `PORT` is available. Startup errors name a
setting but do not print its value.

### Requests return 401

Check the exact body bytes, method, path, timestamp, and secret on both
sides. Check clock synchronisation. Never log the secret to debug signing.

### Requests return 422

Check JSON fields, content type, password size, and stored Argon2id PHC
format. Do not weaken stored-hash safety caps to accept untrusted values.

### Requests return 503

Check queue time, active hash count, memory, CPU, and Cloud Run instance
limits. The caller must fail closed. It may retry with bounded backoff
and jitter. It must not treat 503 as a valid password.

### The service is unavailable

Check Cloud Run health, recent revisions, resource limits, and logs.
The caller must fail closed. Do not skip password verification during an
outage.
