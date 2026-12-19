# Argonaut

Argonaut is a small Rust HTTP service. It hashes passwords and verifies
passwords with Argon2id. It runs on Google Cloud Run. A Cloudflare Worker
(auth service) calls Argonaut because Argon2id costs more CPU time than
the Worker limit of 10 ms.

## Purpose

The auth service must not store plaintext passwords. It needs a slow
password hash that resists guessing. Argon2id is the selected algorithm.
The Worker cannot run Argon2id inside its CPU limit. Argonaut moves that
work to Cloud Run, where one request can use one full CPU core for a
short time.

Argonaut stores no data. It has no database and no user records. Each
request is stateless and carries its own proof of identity through an
HMAC signature.

## Architecture

The auth service and Argonaut share a secret. The auth service signs each
request with the secret. Argonaut checks the signature before it parses
the JSON body. Argonaut then hashes or verifies the password and returns
JSON.

1. The auth service builds a canonical string from the request.
2. The auth service signs the string with HMAC-SHA256.
3. The auth service sends the request to Cloud Run over TLS.
4. Argonaut checks the timestamp and the signature.
5. Argonaut runs Argon2id on a blocking thread.
6. Argonaut returns JSON with the hash or the verification outcome.

Argonaut limits concurrent hashes with a semaphore. One hash uses about
19 MiB of memory at the default parameters. The semaphore protects the
instance memory and the CPU.

The only route without a signature is `GET /healthz`. Cloud Run uses it
for startup and liveness checks.

## Public API

The library crate is `argonaut`. The binary crate is also `argonaut`.
The fluent API reads in the same order as the operation:

```rust
let hasher = PasswordHasher::builder()
    .memory_kib(19_456)
    .iterations(2)
    .parallelism(1)
    .build()?;

let stored_hash = hasher.hash(&password)?;
let outcome = hasher.check(&password).against(&stored_hash)?;

if outcome.is_valid() && outcome.needs_rehash() {
    // Replace the stored hash on the next successful sign-in.
}

let unknown = hasher.check(&password).against_unknown_account()?;

Server::from_environment()?
    .with_hasher(hasher)
    .serve()
    .await?;

let signature = RequestSigner::with_secret(&secret)
    .method("POST")
    .path("/v1/verify")
    .timestamp(timestamp)
    .body(body)
    .sign()?;
```

`VerificationOutcome` is an enum with `Valid { needs_rehash }` and
`Invalid`. It has `is_valid`, `is_invalid` and `needs_rehash` methods.
A wrong password is not an error. It returns `Invalid`.

The library modules are `error`, `hashing`, `server`, `settings` and
`signing`.

## HTTP API

All routes except `/healthz` require the signature headers. The request
body is JSON with `Content-Type: application/json`. Argonaut rejects
unknown JSON fields. The error body has this shape:

```json
{"error":{"code":"invalid_request","message":"The request is not valid."}}
```

### POST /v1/hash

Request:

```json
{"password":"correct horse battery staple"}
```

Response:

```json
{"hash":"$argon2id$v=19$m=19456,t=2,p=1$<salt>$<output>"}
```

Argonaut creates a new 16-byte random salt from the operating system for
each hash. The default output is 32 bytes.

### POST /v1/verify

Request with a stored hash:

```json
{"password":"correct horse battery staple","hash":"$argon2id$..."}
```

Request for an unknown account:

```json
{"password":"correct horse battery staple","hash":null}
```

Response:

```json
{"valid":true,"needs_rehash":false}
```

A wrong password returns HTTP 200 with `valid` false. It is not an error.
A null hash uses the unknown-account check. That check does the same work
as a normal check and always returns `valid` false.

### GET /healthz

No signature is required. The route does no hashing.

Response: `{"status":"ok"}`

### Errors

| Code | Status | Meaning |
| --- | --- | --- |
| `unauthorized` | 401 | The signature is missing or not valid. |
| `payload_too_large` | 413 | The body is larger than 8 KiB. |
| `invalid_request` | 422 | The JSON or a field is not valid. |
| `invalid_hash` | 422 | The stored hash is not a safe Argon2id hash. |
| `overloaded` | 503 | The hash queue is full. Use `Retry-After: 1`. |
| `internal` | 500 | An internal error occurred. |

A wrong method on a known route returns 405. A request timeout returns
503 with `Retry-After: 1`, so it uses the same safe code as a full queue.
Error messages never contain internal detail.

Limits:

- The body limit is 8 KiB (8192 bytes).
- The password limit is 1024 bytes by default.
- An empty password returns `invalid_request`.
- The request timeout is 10 s.
- The queue wait limit is 2 s by default.

## Request signatures

The auth service sends these headers:

- `X-Argonaut-Timestamp`: Unix seconds as decimal text.
- `X-Argonaut-Signature`: lowercase hexadecimal HMAC-SHA256 output.

The canonical string has five fields joined with one newline character
(`\n`):

```text
v1\n<timestamp>\n<method>\n<path>\n<sha256_hex_of_raw_body>
```

The body field is the lowercase hexadecimal SHA-256 digest of the exact
raw request body bytes. The signature is:

```text
hex(HMAC-SHA256(secret, canonical_string))
```

The method is the HTTP method, for example `POST`. The path has no query
string, for example `/v1/verify`.

Argonaut accepts a timestamp when its difference from server time is at
most 30 s. The limit is configurable. Argonaut checks each signature tag
in constant time. It checks the signature before it parses JSON. Every
authentication failure returns the same generic 401.

Argonaut supports two secrets for rotation: `ARGONAUT_HMAC_SECRET` and
the optional `ARGONAUT_HMAC_SECRET_PREVIOUS`. It accepts either. A secret
must have at least 32 bytes. Argonaut fails at startup if a secret is
shorter.

The shared test vectors are in `tests/fixtures/signature_vectors.json`.
Each vector has the secret, timestamp, method, path, body and expected
signature. The Worker side must use the same canonical string.

### Replay limit

This scheme is stateless. It has no nonce cache. A captured request can
run again inside the 30 s window. TLS protects the request in transit,
and the short window limits the replay time. Use TLS for every call and
keep the clock synchronised. Do not increase the window without a
reason. A replay cache is out of scope for this small service.

## Security and threat model

Argonaut protects password hashing against a compromised auth service
database and against guessing attacks. It assumes that the network path
uses TLS and that the shared secret stays private in the auth service
and in Secret Manager.

Assumptions:

- There is no pepper. The hash input is the password and the salt only.
  A pepper would add a second secret to the hash. Argonaut does not use
  one. The HMAC secret signs requests and does not enter Argon2id.
- Cloud Run terminates TLS. The service listens on plain HTTP inside the
  container network.
- The auth service and the Worker environment protect the HMAC secret.
- The server clock is approximately correct.
- The stored hash comes from a trusted database, but Argonaut validates
  it again at the edge.

Controls:

- Argon2id only, version 0x13. The default is m=19456 KiB, t=2, p=1 and
  a 32-byte output with a 16-byte salt from the OS.
- The production builder refuses weak parameters: m < 19456 KiB,
  t < 2 or p < 1.
- A stored hash must use Argon2id. Argonaut rejects hashes above the
  safety cap: m <= 262144 KiB, t <= 10, p <= 8. Old valid hashes still
  verify with their own stored parameters, so existing users keep
  working.
- `needs_rehash` is true when the stored algorithm, version or
  parameters differ from the configured target.
- The unknown-account check uses a dummy hash made at startup with the
  target parameters. It has the same cost as a normal check.
- Hashes run in `tokio::task::spawn_blocking`, so the async runtime is
  free for I/O.
- A semaphore limits concurrent hashes. A request that waits longer
  than the queue timeout gets 503 and `Retry-After: 1`.
- Password wrappers and raw request bodies clear memory on drop with
  `zeroize`. `Debug` output for passwords, hashes, secrets, signatures,
  contexts and request bodies is redacted.
- Logs never contain a password, a hash, a signature or a secret.
- The container runs as a non-root user in a distroless image.
- Argonaut does not expose metrics or tracing exporters.

Threat notes:

- A stolen HMAC secret permits requests until the secret is rotated.
  Use the two-secret rotation path without a gap.
- A replay inside the time window is possible. See the replay limit.
- A large request flood costs CPU and memory. Cloud Run maximum
  instances and the semaphore bound the work per instance. A billing
  budget alert caps surprise cost, but it does not stop traffic.
- The hash route is authenticated, so a public caller cannot use it as
  an open hashing service.

## Configuration

All settings come from environment variables. Argonaut validates all of
them at startup and stops on a bad value. Error messages never print a
secret.

| Variable | Default | Notes |
| --- | --- | --- |
| `PORT` | `8080` | Listen on `0.0.0.0`. |
| `ARGONAUT_HMAC_SECRET` | required | At least 32 bytes. |
| `ARGONAUT_HMAC_SECRET_PREVIOUS` | none | Optional rotation secret. |
| `ARGONAUT_MEMORY_KIB` | `19456` | Range 19456 to 262144. |
| `ARGONAUT_ITERATIONS` | `2` | Range 2 to 10. |
| `ARGONAUT_PARALLELISM` | `1` | Range 1 to 8. |
| `ARGONAUT_MAX_CONCURRENT_HASHES` | `4` | Range 1 to 64. |
| `ARGONAUT_QUEUE_TIMEOUT_MS` | `2000` | Range 1 to 60000. |
| `ARGONAUT_MAX_PASSWORD_BYTES` | `1024` | Range 1 to 8192. |
| `ARGONAUT_CLOCK_SKEW_SECONDS` | `30` | Range 0 to 300. |
| `ARGONAUT_LOG` | `info` | Tracing filter text. |

Set `ARGONAUT_HMAC_SECRET_PREVIOUS` to an empty value to treat it as
absent.

## Local run

Start the server:

```sh
export ARGONAUT_HMAC_SECRET='0123456789abcdef0123456789abcdef'
cargo run --release -- serve
```

The container entry point defaults to `serve`. A bare `argonaut` command
also runs `serve`.

Hash a password from standard input:

```sh
printf '%s' 'example password' | cargo run -- hash
```

Verify a password from standard input against a PHC string:

```sh
printf '%s' 'example password' |
  cargo run -- verify --hash '$argon2id$v=19$...'
```

The verify command exits 0 for a valid password and 1 for an invalid
password. The CLI never accepts a password as a command-line argument.
The CLI uses the production defaults for local checks.

Build and run the container (only when Docker is available):

```sh
docker build -t argonaut .
docker run --rm -p 8080:8080 \
  -e ARGONAUT_HMAC_SECRET='0123456789abcdef0123456789abcdef' \
  argonaut
```

The deploy steps are in `deploy/CLOUD_RUN.md`. They are manual steps for
the operator. Do not run them from CI.

## Tests and checks

Run the full local check set:

```sh
RUSTFLAGS="-D warnings" cargo check --all-targets --all-features --locked
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps \
  --document-private-items --locked
scripts/check-line-length.sh
python3 scripts/check-docblocks.py
python3 scripts/check-ste.py
python3 scripts/check-readability.py
cargo audit
cargo deny check
actionlint .github/workflows/ci.yml
yamllint .github/workflows/ci.yml
shellcheck scripts/check-line-length.sh
```

Install `taplo` for `taplo check` on the TOML files. Install `hadolint`
for `hadolint Dockerfile`. These two tools are optional on a developer
machine.

CI runs every check above on each push and pull request. The check
set covers seven quality rules:

- Lines have at most 80 characters.
- Docs and functions have multiline docblocks and body comments.
- Code has generous blank lines between logical blocks.
- Names and fluent calls read like simple English.
- Docblocks and comments follow ASD-STE100 prose rules.
- Cargo checks syntax and types with warnings denied.
- Clippy checks strict types, lints, lengths and nesting.

`clippy.toml` limits a function to 40 lines, four arguments and two
levels of control-flow nesting. `Cargo.toml` denies the selected
compiler and Clippy lints. The readability script checks spacing,
naming and line hygiene. The STE script checks sentence length, active
voice, present tense and British spelling.

Unit tests use cheap Argon2 parameters in most cases. One test uses the
production defaults. The compatibility test verifies a PHC string made
by the Python argon2-cffi service with the production parameters. The
fixture is `tests/fixtures/compatibility.json`. It contains a throwaway
plaintext only.

The test suites are:

- `src/hashing/tests.rs`: hashing, format, caps, rehash and redaction.
- `src/signing/tests.rs`: signatures, window, rotation and vectors.
- `src/settings/tests.rs`: defaults, ranges and bad values.
- `tests/compatibility.rs`: the Python argon2-cffi fixture.
- `tests/server.rs`: all routes, errors, limits and the queue limit.

## Tuning notes

The default parameters match the existing auth service: m=19456 KiB,
t=2, p=1. Do not lower them. To increase cost later, raise the target
values in the settings and deploy. Valid existing hashes keep working
and return `needs_rehash` true.

Each active hash needs about 19 MiB. With four concurrent hashes, plan
for about 76 MiB for Argon2 memory. Add space for the runtime, the
allocator, buffers and the image. The Cloud Run memory setting of
256 MiB gives that headroom. If you raise concurrency or the memory
parameter, raise the instance memory first. A low memory limit causes an
out-of-memory stop.

The semaphore limit and the Cloud Run concurrency should agree. The
recommended setting is four concurrent requests and one CPU. A larger
concurrency raises CPU contention and the queue wait. The request
timeout in the app is 10 s. The Cloud Run timeout is 15 s, so the app
can return a JSON error before Cloud Run stops the request.

Set `--min-instances=0` to avoid idle cost. A cold start builds the
dummy hash once and takes about one hash duration. The structured log
line has `duration_ms` for the full request and `hash_duration_ms` for
the Argon2 work only. Use the difference to see the queue wait.

## Dependencies

The crate uses mature crates only:

- `axum`, `tokio`, `tower` (tests only): HTTP server and async runtime.
- `argon2` and `password-hash`: Argon2id and PHC strings. The
  `password-hash` entry enables the OS random source.
- `serde` and `serde_json`: JSON input and output.
- `hmac`, `sha2`, `subtle`, `hex`: request signatures and constant-time
  checks.
- `zeroize`: clears password memory on drop.
- `thiserror`: typed error enums.
- `tracing` and `tracing-subscriber`: JSON logs on stdout.
- `clap`: command-line parsing.
- `http-body-util` (tests only): response body collection in tests.

No other runtime crate is present. Add a crate only with a stated
reason.

## Documentation language

The text in this repository follows the ASD-STE100 rules as far as
possible. It uses short sentences, active voice and simple present
tense. British English spelling is used. `scripts/check-ste.py`
checks every Rust docblock and comment in CI. This text is not
certified to ASD-STE100, because no tool can check every rule fully.

## Glossary

- **Argon2id**: the password hashing function selected for this service.
- **PHC string**: the standard text form of a password hash, with the
  algorithm, version, parameters, salt and output.
- **Salt**: random bytes added to each password before hashing.
- **m**: the Argon2 memory cost in kibibytes.
- **t**: the Argon2 iteration count.
- **p**: the Argon2 parallelism value.
- **HMAC**: a keyed message authentication code.
- **SHA-256**: the hash function used for the body digest and HMAC.
- **Canonical string**: the exact text that the signer signs.
- **Signature**: the hexadecimal HMAC output for a request.
- **Cloud Run**: the Google Cloud serverless container platform.
- **Worker**: the Cloudflare auth service that calls Argonaut.
- **Pepper**: an optional secret added to a password before hashing.
  Argonaut does not use one.
- **needs_rehash**: a flag that says the stored hash differs from the
  current target settings.
- **Semaphore**: a counter that limits concurrent hashes.
- **Queue timeout**: the longest wait for a free hash slot.
- **Severity**: the Cloud Logging level field in a JSON log line.
