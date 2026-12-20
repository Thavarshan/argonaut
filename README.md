# Argonaut

Argonaut is a Rust HTTP service for Argon2id password hashing and checking.

[![CI status][ci-badge]][ci-workflow]
[![Licence][license-badge]][license-file]
[![MSRV][msrv-badge]][cargo-file]
[![OpenSSF Scorecard][scorecard-badge]][scorecard-page]

## What is Argonaut?

Argonaut hashes passwords and checks passwords against Argon2id PHC strings.
It stores no accounts or password hashes. A caller sends each request with
an HMAC signature.

## Why it exists

The auth service uses a Cloudflare Worker. The Worker has a 10 ms CPU limit.
Argon2id needs more CPU time than that limit allows. Argonaut runs the work
in a separate service on Google Cloud Run.

```mermaid
flowchart LR
    Client --> Worker[Cloudflare Worker]
    Worker -->|TLS and signed request| Argonaut[Argonaut on Cloud Run]
    Argonaut -->|Argon2id result| Worker
    Worker --> Client
    Worker -. shared HMAC secret .- Argonaut
```

## Quick start

Install Docker Compose. Copy the example environment file and start the
service. Keep it running and use a second terminal for the signed request.

```sh
if [ ! -f .env ]; then cp .env.example .env; fi
docker compose up --build
```

The example key is for local use only. Do not use it outside local
development. The service listens on `127.0.0.1:8080`.

To send a signed hash request, load the local settings in your shell and
create the signature for the exact body:

```sh
set -a
. ./.env
set +a
BODY='{"password":"example password"}'
TIMESTAMP="$(date +%s)"
BODY_HASH="$(printf '%s' "$BODY" |
  openssl dgst -sha256 | awk '{print $2}')"
CANONICAL="$(printf 'v1\n%s\nPOST\n/v1/hash\n%s' \
  "$TIMESTAMP" "$BODY_HASH")"
SIGNATURE="$(printf '%s' "$CANONICAL" |
  openssl dgst -sha256 -hmac "$ARGONAUT_HMAC_SECRET" -hex |
  awk '{print $2}')"
curl --fail-with-body -sS http://127.0.0.1:8080/v1/hash \
  -H 'Content-Type: application/json' \
  -H "X-Argonaut-Timestamp: $TIMESTAMP" \
  -H "X-Argonaut-Signature: $SIGNATURE" \
  --data-binary "$BODY"
```

`shasum` and OpenSSL are common on macOS and Linux. The signature covers
the exact bytes sent in `BODY`.

## API at a glance

| Method and path | Purpose | Authentication |
| --- | --- | --- |
| `POST /v1/hash` | Hash a password and return a PHC string. | HMAC |
| `POST /v1/verify` | Check a password against a PHC string. | HMAC |
| `GET /healthz` | Return the service health status. | None |

The verify response has `valid` and `needs_rehash` fields. A wrong password
returns HTTP 200 with `valid` set to `false`. A null hash runs a dummy check.
See the [full API guide][api-guide].

## Security model

Argonaut checks HMAC-SHA256 signatures, enforces a timestamp window, limits
concurrent hashes, and validates stored Argon2id parameters. The signature
scheme allows replays inside its time window. Use TLS and protect the shared
secret. Read the [threat model][threat-model] before deployment.

**Status:** Argonaut is a young project. It has not had an independent
security audit. Do not treat this project as audited or production-proven.

## Configuration

All settings are read at startup. The HMAC secret is required and must have
at least 32 bytes. Other values use the defaults below.

| Variable | Default | Allowed value |
| --- | --- | --- |
| `PORT` | `8080` | TCP port. |
| `ARGONAUT_HMAC_SECRET` | Required | At least 32 bytes. |
| `ARGONAUT_HMAC_SECRET_PREVIOUS` | None | Optional rotation secret. |
| `ARGONAUT_MEMORY_KIB` | `19456` | 19456 to 262144. |
| `ARGONAUT_ITERATIONS` | `2` | 2 to 10. |
| `ARGONAUT_PARALLELISM` | `1` | 1 to 8. |
| `ARGONAUT_MAX_CONCURRENT_HASHES` | `4` | 1 to 64. |
| `ARGONAUT_QUEUE_TIMEOUT_MS` | `2000` | 1 to 60000. |
| `ARGONAUT_MAX_PASSWORD_BYTES` | `1024` | 1 to 8192. |
| `ARGONAUT_CLOCK_SKEW_SECONDS` | `30` | 0 to 300. |
| `ARGONAUT_LOG` | `info` | Tracing filter. |

## Using it from a client

The request format and tested client examples are in the
[integration guide][integration-guide].

## Deploying to Cloud Run

The deployment guide describes the manual Cloud Run setup. Review its
resource, secret, and network settings before use:
[Cloud Run guide][cloud-run-guide].

## Development

Install the Rust toolchain listed in `rust-toolchain.toml`. Run
`make help` to view the available commands.

| Command | Purpose |
| --- | --- |
| `make fmt` | Format Rust source files. |
| `make check` | Check Rust types with warnings denied. |
| `make lint` | Run Rust and repository text lints. |
| `make test` | Run unit, integration, and documentation tests. |
| `make doc` | Build Rust documentation. |
| `make audit` | Check dependency advisories and policy with cargo-deny. |
| `make line-length` | Check the 80-column limit. |
| `make ci` | Run the local check set. |
| `make run` | Run the HTTP service. |
| `make docker-build` | Build the local container image. |

## FAQ

### Why not hash in the Worker?

The Worker CPU limit is 10 ms. Argon2id takes more CPU time than that
limit allows for this service's use.

### Why Argon2id and these parameters?

Argonaut uses Argon2id. Its current target is `m=19456 KiB`, `t=2`, and
`p=1`, with a 32-byte output. The target matches the existing auth service.
Review it for your environment. Do not lower it without a security review.

### Why HMAC and not IAM?

The Worker can sign requests with a shared secret. Argonaut verifies this
signature without storing caller records. This repository does not implement
Cloud Run IAM authentication. Operators can add an IAM boundary separately.

### Why no pepper?

Argonaut does not manage a password pepper. The HMAC key authenticates
requests; it does not enter the Argon2id password input. A pepper needs a
separate key lifecycle and recovery plan.

### Does Argonaut support bcrypt or scrypt?

No. It accepts Argon2id PHC strings only.

### Is Argonaut audited?

No. The project has not had an independent security audit.

### Can I use Argonaut outside Cloudflare?

Yes. Any client can call the HTTP API if it implements the documented
signature format and can protect the shared secret.

### Does Argonaut fit the Cloud Run free tier?

This depends on current Cloud Run terms, region, traffic, and resource use.
Check the [Cloud Run pricing page][cloud-run-pricing] and confirm the
current terms before deployment. This project does not promise a free
deployment.

## Contributing

Read the [contributor guide][contributing] before you open a pull request.
Use the issue forms for bug reports, feature requests, and documentation
changes. Report vulnerabilities through the private process in
`SECURITY.md`, not in a public issue.

## Licence

Argonaut is available under either the MIT licence or the Apache License,
Version 2.0. See [`LICENSE-MIT`][license-mit] and
[`LICENSE-APACHE`][license-apache].

## Acknowledgements

Argonaut uses the Rust ecosystem crates listed in `Cargo.toml`. The project
uses the [Contributor Covenant][covenant] as its community code of conduct.
Thanks to the maintainers of these projects and tools.

[ci-badge]: https://github.com/Thavarshan/argonaut/actions/workflows/ci.yml/badge.svg?branch=main
[ci-workflow]: https://github.com/Thavarshan/argonaut/actions/workflows/ci.yml
[license-badge]: https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue
[license-file]: https://github.com/Thavarshan/argonaut/blob/main/LICENSE-MIT
[msrv-badge]: https://img.shields.io/badge/MSRV-1.85.0-blue
[cargo-file]: https://github.com/Thavarshan/argonaut/blob/main/Cargo.toml
[scorecard-badge]: https://api.scorecard.dev/projects/github.com/Thavarshan/argonaut/badge
[scorecard-page]: https://scorecard.dev/viewer/?uri=github.com/Thavarshan/argonaut
[api-guide]: docs/ARCHITECTURE.md
[threat-model]: docs/THREAT_MODEL.md
[integration-guide]: docs/INTEGRATION.md
[cloud-run-guide]: deploy/CLOUD_RUN.md
[cloud-run-pricing]: https://cloud.google.com/run/pricing
[contributing]: CONTRIBUTING.md
[license-mit]: LICENSE-MIT
[license-apache]: LICENSE-APACHE
[covenant]: CODE_OF_CONDUCT.md
