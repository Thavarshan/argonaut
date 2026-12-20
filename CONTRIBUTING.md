# Contributing

Thank you for considering a contribution. This guide explains how to work
on Argonaut.

## Set up

Install the Rust toolchain listed in `rust-toolchain.toml`. Install Docker
if you want to build the container. Copy `.env.example` to `.env` for a local
server run. Keep local secrets out of commits.

Run `make help` to list the development targets. Common targets are:

| Target | Action |
| --- | --- |
| `make fmt` | Format Rust files. |
| `make check` | Check all targets and features. |
| `make lint` | Run strict lints and source checks. |
| `make test` | Run unit, integration, and documentation tests. |
| `make doc` | Build Rust documentation. |
| `make audit` | Check dependency advisories and policy with cargo-deny. |
| `make line-length` | Check the 80-column limit. |
| `make ci` | Run the complete local check set. |
| `make run` | Run the HTTP service. |
| `make docker-build` | Build the local container image. |

## Code standards

- Keep lines at or below 80 columns, except documented checker
  exceptions.
- Add multi-line docblocks to Rust items. Add comments to explain each
  function's steps.
- Use simple, direct ASD-STE100-style text where practical. Use British
  English in prose.
- Keep public APIs fluent and consistent with nearby code.
- Keep strict Rust and Clippy lints enabled. Do not add `unsafe` code.
- Do not log passwords, password hashes, request signatures, or secrets.

## Tests

Add a focused test for each behaviour change. Use the existing test module
near the code. Use the shared fixtures for request-signature compatibility.
Run `make ci` before you open a pull request.

## Commit messages

Use Conventional Commits, for example:

```text
docs: explain local request signing
fix: reject malformed signature headers
test: cover timestamp boundary values
```

Keep the subject short and describe the change.

## Pull requests

Open a pull request against `main`. Link a related issue when one exists.
Explain the change, its reason, and its test coverage. Update the docs and
`CHANGELOG.md` when the change affects users.

Complete the pull request checklist. Do not include credentials or personal
data. A maintainer reviews and merges contributions.

## Issues

A good issue gives the project version, how you run Argonaut, the steps to
reproduce the problem, expected behaviour, actual behaviour, and safe logs.
Remove passwords, hashes, tokens, and secrets from logs.

Use a feature request for a clear use case. First check the documentation and
existing issues. Do not report security vulnerabilities in a public issue.
Follow `SECURITY.md` for private reports.
