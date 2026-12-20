# Changelog

All notable changes to this project are documented in this file.

The format follows Keep a Changelog 1.1.0. This project uses
Semantic Versioning.

## [Unreleased]

## [0.1.0] - 2026-12-20

### Added

- Project licence files for MIT OR Apache-2.0.
- Contributor Covenant 2.1 code of conduct.
- Contributing, security, support and repository setup guides.
- Architecture, threat model, integration, operations and ADR docs.
- Issue forms, a pull request template and CODEOWNERS.
- Dependabot, dependency review, CodeQL, Scorecard, and tagged-image
  release workflows.
- A Makefile with local development and CI targets.
- A Compose file for a local container run.
- A social preview SVG and a note for PNG export.
- Client signature examples for TypeScript, Python and PHP.
- A script that applies GitHub repository settings.

### Changed

- The package metadata now has the full project description, authors,
  keywords, categories and repository links.
- CI now uses separate checks, least-privilege permissions, and
  concurrency that cancels old runs.
- Third-party GitHub Actions use full commit SHA pins.
- The README now explains the project purpose, API, security model,
  configuration, development checks and FAQ.
- The line-length checker documents its Markdown reference exception.
- CI consolidates dependency checks in the cargo-deny job.
- Dependabot version updates and automated security-update PRs are
  disabled.

### Security

- The project states that it has not had an independent security audit.
- The security policy explains private vulnerability reporting.
- CI checks dependency advisories and policy with `cargo deny`.
