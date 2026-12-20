.PHONY: help fmt fmt-check check lint test doc audit line-length ci
.PHONY: run docker-build

help: ## Show available targets.
	@awk 'BEGIN {FS = ":.*## "}; \
		/^[a-z-]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' \
		$(MAKEFILE_LIST)

fmt: ## Format Rust source files.
	cargo fmt --all

fmt-check: ## Check Rust formatting.
	cargo fmt --all --check

check: ## Check Rust types with warnings denied.
	RUSTFLAGS="-D warnings" cargo check --all-targets --all-features --locked

lint: ## Run strict Rust and repository text lints.
	cargo clippy --all-targets --all-features --locked -- -D warnings
	python3 scripts/check-docblocks.py
	python3 scripts/check-ste.py
	python3 scripts/check-readability.py
	@if command -v actionlint >/dev/null 2>&1; then \
		actionlint; \
	else \
		echo "actionlint: skipped (not installed)"; \
	fi
	@if command -v yamllint >/dev/null 2>&1; then \
		yamllint .github .yamllint.yml; \
	else \
		echo "yamllint: skipped (not installed)"; \
	fi
	@if command -v taplo >/dev/null 2>&1; then \
		taplo check; \
	else \
		echo "taplo: skipped (not installed)"; \
	fi
	@if command -v hadolint >/dev/null 2>&1; then \
		hadolint Dockerfile; \
	else \
		echo "hadolint: skipped (not installed)"; \
	fi
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck scripts/*.sh; \
	else \
		echo "shellcheck: skipped (not installed)"; \
	fi
	@if command -v markdownlint-cli2 >/dev/null 2>&1; then \
		markdownlint-cli2 "**/*.md" "#target"; \
	elif command -v markdownlint >/dev/null 2>&1; then \
		markdownlint "**/*.md" --ignore target; \
	else \
		echo "markdownlint: skipped (not installed)"; \
	fi

test: ## Run unit, integration, and documentation tests.
	cargo test --all-features --locked

doc: ## Build Rust documentation with warnings denied.
	RUSTDOCFLAGS="-D warnings" \
		cargo doc --no-deps --document-private-items --locked

audit: ## Check dependency advisories and policy with cargo-deny.
	cargo deny check

line-length: ## Check the 80-column limit.
	scripts/check-line-length.sh

ci: fmt-check check lint test doc audit line-length ## Run all local checks.

run: ## Run the HTTP server.
	cargo run -- serve

docker-build: ## Build the local container image.
	docker build -t argonaut:local .
