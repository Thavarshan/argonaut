# Build the release binary with the pinned stable Rust toolchain.
FROM rust:1.100.1-bookworm AS builder

WORKDIR /build

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src ./src

RUN cargo build --release --locked --bin argonaut

# Run as the non-root user in the small distroless image.
FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/target/release/argonaut /usr/local/bin/argonaut

USER nonroot:nonroot
EXPOSE 8080
ENV PORT=8080

ENTRYPOINT ["/usr/local/bin/argonaut"]
CMD ["serve"]
