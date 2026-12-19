//! Argonaut is a small Argon2id hashing service.
//!
//! The service hashes and verifies passwords for an auth service that
//! cannot run Argon2id inside its CPU limit. The library exposes the
//! hasher, the request signer and the HTTP server.

pub mod error;
pub mod hashing;
pub mod server;
pub mod settings;
pub mod signing;
