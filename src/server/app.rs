//! Application state and shared request helpers.
//!
//! This module builds the router and holds the values that handlers
//! share. It also contains signature checks and the hash concurrency
//! limit.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::Body,
    http::HeaderMap,
    middleware,
    routing::{get, post},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::{
    error::ApiError,
    hashing::{HashError, PasswordHasher},
    settings::Settings,
    signing::{RequestContext, RequestTimestamp, RequestVerifier},
};

use super::handlers::{hash_password, health, verify_password};
use super::logging::{log_requests, timeout_requests};

/// The largest accepted request body in bytes.
///
/// The value covers the full JSON body, not only the password.
pub(super) const MAX_BODY_BYTES: usize = 8 * 1024;

/// The shared state for all HTTP handlers.
///
/// Every handler clones this value from the router state.
#[derive(Clone, Debug)]
pub(super) struct AppState {
    /// The hasher for new hashes and checks.
    ///
    /// The hash and verify routes call this hasher.
    pub(super) hasher: PasswordHasher,

    /// The HMAC verifier for request signatures.
    ///
    /// The verifier checks the timestamp and signature headers.
    verifier: RequestVerifier,

    /// The semaphore that limits concurrent hashes.
    ///
    /// The server holds one permit during each blocking hash task.
    semaphore: Arc<Semaphore>,

    /// The longest wait for a free hash slot.
    ///
    /// A request waits this long for a free permit.
    queue_timeout: Duration,

    /// The largest accepted password in bytes.
    ///
    /// The handler rejects a larger password before hashing.
    max_password_bytes: usize,
}

impl AppState {
    /// Build the shared state from settings and a hasher.
    ///
    /// The semaphore size comes from the settings.
    fn new(settings: &Settings, hasher: PasswordHasher) -> Self {
        // Build the verifier from the current and previous secrets.
        let verifier = RequestVerifier::new(
            settings.hmac_secret().clone(),
            settings.hmac_secret_previous().cloned(),
            settings.clock_skew_seconds(),
        );

        let semaphore =
            Arc::new(Semaphore::new(settings.max_concurrent_hashes()));

        Self {
            hasher,
            verifier,
            semaphore,
            queue_timeout: settings.queue_timeout(),
            max_password_bytes: settings.max_password_bytes(),
        }
    }

    /// Return the largest accepted password in bytes.
    ///
    /// Handlers check this limit before they start a hash.
    pub(super) const fn max_password_bytes(&self) -> usize {
        // Read the limit from the shared state.
        self.max_password_bytes
    }
}

/// Build the complete router for the service.
///
/// The logging middleware is outermost, so it sees every response.
pub(super) fn build_router(
    settings: &Settings,
    hasher: PasswordHasher,
) -> Router {
    // Create the shared state once for every route.
    let state = AppState::new(settings, hasher);

    Router::new()
        .route("/healthz", get(health))
        .route("/v1/hash", post(hash_password))
        .route("/v1/verify", post(verify_password))
        .layer(middleware::from_fn(timeout_requests))
        .layer(middleware::from_fn(log_requests))
        .with_state(state)
}

/// Read the raw request body into a buffer that clears on drop.
///
/// The function stops reading at the fixed body limit.
///
/// # Errors
///
/// Return the payload-too-large error if reading fails or the body is
/// larger than 8 KiB.
pub(super) async fn read_body(
    body: Body,
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    // Collect the raw bytes, so the signature covers the exact body.
    let bytes = axum::body::to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| ApiError::payload_too_large())?;

    Ok(Zeroizing::new(bytes.to_vec()))
}

/// Check the request signature before any JSON parsing.
///
/// Every failure returns the same generic unauthorized error.
///
/// # Errors
///
/// Return the unauthorized error if the timestamp or signature is
/// missing, invalid, outside the window, or does not match.
pub(super) fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    context: RequestContext<'_>,
) -> Result<(), ApiError> {
    // Use the server clock for the time window check.
    let now = current_timestamp();

    state
        .verifier
        .verify(headers, context, now)
        .map_err(|_| ApiError::unauthorized())
}

/// Return the current server time as a request timestamp.
///
/// A clock before the Unix epoch returns zero.
pub(super) fn current_timestamp() -> RequestTimestamp {
    // Read the system clock as Unix seconds.
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());

    RequestTimestamp::from_unix_seconds(seconds)
}

/// Run one hash operation with a concurrency limit.
///
/// The function holds the slot during the blocking work. A wait longer
/// than the queue timeout returns the overloaded error.
///
/// # Errors
///
/// Return an error if the queue wait expires, the task fails, or the
/// hash operation fails.
pub(super) async fn run_limited<T, F>(
    state: &AppState,
    work: F,
) -> Result<(T, Duration), ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, HashError> + Send + 'static,
{
    // Wait for a free hash slot, up to the queue timeout.
    let permit = acquire_permit(state).await?;

    // Measure only the hash work, not the queue wait.
    let started = Instant::now();

    // Run Argon2 on a blocking thread, so the runtime stays free.
    let joined = tokio::task::spawn_blocking(work).await;

    // Release the permit before the function returns.
    drop(permit);

    let elapsed = started.elapsed();

    // Convert a task panic or a hash failure to a safe error.
    let value = joined
        .map_err(|error| {
            tracing::error!(error = %error, "hash task failed");

            ApiError::internal()
        })?
        .map_err(|error| {
            tracing::error!(error = %error, "hash operation failed");

            ApiError::internal()
        })?;

    Ok((value, elapsed))
}

/// Acquire one hash slot with a timeout.
///
/// The wait ends when a permit arrives or the timeout expires.
///
/// # Errors
///
/// Return the overloaded error if the wait expires.
async fn acquire_permit(
    state: &AppState,
) -> Result<OwnedSemaphorePermit, ApiError> {
    // Wait for a permit or the queue timeout.
    let waited = tokio::time::timeout(
        state.queue_timeout,
        state.semaphore.clone().acquire_owned(),
    )
    .await;

    match waited {
        Ok(Ok(permit)) => Ok(permit),

        Ok(Err(_)) => {
            tracing::error!("the hash semaphore is closed");

            Err(ApiError::internal())
        }

        Err(_) => Err(ApiError::overloaded()),
    }
}
