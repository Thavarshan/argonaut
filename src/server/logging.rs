//! Request logging and request timeout middleware.
//!
//! The log line is JSON through the tracing subscriber. It carries the
//! request id, route, status and the two duration fields.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{MatchedPath, Request},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::error::ApiError;

use super::handlers::HashDuration;

/// The request timeout for one HTTP request.
///
/// The server returns a 503 when this time expires.
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The header that carries the request id.
///
/// The value is the lowercase name `x-request-id`.
const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// The counter for generated request ids.
///
/// The counter keeps generated ids unique in one process.
static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Log one request after the response is ready.
///
/// The middleware adds a request id header and a JSON log line.
pub(super) async fn log_requests(request: Request, next: Next) -> Response {
    // Start the timer and resolve the request id before the handler.
    let started = Instant::now();
    let request_id = resolve_request_id(request.headers());

    // Use the matched route when it exists, or the raw path.
    let route = request.extensions().get::<MatchedPath>().map_or_else(
        || request.uri().path().to_owned(),
        |matched| matched.as_str().to_owned(),
    );

    // Run the inner layers and the handler.
    let mut response = next.run(request).await;

    // Read the status and the hash duration from the response.
    let status = response.status();
    let duration_ms = milliseconds(started.elapsed());
    let hash_duration_ms = response
        .extensions()
        .get::<HashDuration>()
        .map_or(0, |duration| milliseconds(duration.0));

    // Emit one JSON log line with a Cloud Logging severity field.
    tracing::info!(
        severity = severity(status),
        request_id = %request_id,
        route = %route,
        status = status.as_u16(),
        duration_ms,
        hash_duration_ms,
        "request completed"
    );

    // Return the request id to the caller for support and tracing.
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(REQUEST_ID_HEADER.clone(), value);
    }

    response
}

/// Stop a request that runs longer than the request timeout.
///
/// A timeout returns the overloaded error with a retry hint.
pub(super) async fn timeout_requests(request: Request, next: Next) -> Response {
    // Run the request under a hard time limit.
    let result = tokio::time::timeout(REQUEST_TIMEOUT, next.run(request)).await;

    // A timeout returns the overloaded error with a retry hint.
    if let Ok(response) = result {
        return response;
    }

    tracing::warn!("request timed out");

    ApiError::overloaded().into_response()
}

/// Resolve the request id from the header or make a new one.
///
/// The function replaces an unsafe incoming value, so logs stay one line.
fn resolve_request_id(headers: &HeaderMap) -> String {
    // Read a safe incoming id, or make a new one.
    let incoming = headers
        .get(&REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());

    match incoming {
        Some(text) if is_safe_request_id(text) => text.to_owned(),

        _ => generated_request_id(),
    }
}

/// Check that an incoming request id is safe to log.
///
/// The value must be short and use simple ASCII characters only.
fn is_safe_request_id(text: &str) -> bool {
    // Check the length and the allowed ASCII bytes.
    let has_valid_length = !text.is_empty() && text.len() <= 128;

    let has_valid_bytes = text.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
    });

    has_valid_length && has_valid_bytes
}

/// Create a unique request id without extra crates.
///
/// The value uses the time in nanoseconds and a process counter.
fn generated_request_id() -> String {
    // Read the time and claim the next counter value.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());

    let counter = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);

    format!("argonaut-{nanos:x}-{counter:x}")
}

/// Convert a duration to whole milliseconds.
///
/// A value that does not fit returns the largest `u64` value.
fn milliseconds(duration: Duration) -> u64 {
    // Convert the count and clamp a large value.
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Return the Cloud Logging severity for a status code.
///
/// Server errors are ERROR, client errors are WARNING, and the rest are
/// INFO.
fn severity(status: StatusCode) -> &'static str {
    // Classify the status for Cloud Logging.
    if status.is_server_error() {
        return "ERROR";
    }

    if status.is_client_error() {
        return "WARNING";
    }

    "INFO"
}
