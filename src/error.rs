//! HTTP error types for the Argonaut service.
//!
//! This module keeps the public error body stable. Every error uses the
//! same JSON shape, and internal details never reach the client.

use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

/// The machine-readable code in an error response.
///
/// The API exposes these codes in its JSON body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiErrorCode {
    /// The request signature is missing or not valid.
    ///
    /// The API uses this code for every authentication failure.
    Unauthorized,

    /// The request body is larger than the configured limit.
    ///
    /// The raw body limit is 8 KiB.
    PayloadTooLarge,

    /// The JSON body or a field is not valid.
    ///
    /// Bad JSON, unknown fields and bad input use this code.
    InvalidRequest,

    /// The stored hash is not a safe Argon2id PHC string.
    ///
    /// The verify route returns this code for a bad hash.
    InvalidHash,

    /// The hash queue is full or the wait time expired.
    ///
    /// The response adds a `Retry-After: 1` header.
    Overloaded,

    /// An unexpected failure occurred inside the service.
    ///
    /// The API logs the cause and hides it from the client.
    Internal,
}

impl ApiErrorCode {
    /// Return the stable string form of the code.
    ///
    /// The string form appears in JSON responses and in tests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        // Map each error code to its stable text.
        match self {
            Self::Unauthorized => "unauthorized",
            Self::PayloadTooLarge => "payload_too_large",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidHash => "invalid_hash",
            Self::Overloaded => "overloaded",
            Self::Internal => "internal",
        }
    }

    /// Return the HTTP status code for this error.
    ///
    /// Each code maps to one status, and the mapping is stable.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        // Map each error code to its HTTP status.
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::InvalidRequest | Self::InvalidHash => {
                StatusCode::UNPROCESSABLE_ENTITY
            }

            Self::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Return a safe client message for this error.
    ///
    /// The message gives no internal detail. The code carries the detail.
    #[must_use]
    pub const fn message(self) -> &'static str {
        // Map each error code to a short client message.
        match self {
            Self::Unauthorized => "Authentication failed.",
            Self::PayloadTooLarge => "The request body is too large.",
            Self::InvalidRequest => "The request is not valid.",
            Self::InvalidHash => "The stored hash is not valid.",
            Self::Overloaded => "The service is busy. Try again.",
            Self::Internal => "An internal error occurred.",
        }
    }
}

/// A complete error response for the HTTP API.
///
/// The type turns one code into the stable JSON body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiError {
    /// The stable machine-readable error code.
    ///
    /// The response derives its status and message from this code.
    code: ApiErrorCode,
}

impl ApiError {
    /// Create an error from a code.
    ///
    /// The message comes from the code, so callers cannot leak details.
    #[must_use]
    pub const fn new(code: ApiErrorCode) -> Self {
        // Keep only the code, so one type carries the response.
        Self { code }
    }

    /// Create the generic authentication error.
    ///
    /// Every authentication failure uses this same value.
    #[must_use]
    pub const fn unauthorized() -> Self {
        // Build the generic 401 error.
        Self::new(ApiErrorCode::Unauthorized)
    }

    /// Create the invalid-request error.
    ///
    /// Use this value for bad JSON, unknown fields and empty passwords.
    #[must_use]
    pub const fn invalid_request() -> Self {
        // Build the 422 error for bad input.
        Self::new(ApiErrorCode::InvalidRequest)
    }

    /// Create the payload-too-large error.
    ///
    /// Use this value when the raw body is above 8 KiB.
    #[must_use]
    pub const fn payload_too_large() -> Self {
        // Build the 413 error for an oversized body.
        Self::new(ApiErrorCode::PayloadTooLarge)
    }

    /// Create the invalid-hash error.
    ///
    /// Use this value when a stored PHC string fails validation.
    #[must_use]
    pub const fn invalid_hash() -> Self {
        // Build the 422 error for a bad stored hash.
        Self::new(ApiErrorCode::InvalidHash)
    }

    /// Create the overloaded error.
    ///
    /// The response includes `Retry-After: 1`.
    #[must_use]
    pub const fn overloaded() -> Self {
        // Build the 503 error with a retry hint.
        Self::new(ApiErrorCode::Overloaded)
    }

    /// Create the internal error.
    ///
    /// Log the real cause, and return this safe value to the client.
    #[must_use]
    pub const fn internal() -> Self {
        // Build the 500 error with no internal detail.
        Self::new(ApiErrorCode::Internal)
    }

    /// Return the error code.
    ///
    /// Tests use this method to check the response code.
    #[must_use]
    pub const fn code(self) -> ApiErrorCode {
        // Read the stored code for tests and responses.
        self.code
    }
}

/// The JSON body of an error response.
///
/// The outer object has one `error` field.
#[derive(Debug, Serialize)]
struct ErrorEnvelope {
    /// The nested error object.
    ///
    /// The object holds one code and one message.
    error: ErrorBody,
}

/// The inner error object with code and message.
///
/// Both fields are text and safe to send to a client.
#[derive(Debug, Serialize)]
struct ErrorBody {
    /// The stable machine-readable code.
    ///
    /// The text comes from `ApiErrorCode::as_str`.
    code: &'static str,

    /// The safe client message.
    ///
    /// The message gives no internal detail.
    message: &'static str,
}

impl IntoResponse for ApiError {
    /// Convert the error to an HTTP response.
    ///
    /// The overloaded error adds a one-second retry hint.
    fn into_response(self) -> Response {
        let envelope = ErrorEnvelope {
            error: ErrorBody {
                code: self.code.as_str(),
                message: self.code.message(),
            },
        };

        let mut response = (self.code.status(), Json(envelope)).into_response();

        // Tell clients when a retry can succeed.
        if self.code == ApiErrorCode::Overloaded {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }

        response
    }
}
