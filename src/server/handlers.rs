//! HTTP handlers for hashing, verification and health.
//!
//! Each handler is thin. It authenticates the request, checks the input
//! and calls the fluent hashing API.

use std::time::Duration;

use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderMap, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{
    error::ApiError,
    hashing::{PlainPassword, StoredHash, VerificationOutcome},
    signing::RequestContext,
};

use super::app::{AppState, authenticate, read_body, run_limited};

/// The hash duration marker for the logging middleware.
///
/// The marker stores the time spent in the hash operation.
#[derive(Debug, Clone, Copy)]
pub(super) struct HashDuration(pub(super) Duration);

/// A password text that clears its buffer on drop.
///
/// The JSON layer builds this value directly from a string field.
struct SecretPassword {
    /// The raw password bytes, cleared on drop.
    ///
    /// The deserializer moves the decoded text into this buffer.
    bytes: Zeroizing<Vec<u8>>,
}

impl<'de> Deserialize<'de> for SecretPassword {
    /// Deserialize a JSON string into a zeroing buffer.
    ///
    /// The function moves the decoded text into the guard.
    ///
    /// # Errors
    ///
    /// Return an error if the input is not a JSON string.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Move the decoded string into a buffer that clears on drop.
        let text = String::deserialize(deserializer)?;

        Ok(Self {
            bytes: Zeroizing::new(text.into_bytes()),
        })
    }
}

impl SecretPassword {
    /// Move the bytes into a plaintext password wrapper.
    ///
    /// The function keeps the same zeroing buffer without a copy.
    fn into_plain_password(self) -> PlainPassword {
        // Hand the existing zeroing buffer to the password newtype.
        PlainPassword::from_zeroizing(self.bytes)
    }
}

/// The request body for the hash route.
///
/// The route accepts one field and rejects unknown fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HashRequest {
    /// The plaintext password to hash.
    ///
    /// The field clears its buffer on drop.
    password: SecretPassword,
}

/// The response body for the hash route.
///
/// The route returns this object as JSON.
#[derive(Serialize)]
struct HashResponse<'hash> {
    /// The new Argon2id PHC string.
    ///
    /// The text is a complete Argon2id PHC string.
    hash: &'hash str,
}

/// The request body for the verify route.
///
/// The route accepts only a password and a hash field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRequest {
    /// The plaintext password to check.
    ///
    /// The field clears its buffer on drop.
    password: SecretPassword,

    /// The stored PHC string, or null for an unknown account.
    ///
    /// A null value selects the unknown-account check.
    hash: Option<String>,
}

/// The response body for the verify route.
///
/// The route returns both flags as JSON booleans.
#[derive(Serialize)]
struct VerifyResponse {
    /// True when the password matches the stored hash.
    ///
    /// An unknown-account check always returns false.
    valid: bool,

    /// True when the stored hash differs from the target.
    ///
    /// A wrong password never needs a new hash.
    needs_rehash: bool,
}

/// The response body for the health route.
///
/// The health route returns this fixed object.
#[derive(Serialize)]
pub(super) struct HealthResponse {
    /// The fixed health status text.
    ///
    /// The value is always the text `ok`.
    status: &'static str,
}

/// Hash one password and return a PHC string.
///
/// The route authorises the request before it parses JSON.
///
/// # Errors
///
/// Return an API error for authentication, body, input or hash failures.
pub(super) async fn hash_password(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    // Split the request, then read and authenticate the raw body.
    let (parts, body) = request.into_parts();
    let body = read_body(body).await?;
    let context = RequestContext::new(
        parts.method.as_str(),
        parts.uri.path(),
        body.as_slice(),
    );

    authenticate(&state, &parts.headers, context)?;
    check_content_type(&parts.headers)?;

    // Parse the JSON and move the password into a zeroing wrapper.
    let HashRequest { password } = parse_json(body.as_slice())?;
    let password = password.into_plain_password();
    check_password(&state, &password)?;

    // Hash on a blocking thread with the concurrency limit.
    let hasher = state.hasher.clone();
    let (stored, duration) =
        run_limited(&state, move || hasher.hash(&password)).await?;

    // Return the PHC string and record the hash duration.
    let mut response = Json(HashResponse {
        hash: stored.as_str(),
    })
    .into_response();

    response.extensions_mut().insert(HashDuration(duration));

    Ok(response)
}

/// Verify one password against a stored hash or an unknown account.
///
/// The route parses a stored hash only after authentication.
///
/// # Errors
///
/// Return an API error for authentication, body, input or hash failures.
pub(super) async fn verify_password(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    // Split the request, then read and authenticate the raw body.
    let (parts, body) = request.into_parts();
    let body = read_body(body).await?;
    let context = RequestContext::new(
        parts.method.as_str(),
        parts.uri.path(),
        body.as_slice(),
    );

    authenticate(&state, &parts.headers, context)?;
    check_content_type(&parts.headers)?;

    // Parse the JSON and move the password into a zeroing wrapper.
    let VerifyRequest { password, hash } = parse_json(body.as_slice())?;
    let password = password.into_plain_password();
    check_password(&state, &password)?;

    // Parse the stored hash at the edge, or use the dummy account.
    let stored = match hash {
        Some(text) => Some(
            StoredHash::parse(&text).map_err(|_| ApiError::invalid_hash())?,
        ),

        None => None,
    };

    // Verify on a blocking thread with the concurrency limit.
    let hasher = state.hasher.clone();
    let (outcome, duration) = run_limited(&state, move || match &stored {
        Some(stored) => hasher.check(&password).against(stored),

        None => hasher.check(&password).against_unknown_account(),
    })
    .await?;

    // Return the outcome and record the hash duration.
    let mut response = Json(verify_response(outcome)).into_response();

    response.extensions_mut().insert(HashDuration(duration));

    Ok(response)
}

/// Return the health status without authentication.
///
/// The route does no hashing and no signature check.
pub(super) async fn health() -> Json<HealthResponse> {
    // Return the fixed status with no authentication.
    Json(HealthResponse { status: "ok" })
}

/// Build the verify response from an outcome.
///
/// The helper keeps the handler free of a nested match.
fn verify_response(outcome: VerificationOutcome) -> VerifyResponse {
    // Copy both flags from the outcome.
    VerifyResponse {
        valid: outcome.is_valid(),
        needs_rehash: outcome.needs_rehash(),
    }
}

/// Parse a JSON body with unknown fields rejected.
///
/// The function rejects unknown fields through the struct types.
///
/// # Errors
///
/// Return the invalid-request error if the JSON is not valid.
fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    // Parse the body with the request struct type.
    serde_json::from_slice(body).map_err(|_| ApiError::invalid_request())
}

/// Check that the password is not empty and not too long.
///
/// The empty check and the length check share one error.
///
/// # Errors
///
/// Return the invalid-request error for an empty or oversized password.
fn check_password(
    state: &AppState,
    password: &PlainPassword,
) -> Result<(), ApiError> {
    // Reject an empty value or one above the limit.
    let is_too_long = password.len() > state.max_password_bytes();

    if password.is_empty() || is_too_long {
        return Err(ApiError::invalid_request());
    }

    Ok(())
}

/// Check that the request declares a JSON content type.
///
/// The route accepts only a JSON media type.
///
/// # Errors
///
/// Return the invalid-request error for a missing or wrong content type.
fn check_content_type(headers: &HeaderMap) -> Result<(), ApiError> {
    let value = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError::invalid_request())?;

    // Ignore media type parameters, such as a charset.
    let media_type = value.split(';').next().unwrap_or_default();

    if !media_type.trim().eq_ignore_ascii_case("application/json") {
        return Err(ApiError::invalid_request());
    }

    Ok(())
}
