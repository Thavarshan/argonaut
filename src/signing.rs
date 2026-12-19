//! Stateless HMAC request signing and verification.
//!
//! The auth service signs a canonical string with a shared secret. This
//! module builds and checks that string. It also enforces a short time
//! window, so an old request cannot stay valid for long.
//!
//! The scheme has no nonce cache. A captured request can run again
//! inside the time window. Keep the window short and use TLS for every
//! call.

use std::fmt;

use axum::http::{HeaderMap, header::HeaderName};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// The minimum accepted length of an HMAC secret in bytes.
///
/// A shorter secret makes startup fail with an error.
pub const MINIMUM_SECRET_BYTES: usize = 32;

/// The header that carries the request timestamp.
///
/// The value is Unix seconds as decimal text.
pub const TIMESTAMP_HEADER: HeaderName =
    HeaderName::from_static("x-argonaut-timestamp");

/// The header that carries the request signature.
///
/// The value is 64 lowercase hexadecimal characters.
pub const SIGNATURE_HEADER: HeaderName =
    HeaderName::from_static("x-argonaut-signature");

/// The HMAC algorithm used for request signatures.
///
/// The alias uses SHA-256 with the shared secret.
type HmacSha256 = Hmac<Sha256>;

/// The length of one HMAC-SHA256 signature in bytes.
///
/// The raw tag fits in a fixed stack array.
const SIGNATURE_BYTES: usize = 32;

/// The length of one signature header in hexadecimal text.
///
/// Each raw tag byte becomes two lowercase hex digits.
const SIGNATURE_HEX_LENGTH: usize = 64;

/// A shared secret for HMAC request signatures.
///
/// The value zeroes itself on drop. Its `Debug` output shows only a
/// redacted placeholder.
#[derive(Clone)]
pub struct HmacSecret {
    /// The raw secret bytes, cleared on drop.
    ///
    /// The buffer holds the key and clears it on drop.
    bytes: Zeroizing<Vec<u8>>,
}

impl HmacSecret {
    /// Build a secret from raw bytes.
    ///
    /// The function copies the bytes into zeroed memory.
    ///
    /// # Errors
    ///
    /// Return an error if the secret is shorter than 32 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::signing::HmacSecret;
    ///
    /// let text = concat!(
    ///     "0123456789abcdef",
    ///     "0123456789abcdef",
    /// );
    /// let secret = HmacSecret::from_bytes(text.as_bytes())?;
    /// assert_eq!(secret.len(), 32);
    /// # Ok::<(), argonaut::signing::SigningError>(())
    /// ```
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SigningError> {
        // Refuse a short secret before it can reach the signer.
        if bytes.len() < MINIMUM_SECRET_BYTES {
            return Err(SigningError::SecretTooShort {
                minimum: MINIMUM_SECRET_BYTES,
            });
        }

        Ok(Self {
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    /// Return the length of the secret in bytes.
    ///
    /// The length is safe to log. The value itself is not.
    #[must_use]
    pub fn len(&self) -> usize {
        // Return the length of the zeroed buffer.
        self.bytes.len()
    }

    /// Return true when the secret has no bytes.
    ///
    /// A valid secret is never empty, but this method completes the API.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        // Check whether the zeroed buffer has no bytes.
        self.bytes.is_empty()
    }

    /// Return the secret bytes for signing.
    ///
    /// Keep the result inside this crate. Never print it.
    fn expose(&self) -> &[u8] {
        // Borrow the secret bytes for the HMAC call only.
        &self.bytes
    }
}

impl fmt::Debug for HmacSecret {
    /// Print a redacted form of the secret.
    ///
    /// The output never contains the secret value.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show that the struct hides a secret value.
        formatter
            .debug_struct("HmacSecret")
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// A Unix timestamp in whole seconds.
///
/// The signer and the verifier both use this newtype. It makes the unit
/// clear at every call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequestTimestamp(u64);

impl RequestTimestamp {
    /// Create a timestamp from Unix seconds.
    ///
    /// The constructor stores the value without a conversion.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::signing::RequestTimestamp;
    ///
    /// let timestamp = RequestTimestamp::from_unix_seconds(1_700_000_000);
    /// assert_eq!(timestamp.as_unix_seconds(), 1_700_000_000);
    /// ```
    #[must_use]
    pub const fn from_unix_seconds(seconds: u64) -> Self {
        // Store the seconds in the newtype.
        Self(seconds)
    }

    /// Return the timestamp as Unix seconds.
    ///
    /// The value is the same value that the signer put in the header.
    #[must_use]
    pub const fn as_unix_seconds(self) -> u64 {
        // Return the stored seconds.
        self.0
    }

    /// Check that the timestamp is inside the allowed time window.
    ///
    /// The check is symmetric. A clock that is fast or slow both pass
    /// while the difference is at most the skew limit.
    #[must_use]
    pub fn is_within_window(self, now: Self, allowed_skew: u64) -> bool {
        // Compare the absolute difference with the limit.
        self.0.abs_diff(now.0) <= allowed_skew
    }
}

/// A lowercase hexadecimal HMAC signature.
///
/// The type hides the value from `Debug` output. Use `as_str` when the
/// value must go on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(String);

impl Signature {
    /// Return the signature as lowercase hexadecimal text.
    ///
    /// The text is safe for a header value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Borrow the hexadecimal text for the header.
        &self.0
    }
}

impl fmt::Debug for Signature {
    /// Print a redacted form of the signature.
    ///
    /// Signatures must not appear in logs.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show only a redacted placeholder for the signature.
        formatter
            .debug_tuple("Signature")
            .field(&"[REDACTED]")
            .finish()
    }
}

/// The error type for HMAC secret and signing failures.
///
/// These errors stop startup or signing, not request checks.
#[derive(Debug, Error)]
pub enum SigningError {
    /// The secret is shorter than the minimum length.
    ///
    /// The error reports the 32-byte minimum.
    #[error("the HMAC secret must have at least {minimum} bytes")]
    SecretTooShort {
        /// The minimum accepted length in bytes.
        ///
        /// The value is 32 for an HMAC secret.
        minimum: usize,
    },

    /// The HMAC library rejected the key.
    ///
    /// The HMAC call returns this error for a bad key.
    #[error("the HMAC key is not valid")]
    InvalidKey,
}

/// The error type for request authentication failures.
///
/// The server maps every variant to the same generic 401 response.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    /// The timestamp header is missing.
    ///
    /// The verifier returns a generic 401 for this error.
    #[error("the timestamp header is missing")]
    MissingTimestamp,

    /// The timestamp header is not a decimal number.
    ///
    /// Non-text or negative values cause this error.
    #[error("the timestamp header is not valid")]
    InvalidTimestamp,

    /// The signature header is missing.
    ///
    /// The verifier returns a generic 401 for this error.
    #[error("the signature header is missing")]
    MissingSignature,

    /// The signature header is not lowercase hexadecimal.
    ///
    /// The value must have exactly 64 valid characters.
    #[error("the signature header is not valid")]
    InvalidSignatureEncoding,

    /// The timestamp is outside the allowed time window.
    ///
    /// The server applies the configured clock skew here.
    #[error("the timestamp is outside the allowed time window")]
    TimestampOutsideWindow,

    /// The signature does not match the canonical string.
    ///
    /// No known secret produced the provided signature.
    #[error("the signature does not match")]
    SignatureMismatch,
}

/// The borrowed parts of one signed HTTP request.
///
/// The signer and the verifier read these fields without extra copies.
/// The `Debug` output hides the body.
#[derive(Clone, Copy)]
pub struct RequestContext<'a> {
    /// The HTTP method in the canonical string.
    ///
    /// The method is uppercase text such as `POST`.
    pub method: &'a str,

    /// The request path in the canonical string.
    ///
    /// The path must not include a query string.
    pub path: &'a str,

    /// The raw request body.
    ///
    /// The signer hashes these bytes with SHA-256.
    pub body: &'a [u8],
}

impl<'a> RequestContext<'a> {
    /// Create the signed parts of one request.
    ///
    /// The constructor borrows each value without a copy.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::signing::RequestContext;
    ///
    /// let context = RequestContext::new("POST", "/v1/verify", b"{}");
    /// assert_eq!(context.path, "/v1/verify");
    /// ```
    #[must_use]
    pub const fn new(method: &'a str, path: &'a str, body: &'a [u8]) -> Self {
        // Store the borrowed request parts.
        Self { method, path, body }
    }
}

impl fmt::Debug for RequestContext<'_> {
    /// Print the request parts with the body redacted.
    ///
    /// The body can contain a password, so it never appears in logs.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show the public fields and hide the request body.
        formatter
            .debug_struct("RequestContext")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("body", &"[REDACTED]")
            .finish()
    }
}

/// A builder for one request signature.
///
/// Set the method, path, timestamp and body, then call `sign`.
pub struct RequestSigner<'request> {
    /// The secret that signs the request.
    ///
    /// The signer borrows the key for the signing call.
    secret: &'request HmacSecret,

    /// The HTTP method in the canonical string.
    ///
    /// The signer borrows this text from the caller.
    method: &'request str,

    /// The request path in the canonical string.
    ///
    /// The path must not include a query string.
    path: &'request str,

    /// The request timestamp in the canonical string.
    ///
    /// The caller sets this time in whole seconds.
    timestamp: RequestTimestamp,

    /// The raw request body.
    ///
    /// The signer borrows these bytes and hashes them with SHA-256.
    body: &'request [u8],
}

impl fmt::Debug for RequestSigner<'_> {
    /// Print a redacted form of the signer.
    ///
    /// The body can contain a password, so it never appears in logs.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show the public fields and hide the request body.
        formatter
            .debug_struct("RequestSigner")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("timestamp", &self.timestamp)
            .field("body", &"[REDACTED]")
            .finish()
    }
}

impl<'request> RequestSigner<'request> {
    /// Start a signer with a shared secret.
    ///
    /// The builder starts empty and accepts each field in turn.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::signing::{
    ///     HmacSecret, RequestSigner, RequestTimestamp,
    /// };
    ///
    /// let secret = HmacSecret::from_bytes(
    ///     b"0123456789abcdef0123456789abcdef",
    /// )?;
    /// let signature = RequestSigner::with_secret(&secret)
    ///     .method("POST")
    ///     .path("/v1/verify")
    ///     .timestamp(RequestTimestamp::from_unix_seconds(1_700_000_000))
    ///     .body(b"{}")
    ///     .sign()?;
    /// assert_eq!(signature.as_str().len(), 64);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn with_secret(secret: &'request HmacSecret) -> Self {
        // Start with empty fields and borrow the secret.
        Self {
            secret,
            method: "",
            path: "",
            timestamp: RequestTimestamp::from_unix_seconds(0),
            body: &[],
        }
    }

    /// Set the HTTP method.
    ///
    /// Use uppercase text, for example `POST`.
    #[must_use]
    pub const fn method(mut self, method: &'request str) -> Self {
        // Borrow the method text without a copy.
        self.method = method;

        self
    }

    /// Set the request path.
    ///
    /// Use the path only. Do not include the query string.
    #[must_use]
    pub const fn path(mut self, path: &'request str) -> Self {
        // Borrow the path text without a copy.
        self.path = path;

        self
    }

    /// Set the request timestamp.
    ///
    /// The timestamp is part of the canonical string.
    #[must_use]
    pub const fn timestamp(mut self, timestamp: RequestTimestamp) -> Self {
        // Store the timestamp in the builder.
        self.timestamp = timestamp;

        self
    }

    /// Set the raw request body.
    ///
    /// The signer hashes the body with SHA-256.
    #[must_use]
    pub const fn body(mut self, body: &'request [u8]) -> Self {
        // Borrow the raw body bytes without a copy.
        self.body = body;

        self
    }

    /// Build the signature.
    ///
    /// The function builds the canonical text, then computes the tag.
    ///
    /// # Errors
    ///
    /// Return an error if the HMAC library rejects the secret.
    pub fn sign(&self) -> Result<Signature, SigningError> {
        // Build the exact text that the other side also builds.
        let context = RequestContext::new(self.method, self.path, self.body);
        let canonical = canonical_string(context, self.timestamp);

        // Create the HMAC engine with the shared secret.
        let mut mac = new_hmac(self.secret)?;

        // Feed the canonical text to the engine.
        mac.update(canonical.as_bytes());

        // Encode the tag as lowercase hexadecimal.
        let tag = mac.finalize().into_bytes();

        Ok(Signature(hex::encode(tag)))
    }
}

/// Create an HMAC engine for one shared secret.
///
/// The function maps a bad key to the signing error.
///
/// # Errors
///
/// Return an error if the HMAC library rejects the secret.
fn new_hmac(secret: &HmacSecret) -> Result<HmacSha256, SigningError> {
    // Build the engine from the raw secret bytes.
    HmacSha256::new_from_slice(secret.expose())
        .map_err(|_| SigningError::InvalidKey)
}

/// Build the canonical string for a request.
///
/// The builder joins the fields with newline characters. The body field
/// holds the lowercase hexadecimal SHA-256 digest of the raw body.
#[must_use]
fn canonical_string(
    context: RequestContext<'_>,
    timestamp: RequestTimestamp,
) -> String {
    // Hash the body and join the fields with newlines.
    let body_digest = Sha256::digest(context.body);

    format!(
        "v1\n{}\n{}\n{}\n{}",
        timestamp.as_unix_seconds(),
        context.method,
        context.path,
        hex::encode(body_digest)
    )
}

/// A verifier for HMAC request signatures.
///
/// The verifier accepts the current secret and one previous secret. Two
/// secrets permit a rotation without a gap.
#[derive(Debug, Clone)]
pub struct RequestVerifier {
    /// The current shared secret.
    ///
    /// The verifier always accepts this secret.
    current: HmacSecret,

    /// The optional previous shared secret.
    ///
    /// The verifier accepts this secret during a rotation.
    previous: Option<HmacSecret>,

    /// The largest accepted clock difference in seconds.
    ///
    /// The verifier uses this value for the time window.
    clock_skew_seconds: u64,
}

impl RequestVerifier {
    /// Create a verifier from one or two secrets.
    ///
    /// The previous secret is optional. Set it only during a rotation.
    #[must_use]
    pub const fn new(
        current: HmacSecret,
        previous: Option<HmacSecret>,
        clock_skew_seconds: u64,
    ) -> Self {
        // Store both secrets and the clock skew limit.
        Self {
            current,
            previous,
            clock_skew_seconds,
        }
    }

    /// Verify the signature for the borrowed request parts.
    ///
    /// The function checks the time window before the signature.
    ///
    /// # Errors
    ///
    /// Return an error if a header is missing or the timestamp is outside
    /// the window. Return an error if the signature matches no known
    /// secret.
    pub fn verify(
        &self,
        headers: &HeaderMap,
        context: RequestContext<'_>,
        now: RequestTimestamp,
    ) -> Result<(), AuthError> {
        // Read and parse the timestamp before any other work.
        let timestamp = read_timestamp(headers)?;

        // Reject an old or a future timestamp.
        if !timestamp.is_within_window(now, self.clock_skew_seconds) {
            return Err(AuthError::TimestampOutsideWindow);
        }

        // Decode the signature and build the canonical string one time.
        let provided = read_signature(headers)?;
        let canonical = canonical_string(context, timestamp);

        // Accept the current secret, or the previous one during rotation.
        let is_valid = self.matches(&canonical, &provided);

        // Keep one generic failure for every mismatch.
        if !is_valid {
            return Err(AuthError::SignatureMismatch);
        }

        Ok(())
    }

    /// Check one provided tag against both known secrets.
    ///
    /// The comparison checks the raw tag in constant time for each secret.
    fn matches(&self, canonical: &str, provided: &[u8]) -> bool {
        // Test the current secret first.
        if signature_matches(&self.current, canonical, provided) {
            return true;
        }

        // Test the previous secret only when it exists.
        match &self.previous {
            Some(previous) => signature_matches(previous, canonical, provided),

            None => false,
        }
    }
}

/// Check one raw tag against the HMAC of the canonical text.
///
/// The HMAC check compares the tag bytes in constant time.
fn signature_matches(
    secret: &HmacSecret,
    canonical: &str,
    provided: &[u8],
) -> bool {
    // Build the HMAC and compare the raw tag without hex encoding.
    let Ok(mut mac) = new_hmac(secret) else {
        return false;
    };

    mac.update(canonical.as_bytes());

    mac.verify_slice(provided).is_ok()
}

/// Read the timestamp header.
///
/// The function parses the header text as unsigned seconds.
///
/// # Errors
///
/// Return an error if the header is missing or not a decimal number.
fn read_timestamp(headers: &HeaderMap) -> Result<RequestTimestamp, AuthError> {
    // Read the timestamp header as decimal text.
    let value = headers
        .get(&TIMESTAMP_HEADER)
        .ok_or(AuthError::MissingTimestamp)?;

    let text = value.to_str().map_err(|_| AuthError::InvalidTimestamp)?;

    let seconds = text
        .parse::<u64>()
        .map_err(|_| AuthError::InvalidTimestamp)?;

    Ok(RequestTimestamp::from_unix_seconds(seconds))
}

/// Read and decode the signature header.
///
/// The function rejects a header without 64 lowercase hex digits.
///
/// # Errors
///
/// Return an error if the header is missing, not 64 characters, or not
/// lowercase hexadecimal.
fn read_signature(
    headers: &HeaderMap,
) -> Result<[u8; SIGNATURE_BYTES], AuthError> {
    // Read the signature header and check its hex text.
    let value = headers
        .get(&SIGNATURE_HEADER)
        .ok_or(AuthError::MissingSignature)?;

    let text = value
        .to_str()
        .map_err(|_| AuthError::InvalidSignatureEncoding)?;

    // Require exactly 32 bytes of lowercase hexadecimal text.
    if text.len() != SIGNATURE_HEX_LENGTH
        || !text.bytes().all(is_lowercase_hex_digit)
    {
        return Err(AuthError::InvalidSignatureEncoding);
    }

    // Decode the tag into a fixed stack array.
    let mut tag = [0_u8; SIGNATURE_BYTES];
    hex::decode_to_slice(text, &mut tag)
        .map_err(|_| AuthError::InvalidSignatureEncoding)?;

    Ok(tag)
}

/// Check that one byte is a lowercase hexadecimal digit.
///
/// The check accepts `0-9` and `a-f` only.
const fn is_lowercase_hex_digit(byte: u8) -> bool {
    // Accept only digits and the letters a to f.
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}

#[cfg(test)]
mod tests;
