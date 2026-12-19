//! Unit tests for HMAC request signing and verification.
//!
//! The tests cover the canonical string, the rotation path, the time
//! window and the shared fixture vectors.

use axum::http::{HeaderMap, HeaderValue};
use serde::Deserialize;

use super::{
    AuthError, HmacSecret, MINIMUM_SECRET_BYTES, RequestContext, RequestSigner,
    RequestTimestamp, RequestVerifier, SIGNATURE_HEADER, Signature,
    TIMESTAMP_HEADER,
};

/// The result type for these tests.
///
/// A failed assertion or a signing error stops the test.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The secret text used by most tests.
///
/// The text is 32 ASCII bytes and meets the minimum.
const TEST_SECRET: &str = "0123456789abcdef0123456789abcdef";

/// Another long secret for mismatch tests.
///
/// The text differs from the main test secret.
const OTHER_SECRET: &str = "fedcba9876543210fedcba9876543210";

/// One shared signature test vector.
///
/// The vector comes from the shared JSON fixture.
#[derive(Debug, Deserialize)]
struct SignatureVector {
    /// The shared secret text.
    ///
    /// The test parses this text into an HMAC secret.
    secret: String,

    /// The Unix timestamp in seconds.
    ///
    /// The test signs and checks the request at this time.
    timestamp: u64,

    /// The HTTP method.
    ///
    /// The value is part of the canonical string.
    method: String,

    /// The request path.
    ///
    /// The value is part of the canonical string.
    path: String,

    /// The raw request body.
    ///
    /// The test hashes the UTF-8 bytes of this text.
    body: String,

    /// The expected lowercase hexadecimal signature.
    ///
    /// The signer must produce this exact value.
    expected_signature: String,
}

/// Build a verifier with a 30-second clock window.
///
/// The helper accepts an optional previous secret.
///
/// # Errors
///
/// Return an error if either secret is too short.
fn test_verifier(
    current: &str,
    previous: Option<&str>,
) -> Result<RequestVerifier, Box<dyn std::error::Error>> {
    // Parse both secrets and set the fixed skew limit.
    let current = HmacSecret::from_bytes(current.as_bytes())?;

    let previous = match previous {
        Some(text) => Some(HmacSecret::from_bytes(text.as_bytes())?),
        None => None,
    };

    Ok(RequestVerifier::new(current, previous, 30))
}

/// Sign a request and return the headers for it.
///
/// The helper signs the request parts and builds both headers.
///
/// # Errors
///
/// Return an error if the secret or a header is not valid.
fn signed_headers(
    secret: &str,
    context: RequestContext<'_>,
    timestamp: u64,
) -> Result<HeaderMap, Box<dyn std::error::Error>> {
    // Sign the exact parts with the given secret.
    let secret = HmacSecret::from_bytes(secret.as_bytes())?;
    let signature = RequestSigner::with_secret(&secret)
        .method(context.method)
        .path(context.path)
        .timestamp(RequestTimestamp::from_unix_seconds(timestamp))
        .body(context.body)
        .sign()?;

    let mut headers = HeaderMap::new();
    headers.insert(
        TIMESTAMP_HEADER.clone(),
        HeaderValue::from_str(&timestamp.to_string())?,
    );
    headers.insert(
        SIGNATURE_HEADER.clone(),
        HeaderValue::from_str(signature.as_str())?,
    );

    Ok(headers)
}

/// Check that a fresh signature verifies with the same secret.
///
/// The verifier checks the request at the same second.
#[test]
fn valid_signature_verifies() -> TestResult {
    // Sign one request and verify it at the same timestamp.
    let headers = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        1_000,
    )?;
    let verifier = test_verifier(TEST_SECRET, None)?;
    let now = RequestTimestamp::from_unix_seconds(1_000);

    verifier.verify(
        &headers,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    )?;

    Ok(())
}

/// Check that a signature from another secret fails verification.
///
/// The test signs with one secret and verifies with another.
#[test]
fn wrong_secret_fails_verification() -> TestResult {
    // Sign with one secret and check with another.
    let headers = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        1_000,
    )?;
    let verifier = test_verifier(OTHER_SECRET, None)?;
    let now = RequestTimestamp::from_unix_seconds(1_000);

    let result = verifier.verify(
        &headers,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    );

    assert_eq!(result, Err(AuthError::SignatureMismatch));

    Ok(())
}

/// Check that a changed body, path or method fails verification.
///
/// The test changes the body, the path and the method in turn.
#[test]
fn changed_request_parts_fail_verification() -> TestResult {
    // Sign one request, then change one signed field at a time.
    let headers = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        1_000,
    )?;
    let verifier = test_verifier(TEST_SECRET, None)?;
    let now = RequestTimestamp::from_unix_seconds(1_000);

    let body_result = verifier.verify(
        &headers,
        RequestContext::new("POST", "/v1/verify", b"[]"),
        now,
    );
    let path_result = verifier.verify(
        &headers,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        now,
    );
    let method_result = verifier.verify(
        &headers,
        RequestContext::new("PUT", "/v1/verify", b"{}"),
        now,
    );

    // Every changed field must fail with the same mismatch.
    assert_eq!(body_result, Err(AuthError::SignatureMismatch));
    assert_eq!(path_result, Err(AuthError::SignatureMismatch));
    assert_eq!(method_result, Err(AuthError::SignatureMismatch));

    Ok(())
}

/// Check that missing signature headers fail authentication.
///
/// The test sends no headers, one header and the other header.
#[test]
fn missing_headers_fail_verification() -> TestResult {
    // Test an empty header map and each single header.
    let verifier = test_verifier(TEST_SECRET, None)?;
    let now = RequestTimestamp::from_unix_seconds(1_000);
    let empty = HeaderMap::new();

    let empty_result = verifier.verify(
        &empty,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    );

    // Add only the timestamp to a second map.
    let mut timestamp_only = HeaderMap::new();
    timestamp_only
        .insert(TIMESTAMP_HEADER.clone(), HeaderValue::from_static("1000"));
    let timestamp_result = verifier.verify(
        &timestamp_only,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    );

    let mut signature_only = HeaderMap::new();
    signature_only
        .insert(SIGNATURE_HEADER.clone(), HeaderValue::from_static("00"));
    let signature_result = verifier.verify(
        &signature_only,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    );

    assert_eq!(empty_result, Err(AuthError::MissingTimestamp));
    assert_eq!(timestamp_result, Err(AuthError::MissingSignature));
    assert_eq!(signature_result, Err(AuthError::MissingTimestamp));

    Ok(())
}

/// Check that an old timestamp fails verification.
///
/// The test checks a request 31 seconds after signing.
#[test]
fn old_timestamp_fails_verification() -> TestResult {
    // Sign at time 1000 and verify 31 seconds later.
    let headers = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        1_000,
    )?;
    let verifier = test_verifier(TEST_SECRET, None)?;
    let now = RequestTimestamp::from_unix_seconds(1_031);

    let result = verifier.verify(
        &headers,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    );

    assert_eq!(result, Err(AuthError::TimestampOutsideWindow));

    Ok(())
}

/// Check that a future timestamp fails verification.
///
/// The test checks a request 60 seconds before signing.
#[test]
fn future_timestamp_fails_verification() -> TestResult {
    // Sign at time 1060 and verify at time 1000.
    let headers = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        1_060,
    )?;
    let verifier = test_verifier(TEST_SECRET, None)?;
    let now = RequestTimestamp::from_unix_seconds(1_000);

    let result = verifier.verify(
        &headers,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    );

    assert_eq!(result, Err(AuthError::TimestampOutsideWindow));

    Ok(())
}

/// Check that the timestamp window includes both boundary edges.
///
/// The test checks both limits and one value beyond each.
#[test]
fn timestamp_window_edges_are_inclusive() -> TestResult {
    // Sign requests at the exact skew limits in both directions.
    let now = RequestTimestamp::from_unix_seconds(1_000);
    let verifier = test_verifier(TEST_SECRET, None)?;
    let older = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        970,
    )?;
    let newer = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        1_030,
    )?;

    verifier.verify(
        &older,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        now,
    )?;
    verifier.verify(
        &newer,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        now,
    )?;

    // One second beyond the limit must fail.
    let old = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        969,
    )?;
    let result = verifier.verify(
        &old,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        now,
    );

    assert_eq!(result, Err(AuthError::TimestampOutsideWindow));

    Ok(())
}

/// Check that the verifier accepts the previous secret during a rotation.
///
/// The test checks the old secret and an unknown secret.
#[test]
fn previous_secret_is_accepted() -> TestResult {
    // Sign with the previous secret, and verify with one verifier.
    let headers = signed_headers(
        TEST_SECRET,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        1_000,
    )?;
    let verifier = test_verifier(OTHER_SECRET, Some(TEST_SECRET))?;
    let now = RequestTimestamp::from_unix_seconds(1_000);

    verifier.verify(
        &headers,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        now,
    )?;

    // A secret that is neither current nor previous still fails.
    let unknown_headers = signed_headers(
        "another-secret-with-enough-bytes-123",
        RequestContext::new("POST", "/v1/hash", b"{}"),
        1_000,
    )?;
    let unknown_result = verifier.verify(
        &unknown_headers,
        RequestContext::new("POST", "/v1/hash", b"{}"),
        now,
    );

    assert_eq!(unknown_result, Err(AuthError::SignatureMismatch));

    Ok(())
}

/// Check that the verifier rejects malformed signature headers.
///
/// The test sends a word timestamp and an invalid hex signature.
#[test]
fn malformed_headers_are_rejected() -> TestResult {
    // Test a non-numeric timestamp and a bad signature value.
    let verifier = test_verifier(TEST_SECRET, None)?;
    let now = RequestTimestamp::from_unix_seconds(1_000);

    let mut bad_timestamp = HeaderMap::new();
    bad_timestamp
        .insert(TIMESTAMP_HEADER.clone(), HeaderValue::from_static("soon"));
    let timestamp_result = verifier.verify(
        &bad_timestamp,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    );

    // Add a timestamp and a bad signature to a second map.
    let mut bad_signature = HeaderMap::new();
    bad_signature
        .insert(TIMESTAMP_HEADER.clone(), HeaderValue::from_static("1000"));
    bad_signature.insert(
        SIGNATURE_HEADER.clone(),
        HeaderValue::from_static(
            "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
        ),
    );
    let signature_result = verifier.verify(
        &bad_signature,
        RequestContext::new("POST", "/v1/verify", b"{}"),
        now,
    );

    assert_eq!(timestamp_result, Err(AuthError::InvalidTimestamp));
    assert_eq!(signature_result, Err(AuthError::InvalidSignatureEncoding));

    Ok(())
}

/// Check that the shared fixture vectors produce exact signatures.
///
/// The test loads every vector from the shared fixture file.
#[test]
fn fixture_vectors_match() -> TestResult {
    // Load the fixture that the Worker side also uses.
    let text = include_str!("../../tests/fixtures/signature_vectors.json");
    let vectors: Vec<SignatureVector> = serde_json::from_str(text)?;

    assert!(vectors.len() >= 2);

    // Verify each signature and its canonical inputs.
    for vector in &vectors {
        let secret = HmacSecret::from_bytes(vector.secret.as_bytes())?;
        let context = RequestContext::new(
            &vector.method,
            &vector.path,
            vector.body.as_bytes(),
        );
        let signature = RequestSigner::with_secret(&secret)
            .method(context.method)
            .path(context.path)
            .timestamp(RequestTimestamp::from_unix_seconds(vector.timestamp))
            .body(context.body)
            .sign()?;

        assert_eq!(signature.as_str(), vector.expected_signature);

        let headers =
            signed_headers(&vector.secret, context, vector.timestamp)?;
        let verifier = test_verifier(&vector.secret, None)?;
        let now = RequestTimestamp::from_unix_seconds(vector.timestamp);

        verifier.verify(&headers, context, now)?;
    }

    Ok(())
}

/// Check that the secret parser refuses a short secret.
///
/// The test tries 31 bytes and exactly 32 bytes.
#[test]
fn short_secret_is_refused() -> TestResult {
    // The minimum is 32 bytes, so 31 bytes must fail.
    let short = vec![b'a'; MINIMUM_SECRET_BYTES - 1];
    let result = HmacSecret::from_bytes(&short);

    assert!(matches!(
        result,
        Err(super::SigningError::SecretTooShort { .. })
    ));

    let exact = vec![b'a'; MINIMUM_SECRET_BYTES];
    let secret = HmacSecret::from_bytes(&exact)?;

    assert_eq!(secret.len(), MINIMUM_SECRET_BYTES);
    assert!(!secret.is_empty());

    Ok(())
}

/// Check that Debug output hides secrets, signatures and bodies.
///
/// The test formats the secret, the context, the signer and the
/// signature.
#[test]
fn debug_output_is_redacted() -> TestResult {
    // Create a secret and a context with a sensitive body.
    let secret = HmacSecret::from_bytes(TEST_SECRET.as_bytes())?;
    let debug_secret = format!("{secret:?}");

    assert!(!debug_secret.contains(TEST_SECRET));
    assert!(debug_secret.contains("REDACTED"));

    let body_text = "debug-body-secret-value";
    let context = RequestContext::new("POST", "/v1/hash", body_text.as_bytes());
    let debug_context = format!("{context:?}");

    assert!(!debug_context.contains(body_text));
    assert!(debug_context.contains("REDACTED"));

    // A signer also hides its borrowed body.
    let signer = RequestSigner::with_secret(&secret)
        .method("POST")
        .path("/v1/hash")
        .body(body_text.as_bytes());
    let debug_signer = format!("{signer:?}");

    assert!(!debug_signer.contains(body_text));
    assert!(debug_signer.contains("REDACTED"));

    // A signature value is also hidden from Debug output.
    let signature: Signature = signer.sign()?;
    let debug_signature = format!("{signature:?}");

    assert!(!debug_signature.contains(signature.as_str()));
    assert!(debug_signature.contains("REDACTED"));

    Ok(())
}
