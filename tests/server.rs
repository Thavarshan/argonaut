//! Integration tests for the HTTP API.
//!
//! The tests call the router with `tower::ServiceExt::oneshot`. They do
//! not bind a socket. Most tests use the production hash parameters.

use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use argonaut::{
    server::Server,
    settings::Settings,
    signing::{
        HmacSecret, RequestContext, RequestSigner, RequestTimestamp,
        SIGNATURE_HEADER, TIMESTAMP_HEADER,
    },
};
use axum::{
    Router,
    body::Body,
    http::{
        HeaderMap, HeaderName, HeaderValue, Request, StatusCode,
        header::{CONTENT_TYPE, RETRY_AFTER},
    },
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

/// The result type for these tests.
///
/// A failed assertion or a request error stops the test.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The current valid HMAC secret for tests.
///
/// The text is 32 ASCII bytes and meets the minimum.
const TEST_SECRET: &str = "0123456789abcdef0123456789abcdef";

/// A second valid secret for rotation tests.
///
/// The text differs from the current test secret.
const PREVIOUS_SECRET: &str = "fedcba9876543210fedcba9876543210";

/// A PHC string that uses the argon2i algorithm.
///
/// The parser must reject this stored hash.
const ARGON2I_PHC: &str = concat!(
    "$argon2i$v=19$m=64,t=1,p=1$",
    "c29tZXNhbHRzb21lc2FsdA$",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
);

/// One decoded test response.
///
/// The helper sends one request and decodes the reply.
#[derive(Debug)]
struct TestResponse {
    /// The HTTP status code.
    ///
    /// The value comes from the response status line.
    status: StatusCode,

    /// The response headers.
    ///
    /// The test checks content type and retry values here.
    headers: HeaderMap,

    /// The parsed JSON body, or null for an empty body.
    ///
    /// A non-empty body must be valid JSON.
    body: Value,
}

/// Load test settings from a map with the valid secret.
///
/// The helper inserts overrides after the required secret.
///
/// # Errors
///
/// Return an error if the settings map is not valid.
fn load_settings(
    extra: &[(&str, &str)],
) -> Result<Settings, Box<dyn std::error::Error>> {
    // Start with the required secret and add each override.
    let mut map = BTreeMap::new();
    map.insert("ARGONAUT_HMAC_SECRET".to_owned(), TEST_SECRET.to_owned());

    for (name, value) in extra {
        map.insert((*name).to_owned(), (*value).to_owned());
    }

    Ok(Settings::from_map(&map)?)
}

/// Build a test router from settings overrides.
///
/// The helper builds the router without a socket.
///
/// # Errors
///
/// Return an error if the settings or the hasher are not valid.
fn test_router(
    extra: &[(&str, &str)],
) -> Result<Router, Box<dyn std::error::Error>> {
    // Read the settings and build the router from them.
    let settings = load_settings(extra)?;

    Ok(Server::from_settings(settings).into_router()?)
}

/// Return the current Unix time in seconds.
///
/// The helper reads the system clock for request signatures.
fn now_seconds() -> u64 {
    // Read the system clock in whole seconds.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Build a request with a fresh valid signature.
///
/// The helper signs the request at the current time.
///
/// # Errors
///
/// Return an error if the secret or a header is not valid.
fn signed_request(
    secret: &str,
    method: &str,
    path: &str,
    body: &str,
) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    // Use the current time for the signature.
    let context = RequestContext::new(method, path, body.as_bytes());

    signed_request_at(secret, now_seconds(), context)
}

/// Build a request with a signature for a fixed timestamp.
///
/// The helper signs the exact fields and adds both headers.
///
/// # Errors
///
/// Return an error if the secret or a header is not valid.
fn signed_request_at(
    secret: &str,
    timestamp: u64,
    context: RequestContext<'_>,
) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    // Sign the exact parts with the fixed timestamp.
    let secret = HmacSecret::from_bytes(secret.as_bytes())?;
    let signature = RequestSigner::with_secret(&secret)
        .method(context.method)
        .path(context.path)
        .timestamp(RequestTimestamp::from_unix_seconds(timestamp))
        .body(context.body)
        .sign()?;

    // Build the request with JSON content and the two auth headers.
    Ok(Request::builder()
        .method(context.method)
        .uri(context.path)
        .header(CONTENT_TYPE, "application/json")
        .header(TIMESTAMP_HEADER.clone(), timestamp.to_string())
        .header(SIGNATURE_HEADER.clone(), signature.as_str())
        .body(Body::from(context.body.to_vec()))?)
}

/// Build a request without signature headers.
///
/// The helper builds a JSON request with no signature headers.
///
/// # Errors
///
/// Return an error if the request builder rejects the input.
fn plain_request(
    method: &str,
    path: &str,
    body: &str,
) -> Result<Request<Body>, Box<dyn std::error::Error>> {
    // Build a JSON request without auth headers.
    Ok(Request::builder()
        .method(method)
        .uri(path)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))?)
}

/// Send one request to the router and decode the response.
///
/// The helper runs the router directly with `oneshot`.
///
/// # Errors
///
/// Return an error if the request or the JSON body fails.
async fn send(
    router: Router,
    request: Request<Body>,
) -> Result<TestResponse, Box<dyn std::error::Error>> {
    // Run the router without a socket.
    let response = router.oneshot(request).await?;
    let status = response.status();
    let headers = response.headers().clone();

    // Collect the body and parse JSON when it is not empty.
    let bytes = response.into_body().collect().await?.to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };

    Ok(TestResponse {
        status,
        headers,
        body,
    })
}

/// Build a JSON hash request body.
///
/// The helper serialises one password into a JSON object.
fn hash_body(password: &str) -> String {
    // Serialise the password into the request shape.
    json!({"password": password}).to_string()
}

/// Extract the stable error code from a response body.
///
/// The helper reads `error.code` from the JSON body.
fn error_code(response: &TestResponse) -> Option<&str> {
    // Walk into the nested error object.
    response
        .body
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
}

/// Return the response content type text.
///
/// The helper reads the content type as text.
fn content_type(response: &TestResponse) -> Option<&str> {
    // Read the header text when it is valid.
    response
        .headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
}

/// Hash one password with a signed request and return the PHC string.
///
/// The helper sends a signed hash request and returns the text.
///
/// # Errors
///
/// Return an error if the request fails or the body has no hash.
async fn hash_password(
    router: &Router,
    password: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    // Send a signed request and check for a 200 status.
    let request =
        signed_request(TEST_SECRET, "POST", "/v1/hash", &hash_body(password))?;
    let response = send(router.clone(), request).await?;

    assert_eq!(response.status, StatusCode::OK);

    let phc = response
        .body
        .get("hash")
        .and_then(Value::as_str)
        .ok_or("the hash response has no hash")?
        .to_owned();

    Ok(phc)
}

/// Check that /healthz returns ok without authentication.
///
/// The test sends a plain GET request without headers.
#[tokio::test]
async fn health_needs_no_auth() -> TestResult {
    // Call health with no signature headers at all.
    let request = plain_request("GET", "/healthz", "")?;
    let response = send(test_router(&[])?, request).await?;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.body.get("status").and_then(Value::as_str),
        Some("ok")
    );
    assert_eq!(content_type(&response), Some("application/json"));

    Ok(())
}

/// Check that hashing and verification work through HTTP.
///
/// The test hashes a password, then verifies it through the API.
#[tokio::test]
async fn hash_and_verify_round_trip() -> TestResult {
    // Hash a password through the API.
    let router = test_router(&[])?;
    let password = "correct horse battery staple";
    let phc = hash_password(&router, password).await?;

    assert!(phc.starts_with("$argon2id$"));

    // Verify the same password against the returned PHC string.
    let body = json!({"password": password, "hash": phc}).to_string();
    let request = signed_request(TEST_SECRET, "POST", "/v1/verify", &body)?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.body.get("valid").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        response.body.get("needs_rehash").and_then(Value::as_bool),
        Some(false)
    );

    Ok(())
}

/// Check that a wrong password returns 200 with valid false.
///
/// The test verifies a different password against the stored hash.
#[tokio::test]
async fn wrong_password_returns_valid_false() -> TestResult {
    // Hash one password, then verify a different one.
    let router = test_router(&[])?;
    let phc = hash_password(&router, "the right password").await?;
    let body =
        json!({"password": "the wrong password", "hash": phc}).to_string();
    let request = signed_request(TEST_SECRET, "POST", "/v1/verify", &body)?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.body.get("valid").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        response.body.get("needs_rehash").and_then(Value::as_bool),
        Some(false)
    );

    Ok(())
}

/// Check that a null hash uses the unknown-account path.
///
/// The test sends a null hash and checks both false flags.
#[tokio::test]
async fn null_hash_uses_unknown_account() -> TestResult {
    // Verify a password against a null hash.
    let router = test_router(&[])?;
    let body = json!({"password": "unknown", "hash": null}).to_string();
    let request = signed_request(TEST_SECRET, "POST", "/v1/verify", &body)?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.body.get("valid").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        response.body.get("needs_rehash").and_then(Value::as_bool),
        Some(false)
    );

    Ok(())
}

/// Check that every authentication failure returns the same 401.
///
/// The test sends no headers and a request from another secret.
#[tokio::test]
async fn auth_failures_return_generic_401() -> TestResult {
    // Try missing headers and a wrong secret.
    let router = test_router(&[])?;
    let missing = plain_request("POST", "/v1/verify", "{")?;
    let missing_response = send(router.clone(), missing).await?;

    let wrong_body = r#"{"password":"x","hash":null}"#;
    let wrong_context =
        RequestContext::new("POST", "/v1/verify", wrong_body.as_bytes());
    let wrong =
        signed_request_at(PREVIOUS_SECRET, now_seconds(), wrong_context)?;
    let wrong_response = send(router, wrong).await?;

    // Both failures must return the same response body.
    assert_eq!(missing_response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&missing_response), Some("unauthorized"));
    assert_eq!(wrong_response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_response.body, missing_response.body);
    assert_eq!(
        missing_response
            .body
            .get("error")
            .and_then(|e| e.get("message")),
        Some(&Value::String("Authentication failed.".to_owned()))
    );

    Ok(())
}

/// Check that an old timestamp returns 401 before JSON parsing.
///
/// The test signs a request two minutes in the past.
#[tokio::test]
async fn old_timestamp_returns_401() -> TestResult {
    // Sign a request with a timestamp two minutes in the past.
    let router = test_router(&[])?;
    let old = now_seconds().saturating_sub(120);
    let context = RequestContext::new("POST", "/v1/verify", b"{");
    let request = signed_request_at(TEST_SECRET, old, context)?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&response), Some("unauthorized"));

    Ok(())
}

/// Check that a body above 8 KiB returns 413.
///
/// The test sends a signed body larger than 8 KiB.
#[tokio::test]
async fn oversized_body_returns_413() -> TestResult {
    // Build a validly signed body larger than the 8 KiB limit.
    let router = test_router(&[])?;
    let long_password = "a".repeat(8 * 1024);
    let body = hash_body(&long_password);
    let request = signed_request(TEST_SECRET, "POST", "/v1/hash", &body)?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(error_code(&response), Some("payload_too_large"));

    Ok(())
}

/// Check that bad JSON and unknown fields return 422.
///
/// The test sends broken JSON and an extra object field.
#[tokio::test]
async fn invalid_json_and_unknown_fields_return_422() -> TestResult {
    // Send broken JSON to the verify route.
    let router = test_router(&[])?;
    let broken = signed_request(TEST_SECRET, "POST", "/v1/verify", "{")?;
    let broken_response = send(router.clone(), broken).await?;

    // Send a valid object with an unknown field.
    let body =
        json!({"password": "x", "hash": null, "extra": true}).to_string();
    let unknown = signed_request(TEST_SECRET, "POST", "/v1/verify", &body)?;
    let unknown_response = send(router, unknown).await?;

    assert_eq!(broken_response.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&broken_response), Some("invalid_request"));
    assert_eq!(unknown_response.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&unknown_response), Some("invalid_request"));

    Ok(())
}

/// Check that an empty password returns 422.
///
/// The test sends an empty password string to the hash route.
#[tokio::test]
async fn empty_password_returns_422() -> TestResult {
    // Send a whitespace-free empty string as the password.
    let router = test_router(&[])?;
    let request =
        signed_request(TEST_SECRET, "POST", "/v1/hash", &hash_body(""))?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&response), Some("invalid_request"));

    Ok(())
}

/// Check that a password above the configured limit returns 422.
///
/// The test lowers the limit and sends one byte too many.
#[tokio::test]
async fn oversized_password_returns_422() -> TestResult {
    // Lower the password limit to eight bytes.
    let router = test_router(&[("ARGONAUT_MAX_PASSWORD_BYTES", "8")])?;
    let request = signed_request(
        TEST_SECRET,
        "POST",
        "/v1/hash",
        &hash_body("123456789"),
    )?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&response), Some("invalid_request"));

    Ok(())
}

/// Check that a malformed or non-Argon2id hash returns 422.
///
/// The test sends malformed text and an argon2i PHC string.
#[tokio::test]
async fn invalid_hash_returns_422() -> TestResult {
    // Test malformed text and an argon2i PHC string.
    let router = test_router(&[])?;

    for hash in ["not-a-phc", ARGON2I_PHC] {
        let body = json!({"password": "x", "hash": hash}).to_string();
        let request = signed_request(TEST_SECRET, "POST", "/v1/verify", &body)?;
        let response = send(router.clone(), request).await?;

        assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error_code(&response), Some("invalid_hash"));
    }

    Ok(())
}

/// Check that a wrong content type returns 422.
///
/// The test changes the content type after it signs the body.
#[tokio::test]
async fn wrong_content_type_returns_422() -> TestResult {
    // Sign the request, then change only the content type header.
    let router = test_router(&[])?;
    let body = json!({"password": "x", "hash": null}).to_string();
    let mut request = signed_request(TEST_SECRET, "POST", "/v1/verify", &body)?;
    request
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&response), Some("invalid_request"));

    Ok(())
}

/// Check that a wrong HTTP method returns 405.
///
/// The test calls the hash route with the GET method.
#[tokio::test]
async fn wrong_method_returns_405() -> TestResult {
    // Call the hash route with GET.
    let router = test_router(&[])?;
    let request = plain_request("GET", "/v1/hash", "")?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);

    Ok(())
}

/// Check that a full queue returns 503 with Retry-After.
///
/// The test sends two requests with one slot and a short wait.
#[tokio::test]
async fn full_queue_returns_503_with_retry_after() -> TestResult {
    // Limit the service to one slot and a 1 ms queue wait.
    let router = test_router(&[
        ("ARGONAUT_MAX_CONCURRENT_HASHES", "1"),
        ("ARGONAUT_QUEUE_TIMEOUT_MS", "1"),
    ])?;
    let body = hash_body("queue pressure");
    let first = signed_request(TEST_SECRET, "POST", "/v1/hash", &body)?;
    let second = signed_request(TEST_SECRET, "POST", "/v1/hash", &body)?;

    // Run both requests together. One slot takes one request.
    let (first, second) = tokio::join!(
        send(router.clone(), first),
        send(router.clone(), second),
    );
    let first = first?;
    let second = second?;
    let mut statuses = [first.status, second.status];
    statuses.sort();

    assert_eq!(statuses, [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE]);

    // The rejected request must carry the retry hint.
    let overloaded = if first.status == StatusCode::SERVICE_UNAVAILABLE {
        &first
    } else {
        &second
    };

    assert_eq!(error_code(overloaded), Some("overloaded"));
    assert_eq!(
        overloaded
            .headers
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );

    Ok(())
}

/// Check that the server accepts the previous secret during rotation.
///
/// The test configures both secrets and signs with the old one.
#[tokio::test]
async fn previous_secret_is_accepted_by_server() -> TestResult {
    // Configure both secrets, then sign with the previous one.
    let router =
        test_router(&[("ARGONAUT_HMAC_SECRET_PREVIOUS", PREVIOUS_SECRET)])?;
    let body = json!({"password": "rotated", "hash": null}).to_string();
    let request = signed_request(PREVIOUS_SECRET, "POST", "/v1/verify", &body)?;
    let response = send(router, request).await?;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.body.get("valid").and_then(Value::as_bool),
        Some(false)
    );

    Ok(())
}

/// Check that the server echoes or generates the request id.
///
/// The test checks a supplied id and a generated id.
#[tokio::test]
async fn request_id_is_echoed_or_generated() -> TestResult {
    // Send a health request with a safe incoming request id.
    let router = test_router(&[])?;
    let mut echoed = plain_request("GET", "/healthz", "")?;
    echoed.headers_mut().insert(
        HeaderName::from_static("x-request-id"),
        HeaderValue::from_static("support-case-42"),
    );
    let echoed = send(router.clone(), echoed).await?;

    assert_eq!(
        echoed
            .headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("support-case-42")
    );

    // A request without an id gets a generated one.
    let plain = plain_request("GET", "/healthz", "")?;
    let generated = send(router, plain).await?;
    let generated_id = generated
        .headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .ok_or("missing generated request id")?;

    assert!(generated_id.starts_with("argonaut-"));

    Ok(())
}
