//! Unit tests for Argon2id hashing and verification.
//!
//! Most tests use cheap parameters. One test uses the production
//! defaults, so the real cost path is also covered.

use super::{
    DUMMY_PASSWORD, HashError, OUTPUT_LENGTH, PasswordHasher, PlainPassword,
    StoredHash, VerificationOutcome,
};

/// The result type for these tests.
///
/// A failed assertion or a hash error stops the test.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The salt text used in hand-written PHC strings.
///
/// The text is valid base64 salt without padding.
const TEST_SALT: &str = "c29tZXNhbHRzb21lc2FsdA";

/// The output text used in hand-written PHC strings.
///
/// The text is 43 base64 characters for 32 zero bytes.
const TEST_OUTPUT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Build a hasher with cheap parameters for unit tests.
///
/// The parameters are safe for tests only.
///
/// # Errors
///
/// Return an error if the cheap parameters cannot make a hasher.
fn cheap_hasher() -> Result<PasswordHasher, Box<dyn std::error::Error>> {
    // Build the cheap hasher used by most tests.
    Ok(PasswordHasher::with_test_parameters(64, 1, 1)?)
}

/// Check that hashing and checking a password round trips.
///
/// The check uses the cheap test hasher.
#[test]
fn hashing_round_trip_succeeds() -> TestResult {
    // Hash a password with the cheap hasher.
    let hasher = cheap_hasher()?;
    let password = PlainPassword::new("correct horse battery staple");
    let stored = hasher.hash(&password)?;

    // The correct password is valid and needs no new hash.
    let outcome = hasher.check(&password).against(&stored)?;

    assert!(outcome.is_valid());
    assert!(!outcome.is_invalid());
    assert!(!outcome.needs_rehash());

    Ok(())
}

/// Check that a new hash uses the Argon2id PHC format.
///
/// The check inspects every field of the stored hash.
#[test]
fn new_hash_has_argon2id_phc_format() -> TestResult {
    // Hash one password with known cheap parameters.
    let hasher = cheap_hasher()?;
    let password = PlainPassword::new("format check");
    let stored = hasher.hash(&password)?;

    // The prefix names Argon2id, version 19 and the cost parameters.
    let prefix = "$argon2id$v=19$m=64,t=1,p=1$";

    assert!(stored.as_str().starts_with(prefix));
    assert_eq!(stored.as_str().split('$').count(), 6);
    assert_eq!(stored.memory_kib(), 64);
    assert_eq!(stored.iterations(), 1);
    assert_eq!(stored.parallelism(), 1);
    assert_eq!(stored.version_number(), 19);
    assert_eq!(stored.output_length(), OUTPUT_LENGTH);
    assert_eq!(hasher.output_length(), OUTPUT_LENGTH);

    Ok(())
}

/// Check that the default builder targets the production parameters.
///
/// The test runs one real hash with the default cost.
#[test]
fn default_target_uses_production_parameters() -> TestResult {
    // Build the hasher with the production defaults.
    let hasher = PasswordHasher::builder().build()?;

    // The target values match the documented defaults.
    assert_eq!(hasher.memory_kib(), 19_456);
    assert_eq!(hasher.iterations(), 2);
    assert_eq!(hasher.parallelism(), 1);
    assert_eq!(hasher.output_length(), 32);

    // One real hash and check proves the production cost path.
    let password = PlainPassword::new("production default check");
    let stored = hasher.hash(&password)?;
    let outcome = hasher.check(&password).against(&stored)?;

    assert!(outcome.is_valid());
    assert!(!outcome.needs_rehash());

    Ok(())
}

/// Check that a wrong password returns Invalid and no error.
///
/// The test compares two different plaintext values.
#[test]
fn wrong_password_returns_invalid() -> TestResult {
    // Hash one password, then check a different one.
    let hasher = cheap_hasher()?;
    let password = PlainPassword::new("the right password");
    let stored = hasher.hash(&password)?;

    let other = PlainPassword::new("the wrong password");
    let outcome = hasher.check(&other).against(&stored)?;

    assert_eq!(outcome, VerificationOutcome::Invalid);
    assert!(outcome.is_invalid());
    assert!(!outcome.is_valid());
    assert!(!outcome.needs_rehash());

    Ok(())
}

/// Check that the parser rejects malformed stored hash text.
///
/// The test passes text and an empty string to the parser.
#[test]
fn malformed_hash_is_rejected() -> TestResult {
    // Text that is not a PHC string fails with the format error.
    let bad = StoredHash::parse("not-a-phc")
        .err()
        .ok_or("expected a format error")?;
    assert_eq!(bad, HashError::InvalidHashFormat);

    let empty = StoredHash::parse("")
        .err()
        .ok_or("expected a format error")?;
    assert_eq!(empty, HashError::InvalidHashFormat);

    Ok(())
}

/// Check that the parser rejects a non-Argon2id PHC string.
///
/// The test uses an argon2i PHC string with valid fields.
#[test]
fn non_argon2id_hash_is_rejected() -> TestResult {
    // Build a well-formed PHC string with the argon2i algorithm.
    let text = format!("$argon2i$v=19$m=64,t=1,p=1${TEST_SALT}${TEST_OUTPUT}");

    // The parser rejects Argon2i as a stored password hash.
    let error = StoredHash::parse(&text)
        .err()
        .ok_or("expected an algorithm error")?;
    assert_eq!(error, HashError::UnsupportedAlgorithm);

    Ok(())
}

/// Check that the parser rejects a stored hash above the safety cap.
///
/// The test tries each capped cost above its limit.
#[test]
fn over_cap_hash_is_rejected() -> TestResult {
    // Test each capped parameter above its limit.
    let cases = [
        format!("$argon2id$v=19$m=262145,t=2,p=1${TEST_SALT}${TEST_OUTPUT}"),
        format!("$argon2id$v=19$m=19456,t=11,p=1${TEST_SALT}${TEST_OUTPUT}"),
        format!("$argon2id$v=19$m=19456,t=2,p=9${TEST_SALT}${TEST_OUTPUT}"),
    ];

    for text in &cases {
        let error = StoredHash::parse(text)
            .err()
            .ok_or("expected an unsafe-parameter error")?;

        assert_eq!(error, HashError::UnsafeParameters);
    }

    Ok(())
}

/// Check that the builder refuses weak target parameters.
///
/// The test tries weak and oversized target values.
#[test]
fn weak_builder_parameters_are_refused() -> TestResult {
    // Test each weak or oversized target parameter set.
    let cases = [
        (19_455, 2, 1),
        (19_456, 1, 1),
        (19_456, 2, 0),
        (262_145, 2, 1),
        (19_456, 11, 1),
        (19_456, 2, 9),
    ];

    for (memory_kib, iterations, parallelism) in cases {
        let result = PasswordHasher::builder()
            .memory_kib(memory_kib)
            .iterations(iterations)
            .parallelism(parallelism)
            .build();

        let error =
            result.err().ok_or("expected an invalid-parameter error")?;

        assert_eq!(error, HashError::InvalidParameters);
    }

    Ok(())
}

/// Check that a valid hash with old parameters needs a new hash.
///
/// The test checks a cheap hash with a stronger target.
#[test]
fn old_parameters_need_rehash() -> TestResult {
    // Create a hash with an old, cheaper parameter set.
    let old_hasher = PasswordHasher::with_test_parameters(32, 1, 1)?;
    let password = PlainPassword::new("old hash password");
    let stored = old_hasher.hash(&password)?;

    // Check it with a stronger target parameter set.
    let target = PasswordHasher::with_test_parameters(64, 1, 1)?;
    let outcome = target.check(&password).against(&stored)?;

    assert!(outcome.is_valid());
    assert!(outcome.needs_rehash());

    Ok(())
}

/// Check that a hash with the target parameters needs no new hash.
///
/// The test uses the same hasher for the hash and the check.
#[test]
fn matching_parameters_need_no_rehash() -> TestResult {
    // Create and check a hash with the same parameter set.
    let hasher = cheap_hasher()?;
    let password = PlainPassword::new("same parameters");
    let stored = hasher.hash(&password)?;
    let outcome = hasher.check(&password).against(&stored)?;

    assert!(outcome.is_valid());
    assert!(!outcome.needs_rehash());

    Ok(())
}

/// Check that an unknown-account check always returns Invalid.
///
/// The test checks the dummy plaintext and another value.
#[test]
fn unknown_account_check_returns_invalid() -> TestResult {
    // Check the dummy plaintext to prove the service forces Invalid.
    let hasher = cheap_hasher()?;
    let dummy = PlainPassword::new(DUMMY_PASSWORD);
    let dummy_outcome = hasher.check(&dummy).against_unknown_account()?;

    assert!(dummy_outcome.is_invalid());

    // A normal password also returns Invalid.
    let other = PlainPassword::new("no such account");
    let other_outcome = hasher.check(&other).against_unknown_account()?;

    assert_eq!(other_outcome, VerificationOutcome::Invalid);

    Ok(())
}

/// Check that Debug output never shows a password or a hash.
///
/// The test formats the password, the hash and the hasher.
#[test]
fn debug_output_is_redacted() -> TestResult {
    // Create sensitive values with distinct sentinel text.
    let secret_text = "debug-secret-password-value";
    let password = PlainPassword::new(secret_text);
    let debug_password = format!("{password:?}");

    assert!(!debug_password.contains(secret_text));
    assert!(debug_password.contains("REDACTED"));

    // Stored hash debug output hides the complete PHC text.
    let hasher = cheap_hasher()?;
    let stored = hasher.hash(&password)?;
    let debug_hash = format!("{stored:?}");

    assert!(!debug_hash.contains("argon2id"));
    assert!(debug_hash.contains("REDACTED"));

    // The hasher debug output carries no hash value either.
    let debug_hasher = format!("{hasher:?}");

    assert!(!debug_hasher.contains("argon2id"));
    assert!(!debug_hasher.contains(secret_text));

    Ok(())
}
