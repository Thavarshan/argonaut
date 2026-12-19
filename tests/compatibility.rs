//! Compatibility tests for hashes from the Python service.
//!
//! The fixture holds a throwaway plaintext and a PHC string from
//! argon2-cffi. Existing users must keep working after the migration.

use argonaut::hashing::{PasswordHasher, PlainPassword, StoredHash};
use serde::Deserialize;

/// The result type for these tests.
///
/// A failed assertion or a hash error stops the test.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// One compatibility fixture with a plaintext and its PHC string.
///
/// The fixture file carries one old hash.
#[derive(Debug, Deserialize)]
struct CompatibilityFixture {
    /// The throwaway plaintext for the hash.
    ///
    /// The test builds a password from this text.
    plaintext: String,

    /// The Argon2id PHC string from the Python service.
    ///
    /// The test parses this text as a stored hash.
    phc: String,
}

/// Check that the service verifies the argon2-cffi hash.
///
/// The test checks the stored hash with the target parameters.
#[test]
fn python_argon2id_hash_verifies_with_target_parameters() -> TestResult {
    // Load and parse the fixture from the shared tests directory.
    let fixture: CompatibilityFixture =
        serde_json::from_str(include_str!("fixtures/compatibility.json"))?;
    let stored = StoredHash::parse(&fixture.phc)?;

    // The stored parameters match the production target, so the hash
    // does not need a new hash after a valid check.
    assert_eq!(stored.memory_kib(), 19_456);
    assert_eq!(stored.iterations(), 2);
    assert_eq!(stored.parallelism(), 1);
    assert_eq!(stored.version_number(), 19);

    let hasher = PasswordHasher::builder().build()?;
    let password = PlainPassword::new(&fixture.plaintext);
    let outcome = hasher.check(&password).against(&stored)?;

    assert!(outcome.is_valid());
    assert!(!outcome.needs_rehash());

    // A different password must not match the same fixture hash.
    let wrong = PlainPassword::new("not the fixture password");
    let wrong_outcome = hasher.check(&wrong).against(&stored)?;

    assert!(wrong_outcome.is_invalid());

    Ok(())
}
