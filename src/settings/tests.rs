//! Unit tests for settings loading and validation.
//!
//! Each test builds a map directly, so it does not change the process
//! environment.

use std::collections::BTreeMap;

use super::{DEFAULT_MEMORY_KIB, DEFAULT_PORT, Settings, SettingsError};
use crate::signing::HmacSecret;

/// The result type for these tests.
///
/// A failed assertion or a settings error stops the test.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The valid secret text for tests.
///
/// The text is 32 ASCII bytes and meets the minimum.
const VALID_SECRET: &str = "0123456789abcdef0123456789abcdef";

/// Build a map with a valid secret and no other variables.
///
/// The helper makes a fresh map for each test case.
fn base_map() -> BTreeMap<String, String> {
    // Create an empty map and add the valid secret.
    let mut map = BTreeMap::new();
    map.insert("ARGONAUT_HMAC_SECRET".to_owned(), VALID_SECRET.to_owned());

    map
}

/// Load settings with the given extra variables.
///
/// The helper starts from the valid test map.
///
/// # Errors
///
/// Return an error if the settings map is not valid.
fn load(extra: &[(&str, &str)]) -> Result<Settings, SettingsError> {
    // Start from the valid secret and add each override.
    let mut map = base_map();

    for (name, value) in extra {
        map.insert((*name).to_owned(), (*value).to_owned());
    }

    Settings::from_map(&map)
}

/// Check that a valid map loads with the documented defaults.
///
/// The test checks each documented default value.
#[test]
fn valid_map_uses_defaults() -> TestResult {
    // Load only the required secret.
    let settings = Settings::from_map(&base_map())?;

    assert_eq!(settings.port(), DEFAULT_PORT);
    assert_eq!(settings.memory_kib(), DEFAULT_MEMORY_KIB);
    assert_eq!(settings.iterations(), 2);
    assert_eq!(settings.parallelism(), 1);
    assert_eq!(settings.max_concurrent_hashes(), 4);
    assert_eq!(settings.queue_timeout().as_millis(), 2_000);
    assert_eq!(settings.max_password_bytes(), 1_024);
    assert_eq!(settings.clock_skew_seconds(), 30);
    assert_eq!(settings.log_filter(), "info");
    assert!(settings.hmac_secret_previous().is_none());

    Ok(())
}

/// Check that all configured values are read.
///
/// The test sets every variable to a non-default value.
#[test]
fn configured_values_are_loaded() -> TestResult {
    // Load every setting with a non-default value.
    let previous = "fedcba9876543210fedcba9876543210";
    let settings = load(&[
        ("PORT", "9000"),
        ("ARGONAUT_HMAC_SECRET_PREVIOUS", previous),
        ("ARGONAUT_MEMORY_KIB", "32768"),
        ("ARGONAUT_ITERATIONS", "3"),
        ("ARGONAUT_PARALLELISM", "2"),
        ("ARGONAUT_MAX_CONCURRENT_HASHES", "8"),
        ("ARGONAUT_QUEUE_TIMEOUT_MS", "5000"),
        ("ARGONAUT_MAX_PASSWORD_BYTES", "512"),
        ("ARGONAUT_CLOCK_SKEW_SECONDS", "45"),
        ("ARGONAUT_LOG", "debug"),
    ])?;

    // Check each loaded value against the override.
    assert_eq!(settings.port(), 9_000);
    assert_eq!(settings.memory_kib(), 32_768);
    assert_eq!(settings.iterations(), 3);
    assert_eq!(settings.parallelism(), 2);
    assert_eq!(settings.max_concurrent_hashes(), 8);
    assert_eq!(settings.queue_timeout().as_millis(), 5_000);
    assert_eq!(settings.max_password_bytes(), 512);
    assert_eq!(settings.clock_skew_seconds(), 45);
    assert_eq!(settings.log_filter(), "debug");
    assert_eq!(
        settings.hmac_secret_previous().map(HmacSecret::len),
        Some(32)
    );

    Ok(())
}

/// Check that the loader rejects a missing or short secret.
///
/// The test covers a missing, short and previous secret.
#[test]
fn missing_or_short_secret_is_rejected() -> TestResult {
    // A missing required secret fails with its variable name.
    let empty = BTreeMap::new();
    let missing = Settings::from_map(&empty)
        .err()
        .ok_or("expected a missing-secret error")?;

    assert!(matches!(
        missing,
        SettingsError::MissingVariable {
            name: "ARGONAUT_HMAC_SECRET"
        }
    ));

    // A 31-byte secret is below the minimum.
    let short = "a".repeat(31);
    let result = load(&[("ARGONAUT_HMAC_SECRET", &short)])
        .err()
        .ok_or("expected a short-secret error")?;

    assert!(matches!(
        result,
        SettingsError::ShortSecret {
            name: "ARGONAUT_HMAC_SECRET",
            minimum: 32
        }
    ));

    // A short previous secret is also fatal.
    let bad_previous = load(&[("ARGONAUT_HMAC_SECRET_PREVIOUS", &short)])
        .err()
        .ok_or("expected a short-secret error")?;

    assert!(matches!(
        bad_previous,
        SettingsError::ShortSecret {
            name: "ARGONAUT_HMAC_SECRET_PREVIOUS",
            minimum: 32
        }
    ));

    Ok(())
}

/// Check that the loader rejects weak or oversized hash parameters.
///
/// The test covers both bounds of each hash setting.
#[test]
fn weak_hash_parameters_are_rejected() -> TestResult {
    // Test each parameter below the minimum and above the cap.
    let cases = [
        ("ARGONAUT_MEMORY_KIB", "19455"),
        ("ARGONAUT_MEMORY_KIB", "262145"),
        ("ARGONAUT_ITERATIONS", "1"),
        ("ARGONAUT_ITERATIONS", "11"),
        ("ARGONAUT_PARALLELISM", "0"),
        ("ARGONAUT_PARALLELISM", "9"),
    ];

    for (name, value) in cases {
        let error = load(&[(name, value)])
            .err()
            .ok_or("expected a range error")?;

        assert!(matches!(error, SettingsError::ParameterOutOfRange { .. }));
    }

    Ok(())
}

/// Check that the loader enforces the parameter limits.
///
/// The test accepts edge values and rejects the next ones.
#[test]
fn parameter_limits_are_enforced() -> TestResult {
    // Check the edge values and the other bounded settings.
    let settings = load(&[
        ("ARGONAUT_MEMORY_KIB", "262144"),
        ("ARGONAUT_ITERATIONS", "10"),
        ("ARGONAUT_PARALLELISM", "8"),
        ("ARGONAUT_MAX_CONCURRENT_HASHES", "64"),
        ("ARGONAUT_QUEUE_TIMEOUT_MS", "60000"),
        ("ARGONAUT_MAX_PASSWORD_BYTES", "8192"),
        ("ARGONAUT_CLOCK_SKEW_SECONDS", "300"),
    ])?;

    assert_eq!(settings.memory_kib(), 262_144);
    assert_eq!(settings.parallelism(), 8);

    // Check values one above each limit.
    let bad_cases = [
        ("ARGONAUT_MAX_CONCURRENT_HASHES", "0"),
        ("ARGONAUT_MAX_CONCURRENT_HASHES", "65"),
        ("ARGONAUT_QUEUE_TIMEOUT_MS", "0"),
        ("ARGONAUT_QUEUE_TIMEOUT_MS", "60001"),
        ("ARGONAUT_MAX_PASSWORD_BYTES", "0"),
        ("ARGONAUT_MAX_PASSWORD_BYTES", "8193"),
        ("ARGONAUT_CLOCK_SKEW_SECONDS", "301"),
    ];

    for (name, value) in bad_cases {
        let result = load(&[(name, value)]);

        assert!(matches!(
            result,
            Err(SettingsError::ParameterOutOfRange { .. })
        ));
    }

    Ok(())
}

/// Check that the loader rejects bad numbers and bad text.
///
/// The test covers bad numbers, a bad port and a blank filter.
#[test]
fn invalid_numbers_and_text_are_rejected() -> TestResult {
    // Test unparseable numbers and invalid text values.
    let number_cases = [
        ("PORT", "http"),
        ("PORT", "70000"),
        ("ARGONAUT_MEMORY_KIB", "lots"),
        ("ARGONAUT_ITERATIONS", ""),
        ("ARGONAUT_QUEUE_TIMEOUT_MS", "-1"),
    ];

    for (name, value) in number_cases {
        let error = load(&[(name, value)])
            .err()
            .ok_or("expected a number error")?;

        assert!(matches!(error, SettingsError::InvalidNumber { .. }));
    }

    // Check that blank log text fails as invalid text.
    let text_result = load(&[("ARGONAUT_LOG", "   ")]);
    let text_error = text_result.err().ok_or("expected a text error")?;

    assert!(matches!(
        text_error,
        SettingsError::InvalidText {
            name: "ARGONAUT_LOG"
        }
    ));

    Ok(())
}

/// Check that the loader treats an empty previous secret as absent.
///
/// The test sets the rotation variable to an empty string.
#[test]
fn empty_previous_secret_is_absent() -> TestResult {
    // An empty rotation variable does not enable a previous secret.
    let settings = load(&[("ARGONAUT_HMAC_SECRET_PREVIOUS", "")])?;

    assert!(settings.hmac_secret_previous().is_none());

    Ok(())
}

/// Check that Debug output of settings hides both secrets.
///
/// The test formats settings with one previous secret.
#[test]
fn settings_debug_output_is_redacted() -> TestResult {
    // Load settings with distinct secret text.
    let previous = "previous-secret-0123456789abcdefghij";
    let settings = load(&[("ARGONAUT_HMAC_SECRET_PREVIOUS", previous)])?;
    let debug = format!("{settings:?}");

    assert!(!debug.contains(VALID_SECRET));
    assert!(!debug.contains(previous));
    assert!(debug.contains("REDACTED"));

    Ok(())
}
