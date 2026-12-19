//! Runtime settings loaded from environment variables.
//!
//! The service reads all settings once at startup. A bad value stops the
//! process before it can serve a request. Error messages never contain a
//! secret value.

use std::{collections::BTreeMap, time::Duration};

use thiserror::Error;

use crate::signing::{HmacSecret, MINIMUM_SECRET_BYTES, SigningError};

/// The default TCP port for the HTTP server.
///
/// Cloud Run sets `PORT` for the container.
pub const DEFAULT_PORT: u16 = 8080;

/// The default Argon2id memory cost in kibibytes.
///
/// The Argon2id defaults follow the OWASP baseline.
pub const DEFAULT_MEMORY_KIB: u32 = 19_456;

/// The default Argon2id iteration count.
///
/// The value gives two passes over the memory.
pub const DEFAULT_ITERATIONS: u32 = 2;

/// The default Argon2id parallelism.
///
/// The service uses one lane for each hash.
pub const DEFAULT_PARALLELISM: u32 = 1;

/// The default number of concurrent hash operations.
///
/// The limit fits four hashes in 256 MiB of memory.
pub const DEFAULT_MAX_CONCURRENT_HASHES: usize = 4;

/// The default wait limit for a free hash slot in milliseconds.
///
/// A request waits at most two seconds for a slot.
pub const DEFAULT_QUEUE_TIMEOUT_MS: u64 = 2_000;

/// The default largest accepted password in bytes.
///
/// A longer password returns the invalid-request error.
pub const DEFAULT_MAX_PASSWORD_BYTES: usize = 1_024;

/// The default accepted clock difference in seconds.
///
/// The verifier accepts a clock difference up to this value.
pub const DEFAULT_CLOCK_SKEW_SECONDS: u64 = 30;

/// The default tracing filter.
///
/// The filter enables info, warn and error logs.
pub const DEFAULT_LOG_FILTER: &str = "info";

/// The smallest safe Argon2id memory cost in kibibytes.
///
/// The builder refuses any value below this limit.
pub const MINIMUM_MEMORY_KIB: u32 = 19_456;

/// The largest accepted Argon2id memory cost in kibibytes.
///
/// The cap stops a stored hash from using too much memory.
pub const MAXIMUM_MEMORY_KIB: u32 = 262_144;

/// The smallest safe Argon2id iteration count.
///
/// The builder refuses any count below this limit.
pub const MINIMUM_ITERATIONS: u32 = 2;

/// The largest accepted Argon2id iteration count.
///
/// The cap stops a stored hash from using too much CPU.
pub const MAXIMUM_ITERATIONS: u32 = 10;

/// The smallest safe Argon2id parallelism.
///
/// The builder refuses any value below this limit.
pub const MINIMUM_PARALLELISM: u32 = 1;

/// The largest accepted Argon2id parallelism.
///
/// The cap stops a stored hash from using too many lanes.
pub const MAXIMUM_PARALLELISM: u32 = 8;

/// The largest accepted password size in bytes.
///
/// The value matches the 8 KiB request body limit.
pub const MAXIMUM_PASSWORD_BYTES: usize = 8_192;

/// The settings for one running service instance.
///
/// Build the value with `from_environment` in production. Use
/// `from_map` in tests and in embedded callers.
#[derive(Debug)]
pub struct Settings {
    /// The TCP port for the HTTP server.
    ///
    /// The value comes from `PORT` or the default.
    port: u16,

    /// The current HMAC secret.
    ///
    /// The verifier always accepts this secret.
    hmac_secret: HmacSecret,

    /// The optional previous HMAC secret for rotation.
    ///
    /// The verifier accepts this secret during a rotation.
    hmac_secret_previous: Option<HmacSecret>,

    /// The Argon2id memory cost in kibibytes.
    ///
    /// The value is part of the checked target parameters.
    memory_kib: u32,

    /// The Argon2id iteration count.
    ///
    /// The value is part of the checked target parameters.
    iterations: u32,

    /// The Argon2id parallelism.
    ///
    /// The value is part of the checked target parameters.
    parallelism: u32,

    /// The number of hash operations that can run at once.
    ///
    /// The server gives this count of permits to the semaphore.
    max_concurrent_hashes: usize,

    /// The longest wait for a free hash slot.
    ///
    /// The value comes from the millisecond setting.
    queue_timeout: Duration,

    /// The largest accepted password in bytes.
    ///
    /// The handler rejects a larger password before hashing.
    max_password_bytes: usize,

    /// The largest accepted clock difference in seconds.
    ///
    /// The value controls the accepted timestamp window.
    clock_skew_seconds: u64,

    /// The tracing filter text.
    ///
    /// The server parses this value at startup.
    log_filter: String,
}

impl Settings {
    /// Load the settings from the process environment.
    ///
    /// The function filters out non-Unicode values before it reads settings.
    ///
    /// # Errors
    ///
    /// Return an error if a required variable is missing or a value is
    /// not valid.
    pub fn from_environment() -> Result<Self, SettingsError> {
        // Copy the environment into a map with valid Unicode only.
        let mut variables: BTreeMap<String, String> = std::env::vars_os()
            .filter_map(|(name, value)| {
                let name = name.into_string().ok()?;
                let value = value.into_string().ok()?;

                Some((name, value))
            })
            .collect();

        // Read variables from the local dot-env file when present.
        load_dot_env(&mut variables);

        Self::from_map(&variables)
    }

    /// Load the settings from a name-to-value map.
    ///
    /// The function checks each value before it builds the settings.
    ///
    /// # Errors
    ///
    /// Return an error if a required entry is missing or a value is not
    /// valid.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use argonaut::settings::Settings;
    ///
    /// let mut values = BTreeMap::new();
    /// values.insert(
    ///     "ARGONAUT_HMAC_SECRET".to_owned(),
    ///     "0123456789abcdef0123456789abcdef".to_owned(),
    /// );
    ///
    /// let settings = Settings::from_map(&values)?;
    /// assert_eq!(settings.port(), 8080);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_map(
        variables: &BTreeMap<String, String>,
    ) -> Result<Self, SettingsError> {
        // Load the required secret first. A short secret is fatal.
        let hmac_secret = read_secret(variables, "ARGONAUT_HMAC_SECRET")?;

        // Load the optional previous secret for rotation.
        let hmac_secret_previous =
            read_optional_secret(variables, "ARGONAUT_HMAC_SECRET_PREVIOUS")?;

        // Load the port and the checked hash parameters.
        let port = read_number(variables, "PORT", DEFAULT_PORT)?;
        let hash = load_hash_parameters(variables)?;

        // Load the checked limits and the logging values.
        let limits = load_runtime_limits(variables)?;
        let window = load_window_and_log(variables)?;

        Ok(Self {
            port,
            hmac_secret,
            hmac_secret_previous,
            memory_kib: hash.memory_kib,
            iterations: hash.iterations,
            parallelism: hash.parallelism,
            max_concurrent_hashes: limits.max_concurrent_hashes,
            queue_timeout: limits.queue_timeout,
            max_password_bytes: limits.max_password_bytes,
            clock_skew_seconds: window.clock_skew_seconds,
            log_filter: window.log_filter,
        })
    }

    /// Return the TCP port.
    ///
    /// The server listens on all interfaces at this port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        // Read the port that the server binds.
        self.port
    }

    /// Return the current HMAC secret.
    ///
    /// Keep the value inside the service.
    #[must_use]
    pub const fn hmac_secret(&self) -> &HmacSecret {
        // Borrow the current secret for verification.
        &self.hmac_secret
    }

    /// Return the optional previous HMAC secret.
    ///
    /// The value is present only during a rotation.
    #[must_use]
    pub const fn hmac_secret_previous(&self) -> Option<&HmacSecret> {
        // Borrow the optional previous secret.
        self.hmac_secret_previous.as_ref()
    }

    /// Return the Argon2id memory cost in kibibytes.
    ///
    /// The hasher uses this value for new hashes.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        // Read the target memory cost.
        self.memory_kib
    }

    /// Return the Argon2id iteration count.
    ///
    /// The hasher uses this value for new hashes.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        // Read the target iteration count.
        self.iterations
    }

    /// Return the Argon2id parallelism.
    ///
    /// The hasher uses this value for new hashes.
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        // Read the target parallelism.
        self.parallelism
    }

    /// Return the number of concurrent hash operations.
    ///
    /// The server uses this value for its semaphore.
    #[must_use]
    pub const fn max_concurrent_hashes(&self) -> usize {
        // Read the semaphore permit count.
        self.max_concurrent_hashes
    }

    /// Return the longest wait for a free hash slot.
    ///
    /// A longer wait returns the overloaded error.
    #[must_use]
    pub const fn queue_timeout(&self) -> Duration {
        // Read the queue wait as a duration.
        self.queue_timeout
    }

    /// Return the largest accepted password in bytes.
    ///
    /// A larger password returns the invalid-request error.
    #[must_use]
    pub const fn max_password_bytes(&self) -> usize {
        // Read the largest accepted password size.
        self.max_password_bytes
    }

    /// Return the largest accepted clock difference in seconds.
    ///
    /// The verifier uses this value for the timestamp window.
    #[must_use]
    pub const fn clock_skew_seconds(&self) -> u64 {
        // Read the accepted clock difference.
        self.clock_skew_seconds
    }

    /// Return the tracing filter text.
    ///
    /// The binary uses this value at startup.
    #[must_use]
    pub fn log_filter(&self) -> &str {
        // Borrow the tracing filter text.
        &self.log_filter
    }
}

/// The error type for settings failures.
///
/// The messages name the variable, but never its value.
#[derive(Debug, Error)]
pub enum SettingsError {
    /// A required variable is missing.
    ///
    /// The secret variable and other required values use this error.
    #[error("the environment variable {name} is required")]
    MissingVariable {
        /// The name of the missing variable.
        ///
        /// The name is safe to print in a startup log.
        name: &'static str,
    },

    /// A numeric variable is not valid.
    ///
    /// A non-number or an out-of-range value causes this error.
    #[error("the environment variable {name} is not a valid number")]
    InvalidNumber {
        /// The name of the invalid variable.
        ///
        /// The name is safe to print in a startup log.
        name: &'static str,
    },

    /// A text variable is not valid.
    ///
    /// A blank filter or other bad text causes this error.
    #[error("the environment variable {name} is not valid")]
    InvalidText {
        /// The name of the invalid variable.
        ///
        /// The name is safe to print in a startup log.
        name: &'static str,
    },

    /// The HMAC secret is too short.
    ///
    /// A secret with fewer than 32 bytes causes this error.
    #[error(
        "the environment variable {name} must have at least {minimum} bytes"
    )]
    ShortSecret {
        /// The name of the short variable.
        ///
        /// The name never includes the secret value.
        name: &'static str,

        /// The minimum accepted length in bytes.
        ///
        /// The value is 32 bytes for an HMAC secret.
        minimum: usize,
    },

    /// An Argon2id parameter is outside the safe range.
    ///
    /// The error names the variable and both limits.
    #[error("the variable {name} must be from {minimum} to {maximum}")]
    ParameterOutOfRange {
        /// The name of the invalid variable.
        ///
        /// The name is safe to print in a startup log.
        name: &'static str,

        /// The smallest accepted value.
        ///
        /// The range check includes this bound.
        minimum: u64,

        /// The largest accepted value.
        ///
        /// The range check includes this bound.
        maximum: u64,
    },
}

/// The checked Argon2id target parameters.
///
/// The loader returns this value to the settings.
#[derive(Debug)]
struct HashParameters {
    /// The Argon2id memory cost in kibibytes.
    ///
    /// The value is part of the checked target parameters.
    memory_kib: u32,

    /// The Argon2id iteration count.
    ///
    /// The value is part of the checked target parameters.
    iterations: u32,

    /// The Argon2id parallelism.
    ///
    /// The value is part of the checked target parameters.
    parallelism: u32,
}

/// The checked concurrency and request limits.
///
/// The loader returns these values to the settings.
#[derive(Debug)]
struct RuntimeLimits {
    /// The number of concurrent hash operations.
    ///
    /// The value passed the one-to-64 range check.
    max_concurrent_hashes: usize,

    /// The longest wait for a free hash slot.
    ///
    /// The value comes from the millisecond setting.
    queue_timeout: Duration,

    /// The largest accepted password in bytes.
    ///
    /// The handler rejects a larger password before hashing.
    max_password_bytes: usize,
}

/// The checked clock window and log filter.
///
/// The loader returns these values to the settings.
#[derive(Debug)]
struct WindowAndLog {
    /// The largest accepted clock difference in seconds.
    ///
    /// The value controls the accepted timestamp window.
    clock_skew_seconds: u64,

    /// The tracing filter text.
    ///
    /// The server parses this value at startup.
    log_filter: String,
}

/// Load and check the Argon2id target parameters.
///
/// The function reads each target value with its default.
///
/// # Errors
///
/// Return an error if a value is not a number or is outside its range.
fn load_hash_parameters(
    variables: &BTreeMap<String, String>,
) -> Result<HashParameters, SettingsError> {
    // Read each parameter with its production default.
    let memory_kib =
        read_number(variables, "ARGONAUT_MEMORY_KIB", DEFAULT_MEMORY_KIB)?;
    let iterations =
        read_number(variables, "ARGONAUT_ITERATIONS", DEFAULT_ITERATIONS)?;
    let parallelism =
        read_number(variables, "ARGONAUT_PARALLELISM", DEFAULT_PARALLELISM)?;

    // Check the values before they can reach the hasher.
    check_memory(memory_kib)?;
    check_iterations(iterations)?;
    check_parallelism(parallelism)?;

    Ok(HashParameters {
        memory_kib,
        iterations,
        parallelism,
    })
}

/// Load and check the concurrency and request limits.
///
/// The function reads each limit with its default.
///
/// # Errors
///
/// Return an error if a value is not a number or is outside its range.
fn load_runtime_limits(
    variables: &BTreeMap<String, String>,
) -> Result<RuntimeLimits, SettingsError> {
    // Read the number of concurrent hashes.
    let max_concurrent_hashes = read_number(
        variables,
        "ARGONAUT_MAX_CONCURRENT_HASHES",
        DEFAULT_MAX_CONCURRENT_HASHES,
    )?;
    check_concurrency(max_concurrent_hashes)?;

    // Read the queue timeout in whole milliseconds.
    let queue_timeout_ms = read_number(
        variables,
        "ARGONAUT_QUEUE_TIMEOUT_MS",
        DEFAULT_QUEUE_TIMEOUT_MS,
    )?;
    check_queue_timeout(queue_timeout_ms)?;

    // Read the largest accepted password size.
    let max_password_bytes = read_number(
        variables,
        "ARGONAUT_MAX_PASSWORD_BYTES",
        DEFAULT_MAX_PASSWORD_BYTES,
    )?;
    check_password_limit(max_password_bytes)?;

    Ok(RuntimeLimits {
        max_concurrent_hashes,
        queue_timeout: Duration::from_millis(queue_timeout_ms),
        max_password_bytes,
    })
}

/// Load and check the clock window and the log filter.
///
/// The function reads the window and log settings with defaults.
///
/// # Errors
///
/// Return an error if a value is not a number or is not valid text.
fn load_window_and_log(
    variables: &BTreeMap<String, String>,
) -> Result<WindowAndLog, SettingsError> {
    // Read the accepted clock difference in seconds.
    let clock_skew_seconds = read_number(
        variables,
        "ARGONAUT_CLOCK_SKEW_SECONDS",
        DEFAULT_CLOCK_SKEW_SECONDS,
    )?;
    check_clock_skew(clock_skew_seconds)?;

    // Read the tracing filter and reject a blank value.
    let log_filter = read_text(variables, "ARGONAUT_LOG", DEFAULT_LOG_FILTER)?;
    check_log_filter(&log_filter)?;

    Ok(WindowAndLog {
        clock_skew_seconds,
        log_filter,
    })
}

/// Read a required secret from the map.
///
/// The function maps a signing error to a settings error.
///
/// # Errors
///
/// Return an error if the secret is missing or too short.
fn read_secret(
    variables: &BTreeMap<String, String>,
    name: &'static str,
) -> Result<HmacSecret, SettingsError> {
    // Read the required value, then parse the secret bytes.
    let value = variables
        .get(name)
        .ok_or(SettingsError::MissingVariable { name })?;

    HmacSecret::from_bytes(value.as_bytes()).map_err(|error| match error {
        SigningError::SecretTooShort { .. } => SettingsError::ShortSecret {
            name,
            minimum: MINIMUM_SECRET_BYTES,
        },

        SigningError::InvalidKey => SettingsError::InvalidText { name },
    })
}

/// Read an optional secret from the map.
///
/// The function treats an absent or empty value as none.
///
/// # Errors
///
/// Return an error if the secret is present and too short.
fn read_optional_secret(
    variables: &BTreeMap<String, String>,
    name: &'static str,
) -> Result<Option<HmacSecret>, SettingsError> {
    // Treat an absent value and an empty value in the same way.
    match variables.get(name) {
        Some(value) if !value.is_empty() => {
            read_secret(variables, name).map(Some)
        }

        _ => Ok(None),
    }
}

/// Read a number from the map, or return the default.
///
/// The function parses the text with the target type.
///
/// # Errors
///
/// Return an error if the value is present and not a number.
fn read_number<T>(
    variables: &BTreeMap<String, String>,
    name: &'static str,
    default: T,
) -> Result<T, SettingsError>
where
    T: std::str::FromStr,
{
    // Use the default when the variable is absent.
    let Some(value) = variables.get(name) else {
        return Ok(default);
    };

    value
        .parse::<T>()
        .map_err(|_| SettingsError::InvalidNumber { name })
}

/// Read text from the map, or return the default.
///
/// The function rejects blank text for the log filter.
///
/// # Errors
///
/// Return an error if the value is present and empty.
fn read_text(
    variables: &BTreeMap<String, String>,
    name: &'static str,
    default: &str,
) -> Result<String, SettingsError> {
    // Use the default when the variable is absent.
    let Some(value) = variables.get(name) else {
        return Ok(default.to_owned());
    };

    // An empty filter disables all logs.
    if value.trim().is_empty() {
        return Err(SettingsError::InvalidText { name });
    }

    Ok(value.clone())
}

/// Check the Argon2id memory cost.
///
/// The function passes the value and both limits to the range check.
///
/// # Errors
///
/// Return an error if the value is outside the safe range.
fn check_memory(value: u32) -> Result<(), SettingsError> {
    // Check the value against the memory limits.
    check_range(
        "ARGONAUT_MEMORY_KIB",
        u64::from(value),
        u64::from(MINIMUM_MEMORY_KIB),
        u64::from(MAXIMUM_MEMORY_KIB),
    )
}

/// Check the Argon2id iteration count.
///
/// The function passes the value and both limits to the range check.
///
/// # Errors
///
/// Return an error if the value is outside the safe range.
fn check_iterations(value: u32) -> Result<(), SettingsError> {
    // Check the value against the iteration limits.
    check_range(
        "ARGONAUT_ITERATIONS",
        u64::from(value),
        u64::from(MINIMUM_ITERATIONS),
        u64::from(MAXIMUM_ITERATIONS),
    )
}

/// Check the Argon2id parallelism.
///
/// The function passes the value and both limits to the range check.
///
/// # Errors
///
/// Return an error if the value is outside the safe range.
fn check_parallelism(value: u32) -> Result<(), SettingsError> {
    // Check the value against the parallelism limits.
    check_range(
        "ARGONAUT_PARALLELISM",
        u64::from(value),
        u64::from(MINIMUM_PARALLELISM),
        u64::from(MAXIMUM_PARALLELISM),
    )
}

/// Check the number of concurrent hash operations.
///
/// The function accepts one to 64 concurrent hashes.
///
/// # Errors
///
/// Return an error if the value is zero or above 64.
fn check_concurrency(value: usize) -> Result<(), SettingsError> {
    // Check the value against the concurrency limits.
    check_range(
        "ARGONAUT_MAX_CONCURRENT_HASHES",
        u64::try_from(value).unwrap_or(u64::MAX),
        1,
        64,
    )
}

/// Check the queue timeout in milliseconds.
///
/// The function accepts one to 60,000 milliseconds.
///
/// # Errors
///
/// Return an error if the value is zero or above one minute.
fn check_queue_timeout(value: u64) -> Result<(), SettingsError> {
    // Check the value against the queue timeout limits.
    check_range("ARGONAUT_QUEUE_TIMEOUT_MS", value, 1, 60_000)
}

/// Check the largest password size in bytes.
///
/// The function caps the value at 8,192 bytes.
///
/// # Errors
///
/// Return an error if the value is zero or above the body limit.
fn check_password_limit(value: usize) -> Result<(), SettingsError> {
    // Check the value against the password size limits.
    check_range(
        "ARGONAUT_MAX_PASSWORD_BYTES",
        u64::try_from(value).unwrap_or(u64::MAX),
        1,
        u64::try_from(MAXIMUM_PASSWORD_BYTES).unwrap_or(u64::MAX),
    )
}

/// Check the accepted clock difference in seconds.
///
/// The function accepts zero to 300 seconds of skew.
///
/// # Errors
///
/// Return an error if the value is above five minutes.
fn check_clock_skew(value: u64) -> Result<(), SettingsError> {
    // Check the value against the clock skew limits.
    check_range("ARGONAUT_CLOCK_SKEW_SECONDS", value, 0, 300)
}

/// Check that the log filter is not blank.
///
/// The function rejects an empty or blank filter.
///
/// # Errors
///
/// Return an error if the filter has no visible text.
fn check_log_filter(value: &str) -> Result<(), SettingsError> {
    // Reject text that has no visible characters.
    if value.trim().is_empty() {
        return Err(SettingsError::InvalidText {
            name: "ARGONAUT_LOG",
        });
    }

    Ok(())
}

/// Check one number against an inclusive range.
///
/// The function tests the inclusive bounds and returns a range error.
///
/// # Errors
///
/// Return an error if the value is outside the range.
fn check_range(
    name: &'static str,
    value: u64,
    minimum: u64,
    maximum: u64,
) -> Result<(), SettingsError> {
    // Return an error when the value is outside the range.
    if value < minimum || value > maximum {
        return Err(SettingsError::ParameterOutOfRange {
            name,
            minimum,
            maximum,
        });
    }

    Ok(())
}

/// Load key-value pairs from a local dot-env file.
///
/// The function ignores a missing or unreadable file. Existing
/// process variables take precedence.
fn load_dot_env(variables: &mut BTreeMap<String, String>) {
    // Read the file text from the current working directory.
    let Ok(content) = std::fs::read_to_string(".env") else {
        return;
    };

    // Parse each line as an assignment.
    for line in content.lines() {
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };

        let key = key.trim();
        let value = value.trim().trim_matches('"').trim_matches('\'');

        if !variables.contains_key(key) {
            variables.insert(key.to_owned(), value.to_owned());
        }
    }
}

#[cfg(test)]
mod tests;
