//! Argon2id password hashing and verification.
//!
//! The hasher creates PHC strings with the target parameters. It also
//! verifies old hashes with their own stored parameters. This module is
//! the only place that touches a plaintext password and a hash.

mod password;
mod stored_hash;
#[cfg(test)]
mod tests;

use std::fmt;

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher as _, SaltString, rand_core::OsRng},
};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub use password::PlainPassword;
pub use stored_hash::StoredHash;

use crate::settings::{
    DEFAULT_ITERATIONS, DEFAULT_MEMORY_KIB, DEFAULT_PARALLELISM,
    MAXIMUM_ITERATIONS, MAXIMUM_MEMORY_KIB, MAXIMUM_PARALLELISM,
    MINIMUM_ITERATIONS, MINIMUM_MEMORY_KIB, MINIMUM_PARALLELISM,
};

/// The output length of a new hash in bytes.
///
/// New hashes always use this tag length.
pub const OUTPUT_LENGTH: usize = 32;

/// The stack buffer size for decoded salt bytes.
///
/// A PHC salt has at most 64 base64 characters.
const SALT_BUFFER_BYTES: usize = 64;

/// The stack buffer size for computed output bytes.
///
/// An Argon2 output has at most 64 bytes.
const OUTPUT_BUFFER_BYTES: usize = 64;

/// The plaintext for the dummy hash used by unknown-account checks.
///
/// The value is not a real password. The dummy hash makes a check take
/// the same time as a normal check.
const DUMMY_PASSWORD: &str = "argonaut-dummy-password-never-accepted";

/// The error type for hashing and hash validation.
///
/// Each variant maps to a safe error with no secret data.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HashError {
    /// The text is not a valid PHC string.
    ///
    /// The PHC parser rejected the text.
    #[error("the stored hash is not a valid PHC string")]
    InvalidHashFormat,

    /// The stored hash uses an algorithm other than Argon2id.
    ///
    /// The parser accepts only Argon2id as a stored algorithm.
    #[error("the stored hash does not use Argon2id")]
    UnsupportedAlgorithm,

    /// The stored hash uses an unknown Argon2 version.
    ///
    /// The stored version number is not 16 or 19.
    #[error("the stored hash uses an unsupported Argon2 version")]
    UnsupportedVersion,

    /// The stored hash has no salt.
    ///
    /// A PHC hash needs a salt value.
    #[error("the stored hash has no salt")]
    MissingSalt,

    /// The stored hash has no output value.
    ///
    /// A PHC hash needs an output tag.
    #[error("the stored hash has no output value")]
    MissingOutput,

    /// A stored parameter is above the safety cap.
    ///
    /// One stored cost is above the safety cap.
    #[error("the stored hash uses unsafe parameters")]
    UnsafeParameters,

    /// A target parameter is outside the safe range.
    ///
    /// The target cost set is weak or invalid.
    #[error("the target hash parameters are not safe")]
    InvalidParameters,

    /// The Argon2 operation failed.
    ///
    /// The Argon2 hash call failed.
    #[error("the Argon2 operation failed")]
    HashingFailed,

    /// The verification operation failed.
    ///
    /// The Argon2 verify call failed.
    #[error("the hash verification failed")]
    VerificationFailed,
}

/// The result of one password check.
///
/// A wrong password is not an error. It returns `Invalid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// The password matches the stored hash.
    ///
    /// The stored hash matched the given password.
    Valid {
        /// True when the stored hash differs from the target.
        ///
        /// A true value tells the caller to make a new hash.
        needs_rehash: bool,
    },

    /// The password does not match the stored hash.
    ///
    /// A wrong password is a normal result, not an error.
    Invalid,
}

impl VerificationOutcome {
    /// Return true for a valid password.
    ///
    /// The method maps both outcomes to a simple truth value.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::hashing::VerificationOutcome;
    ///
    /// let outcome = VerificationOutcome::Invalid;
    /// assert!(!outcome.is_valid());
    /// ```
    #[must_use]
    pub const fn is_valid(self) -> bool {
        // Return true only for the Valid variant.
        matches!(self, Self::Valid { .. })
    }

    /// Return true for an invalid password.
    ///
    /// The method returns true only for a wrong password.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::hashing::VerificationOutcome;
    ///
    /// let outcome = VerificationOutcome::Invalid;
    /// assert!(outcome.is_invalid());
    /// ```
    #[must_use]
    pub const fn is_invalid(self) -> bool {
        // Return true only for the Invalid variant.
        matches!(self, Self::Invalid)
    }

    /// Return true when a valid hash needs a new hash.
    ///
    /// The method returns false for an invalid password.
    #[must_use]
    pub const fn needs_rehash(self) -> bool {
        // Return true only when a valid password needs a new hash.
        matches!(self, Self::Valid { needs_rehash: true })
    }
}

/// A builder for a password hasher.
///
/// The builder refuses weak parameters in `build`.
#[derive(Debug)]
pub struct PasswordHasherBuilder {
    /// The Argon2id memory cost in kibibytes.
    ///
    /// The builder checks this value against the minimum and cap.
    memory_kib: u32,

    /// The Argon2id iteration count.
    ///
    /// The builder checks this value against the minimum and cap.
    iterations: u32,

    /// The Argon2id parallelism.
    ///
    /// The builder checks this value against the minimum and cap.
    parallelism: u32,
}

impl PasswordHasherBuilder {
    /// Set the Argon2id memory cost in kibibytes.
    ///
    /// The value must be at least 19456.
    #[must_use]
    pub const fn memory_kib(mut self, memory_kib: u32) -> Self {
        // Store the memory cost and return the builder.
        self.memory_kib = memory_kib;

        self
    }

    /// Set the Argon2id iteration count.
    ///
    /// The value must be at least 2.
    #[must_use]
    pub const fn iterations(mut self, iterations: u32) -> Self {
        // Store the iteration count and return the builder.
        self.iterations = iterations;

        self
    }

    /// Set the Argon2id parallelism.
    ///
    /// The value must be at least 1.
    #[must_use]
    pub const fn parallelism(mut self, parallelism: u32) -> Self {
        // Store the parallelism and return the builder.
        self.parallelism = parallelism;

        self
    }

    /// Build the password hasher.
    ///
    /// The function checks the target parameters before it creates the hasher.
    ///
    /// # Errors
    ///
    /// Return an error if a parameter is weak, above the safety cap, or
    /// not valid for Argon2.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::hashing::PasswordHasher;
    ///
    /// let hasher = PasswordHasher::builder()
    ///     .memory_kib(19_456)
    ///     .iterations(2)
    ///     .parallelism(1)
    ///     .build()?;
    /// assert_eq!(hasher.memory_kib(), 19_456);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn build(self) -> Result<PasswordHasher, HashError> {
        // Refuse weak parameters before they can create a hash.
        check_target_parameters(
            self.memory_kib,
            self.iterations,
            self.parallelism,
        )?;

        // Let Argon2 check the complete parameter set.
        let params = Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(OUTPUT_LENGTH),
        )
        .map_err(|_| HashError::InvalidParameters)?;

        PasswordHasher::from_params(params)
    }
}

/// A password hasher with a fixed target configuration.
///
/// The hasher is cheap to clone and safe to share between tasks. It is
/// not `Sync` work by itself. The server runs each hash on a blocking
/// thread.
#[derive(Clone)]
pub struct PasswordHasher {
    /// The Argon2id engine for new hashes.
    ///
    /// The engine uses the target version and parameters.
    argon2: Argon2<'static>,

    /// The target parameters for new hashes.
    ///
    /// The builder stores the checked target parameters.
    params: Params,

    /// The target Argon2 version.
    ///
    /// New hashes always use version 19.
    version: Version,

    /// The target output length in bytes.
    ///
    /// New hashes use the 32-byte target length.
    output_length: usize,

    /// The dummy hash for unknown-account checks.
    ///
    /// The verifier runs a full check against this hash.
    dummy_hash: StoredHash,
}

impl PasswordHasher {
    /// Start a builder with the production defaults.
    ///
    /// The builder starts with the production defaults.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::hashing::PasswordHasher;
    ///
    /// let hasher = PasswordHasher::builder()
    ///     .memory_kib(19_456)
    ///     .iterations(2)
    ///     .parallelism(1)
    ///     .build()?;
    /// assert_eq!(hasher.iterations(), 2);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn builder() -> PasswordHasherBuilder {
        // Start from the production default settings.
        PasswordHasherBuilder {
            memory_kib: DEFAULT_MEMORY_KIB,
            iterations: DEFAULT_ITERATIONS,
            parallelism: DEFAULT_PARALLELISM,
        }
    }

    /// Build a hasher from checked Argon2 parameters.
    ///
    /// The function creates the dummy hash once at startup.
    ///
    /// # Errors
    ///
    /// Return an error if the parameters cannot create a dummy hash.
    fn from_params(params: Params) -> Result<Self, HashError> {
        let version = Version::V0x13;
        let argon2 = Argon2::new(Algorithm::Argon2id, version, params.clone());

        // Create the dummy hash now, so a check has no setup cost later.
        let dummy_password = PlainPassword::new(DUMMY_PASSWORD);
        let dummy_text = hash_password_with(&argon2, &dummy_password)?;
        let dummy_hash = StoredHash::parse(&dummy_text)?;

        Ok(Self {
            argon2,
            params,
            version,
            output_length: OUTPUT_LENGTH,
            dummy_hash,
        })
    }

    /// Build a hasher with cheap parameters for unit tests.
    ///
    /// The constructor bypasses the production minimum on purpose.
    ///
    /// # Errors
    ///
    /// Return an error if the test parameters cannot make a hasher.
    #[cfg(test)]
    pub(crate) fn with_test_parameters(
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Self, HashError> {
        // Build the Argon2 parameters directly for tests.
        let params = Params::new(
            memory_kib,
            iterations,
            parallelism,
            Some(OUTPUT_LENGTH),
        )
        .map_err(|_| HashError::InvalidParameters)?;

        Self::from_params(params)
    }

    /// Hash a password with the target parameters.
    ///
    /// The function creates a random salt and hashes the bytes.
    ///
    /// # Errors
    ///
    /// Return an error if Argon2 cannot create the hash.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::hashing::{PasswordHasher, PlainPassword};
    ///
    /// let hasher = PasswordHasher::builder().build()?;
    /// let password = PlainPassword::new("correct horse battery staple");
    /// let stored = hasher.hash(&password)?;
    /// assert!(stored.as_str().starts_with("$argon2id$"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn hash(
        &self,
        password: &PlainPassword,
    ) -> Result<StoredHash, HashError> {
        // Create the PHC text with a fresh random salt.
        let text = hash_password_with(&self.argon2, password)?;

        // Parse the result, so the type carries the proof of validity.
        StoredHash::parse(&text)
    }

    /// Start a check for one password.
    ///
    /// The check keeps both values borrowed until the caller compares them.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::hashing::{PasswordHasher, PlainPassword};
    ///
    /// let hasher = PasswordHasher::builder().build()?;
    /// let password = PlainPassword::new("correct horse battery staple");
    /// let stored = hasher.hash(&password)?;
    /// let outcome = hasher.check(&password).against(&stored)?;
    /// assert!(outcome.is_valid());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn check<'check>(
        &'check self,
        password: &'check PlainPassword,
    ) -> Check<'check> {
        // Borrow the password with this hasher for a later check.
        Check {
            hasher: self,
            password,
        }
    }

    /// Return the target memory cost in kibibytes.
    ///
    /// The value is the cost for new hashes.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        // Read the cost from the target parameters.
        self.params.m_cost()
    }

    /// Return the target iteration count.
    ///
    /// The value is the cost for new hashes.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        // Read the count from the target parameters.
        self.params.t_cost()
    }

    /// Return the target parallelism.
    ///
    /// The value is the cost for new hashes.
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        // Read the degree from the target parameters.
        self.params.p_cost()
    }

    /// Return the target output length in bytes.
    ///
    /// The default target output length is 32 bytes.
    #[must_use]
    pub const fn output_length(&self) -> usize {
        // Read the target output length.
        self.output_length
    }

    /// Verify a password against a stored hash.
    ///
    /// The stored hash uses its own parameters, not the target.
    ///
    /// # Errors
    ///
    /// Return an error if the stored salt is invalid or Argon2 fails.
    fn verify_stored(
        password: &PlainPassword,
        stored: &StoredHash,
    ) -> Result<bool, HashError> {
        // Use the stored version and parameters, not the target values.
        let argon2 = Argon2::new(
            Algorithm::Argon2id,
            stored.version(),
            stored.params().clone(),
        );

        // Decode the stored salt into a small stack buffer.
        let mut salt_buffer = [0_u8; SALT_BUFFER_BYTES];
        let salt = stored
            .salt()
            .decode_b64(&mut salt_buffer)
            .map_err(|_| HashError::VerificationFailed)?;

        // Compute the output with the stored length and compare it.
        let mut result_buffer = [0_u8; OUTPUT_BUFFER_BYTES];
        let length = stored.output_length();
        let result = result_buffer
            .get_mut(..length)
            .ok_or(HashError::VerificationFailed)?;

        argon2
            .hash_password_into(password.expose(), salt, result)
            .map_err(|_| HashError::VerificationFailed)?;

        let is_valid = stored.output().as_bytes().ct_eq(result).into();

        Ok(is_valid)
    }

    /// Check whether a stored hash differs from the target.
    ///
    /// The method compares the algorithm, the version and every cost
    /// parameter. A difference means that a new hash is better.
    fn target_differs(&self, stored: &StoredHash) -> bool {
        // Compare every stored value with the target value.
        stored.version() != self.version
            || stored.memory_kib() != self.params.m_cost()
            || stored.iterations() != self.params.t_cost()
            || stored.parallelism() != self.params.p_cost()
            || stored.output_length() != self.output_length
    }
}

impl fmt::Debug for PasswordHasher {
    /// Print the target parameters of the hasher.
    ///
    /// The output never contains a hash or a password.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Print only the target settings, never a hash or password.
        formatter
            .debug_struct("PasswordHasher")
            .field("memory_kib", &self.memory_kib())
            .field("iterations", &self.iterations())
            .field("parallelism", &self.parallelism())
            .field("output_length", &self.output_length)
            .finish_non_exhaustive()
    }
}

/// One password check that is ready for a stored hash.
///
/// Create the value with `PasswordHasher::check`.
#[derive(Debug)]
pub struct Check<'check> {
    /// The hasher that owns the target parameters.
    ///
    /// The check reads the target parameters from this field.
    hasher: &'check PasswordHasher,

    /// The password to check.
    ///
    /// The check compares only the bytes in this password.
    password: &'check PlainPassword,
}

impl Check<'_> {
    /// Check the password against a stored hash.
    ///
    /// The function verifies with the parameters inside the stored hash.
    ///
    /// # Errors
    ///
    /// Return an error if the stored hash is not valid or Argon2 reports
    /// an internal failure.
    pub fn against(
        &self,
        stored: &StoredHash,
    ) -> Result<VerificationOutcome, HashError> {
        // Verify with the parameters that the stored hash carries.
        let is_valid = PasswordHasher::verify_stored(self.password, stored)?;

        // A wrong password never needs a new hash.
        if !is_valid {
            return Ok(VerificationOutcome::Invalid);
        }

        // A valid password can still need a new hash.
        let needs_rehash = self.hasher.target_differs(stored);

        Ok(VerificationOutcome::Valid { needs_rehash })
    }

    /// Check the password against the dummy account hash.
    ///
    /// The method does the same work as a normal check. It always returns
    /// `Invalid`, so the response does not reveal that the account is
    /// unknown.
    ///
    /// # Errors
    ///
    /// Return an error if Argon2 reports an internal failure.
    pub fn against_unknown_account(
        &self,
    ) -> Result<VerificationOutcome, HashError> {
        // Run a full verification against the startup dummy hash.
        PasswordHasher::verify_stored(self.password, &self.hasher.dummy_hash)?;

        // Never reveal whether the dummy plaintext matched.
        Ok(VerificationOutcome::Invalid)
    }
}

/// Check that target parameters are at least the safe minimum.
///
/// The production builder calls this check before it creates a hasher.
///
/// # Errors
///
/// Return an error if a parameter is weak or above the safety cap.
fn check_target_parameters(
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(), HashError> {
    // Compare each target value with its minimum and cap.
    let is_strong = memory_kib >= MINIMUM_MEMORY_KIB
        && iterations >= MINIMUM_ITERATIONS
        && parallelism >= MINIMUM_PARALLELISM;

    let is_bounded = memory_kib <= MAXIMUM_MEMORY_KIB
        && iterations <= MAXIMUM_ITERATIONS
        && parallelism <= MAXIMUM_PARALLELISM;

    if !is_strong || !is_bounded {
        return Err(HashError::InvalidParameters);
    }

    Ok(())
}

/// Create a PHC string with a fresh random salt.
///
/// The function asks the operating system for a fresh salt.
///
/// # Errors
///
/// Return an error if Argon2 cannot create the hash.
fn hash_password_with(
    argon2: &Argon2<'_>,
    password: &PlainPassword,
) -> Result<String, HashError> {
    // Take a fresh 16-byte salt from the operating system.
    let salt = SaltString::generate(&mut OsRng);

    // Hash the password with the given engine.
    let hash = argon2
        .hash_password(password.expose(), &salt)
        .map_err(|_| HashError::HashingFailed)?;

    Ok(hash.to_string())
}
