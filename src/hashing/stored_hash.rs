//! The stored hash newtype.
//!
//! A stored hash is a validated Argon2id PHC string. The type checks the
//! algorithm, the version and the parameter safety cap one time.

use std::fmt;

use argon2::{
    Params, Version,
    password_hash::{Output, PasswordHash, SaltString},
};

use crate::settings::{
    MAXIMUM_ITERATIONS, MAXIMUM_MEMORY_KIB, MAXIMUM_PARALLELISM,
};

use super::HashError;

/// A validated Argon2id PHC string.
///
/// The value is safe to verify. Its `Debug` output is always redacted,
/// because logs must not contain password hashes.
#[derive(Clone)]
pub struct StoredHash {
    /// The complete PHC string.
    ///
    /// The parser copies the validated text into this field.
    phc: String,

    /// The stored Argon2 parameters.
    ///
    /// Verification uses these values, not the target settings.
    params: Params,

    /// The stored Argon2 version.
    ///
    /// The hasher selects this version for verification.
    version: Version,

    /// The stored version number for display and comparison.
    ///
    /// The value is 16 or 19 in the PHC text.
    version_number: u32,

    /// The stored output length in bytes.
    ///
    /// The output length comes from the stored tag.
    output_length: usize,

    /// The stored salt value in a fixed stack buffer.
    ///
    /// Verification decodes this salt with the stored parameters.
    salt: SaltString,

    /// The stored hash output value.
    ///
    /// Verification compares this value in constant time.
    output: Output,
}

impl StoredHash {
    /// Parse and validate an Argon2id PHC string.
    ///
    /// The parser checks the full text before it builds a value.
    ///
    /// # Errors
    ///
    /// Return an error if the text is not a PHC string. Return an error
    /// if the algorithm is not Argon2id or a parameter is above the
    /// safety cap.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::hashing::StoredHash;
    ///
    /// let text = concat!(
    ///     "$argon2id$v=19$m=19456,t=2,p=1$",
    ///     "c29tZXNhbHRzb21lc2FsdA$",
    ///     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    /// );
    /// let stored = StoredHash::parse(text)?;
    /// assert_eq!(stored.memory_kib(), 19456);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn parse(text: &str) -> Result<Self, HashError> {
        // Parse the PHC structure before any field check.
        let parsed = PasswordHash::new(text)
            .map_err(|_| HashError::InvalidHashFormat)?;

        // Accept Argon2id only. Other algorithms are not safe here.
        if parsed.algorithm.as_str() != "argon2id" {
            return Err(HashError::UnsupportedAlgorithm);
        }

        // Read the version, and use the current version if it is absent.
        let (version, version_number) = read_version(parsed.version)?;

        // A stored hash must carry a salt and an output value.
        let salt = parsed.salt.as_ref().ok_or(HashError::MissingSalt)?;
        let salt = SaltString::from_b64(salt.as_str())
            .map_err(|_| HashError::InvalidHashFormat)?;

        let output = parsed.hash.ok_or(HashError::MissingOutput)?;
        let output_length = output.len();

        // Read and check the stored cost parameters.
        let memory_kib = read_parameter(&parsed, "m")?;
        let iterations = read_parameter(&parsed, "t")?;
        let parallelism = read_parameter(&parsed, "p")?;

        check_safety_cap(memory_kib, iterations, parallelism)?;

        // Let the Argon2 crate check the complete parameter set.
        let params = Params::new(
            memory_kib,
            iterations,
            parallelism,
            Some(output_length),
        )
        .map_err(|_| HashError::UnsafeParameters)?;

        Ok(Self {
            phc: text.to_owned(),
            params,
            version,
            version_number,
            output_length,
            salt,
            output,
        })
    }

    /// Return the complete PHC string.
    ///
    /// Use this value only on the wire. Do not log it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Borrow the complete PHC text for the wire.
        &self.phc
    }

    /// Return the stored memory cost in kibibytes.
    ///
    /// The value is part of the stored hash, not the target settings.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        // Read the cost from the stored parameters.
        self.params.m_cost()
    }

    /// Return the stored iteration count.
    ///
    /// The value is part of the stored hash, not the target settings.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        // Read the count from the stored parameters.
        self.params.t_cost()
    }

    /// Return the stored parallelism.
    ///
    /// The value is part of the stored hash, not the target settings.
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        // Read the degree from the stored parameters.
        self.params.p_cost()
    }

    /// Return the stored Argon2 version number.
    ///
    /// The number is 16 or 19 in the PHC text.
    #[must_use]
    pub const fn version_number(&self) -> u32 {
        // Read the stored PHC version number.
        self.version_number
    }

    /// Return the stored output length in bytes.
    ///
    /// The default target output length is 32 bytes.
    #[must_use]
    pub const fn output_length(&self) -> usize {
        // Read the stored tag length.
        self.output_length
    }

    /// Return the stored Argon2 version.
    ///
    /// The hasher uses this value for verification.
    pub(crate) const fn version(&self) -> Version {
        // Read the stored Argon2 version for checks.
        self.version
    }

    /// Return the stored Argon2 parameters.
    ///
    /// The hasher uses this value for verification.
    pub(crate) const fn params(&self) -> &Params {
        // Borrow the stored parameters for verification.
        &self.params
    }

    /// Return the stored salt value.
    ///
    /// The verifier decodes this salt with the stored parameters.
    pub(crate) const fn salt(&self) -> &SaltString {
        // Borrow the stored salt for verification.
        &self.salt
    }

    /// Return the stored hash output value.
    ///
    /// The verifier compares this value in constant time.
    pub(crate) const fn output(&self) -> &Output {
        // Borrow the stored output for verification.
        &self.output
    }
}

impl fmt::Debug for StoredHash {
    /// Print a redacted form of the stored hash.
    ///
    /// The output never contains the PHC string.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Print only redacted fields, never the PHC text.
        formatter
            .debug_struct("StoredHash")
            .field("value", &"[REDACTED]")
            .field("memory_kib", &self.memory_kib())
            .field("iterations", &self.iterations())
            .field("parallelism", &self.parallelism())
            .finish()
    }
}

/// Read the Argon2 version from a PHC value.
///
/// The function accepts only the two known versions.
///
/// # Errors
///
/// Return an error if the version is not 16 or 19.
fn read_version(version: Option<u32>) -> Result<(Version, u32), HashError> {
    // An absent version uses the current Argon2 version.
    let Some(version) = version else {
        return Ok((Version::V0x13, 19));
    };

    // Map each known version to its PHC number.
    if version == 16 {
        return Ok((Version::V0x10, 16));
    }

    if version == 19 {
        return Ok((Version::V0x13, 19));
    }

    Err(HashError::UnsupportedVersion)
}

/// Read one decimal cost parameter from a PHC value.
///
/// The parameter must be a decimal number in the PHC text.
///
/// # Errors
///
/// Return an error if the parameter is missing or not a number.
fn read_parameter(
    parsed: &PasswordHash<'_>,
    name: &'static str,
) -> Result<u32, HashError> {
    // Read one named decimal parameter from the PHC text.
    parsed
        .params
        .get(name)
        .and_then(|value| value.decimal().ok())
        .ok_or(HashError::UnsafeParameters)
}

/// Check the stored cost parameters against the safety cap.
///
/// The caps protect the server from an expensive stored hash.
///
/// # Errors
///
/// Return an error if any parameter is above its cap.
fn check_safety_cap(
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(), HashError> {
    // Compare each stored value with its cap.
    let is_safe = memory_kib <= MAXIMUM_MEMORY_KIB
        && iterations <= MAXIMUM_ITERATIONS
        && parallelism <= MAXIMUM_PARALLELISM;

    if !is_safe {
        return Err(HashError::UnsafeParameters);
    }

    Ok(())
}
