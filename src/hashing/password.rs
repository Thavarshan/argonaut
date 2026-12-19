//! The password newtype.
//!
//! The type keeps the secret in zeroed memory and hides it from logs.

use std::fmt;

use zeroize::Zeroizing;

/// A plaintext password.
///
/// The value zeroes itself on drop. Its `Debug` output shows only a
/// redacted placeholder.
#[derive(Clone)]
pub struct PlainPassword {
    /// The raw password bytes, cleared on drop.
    ///
    /// The buffer holds the secret and clears it on drop.
    bytes: Zeroizing<Vec<u8>>,
}

impl PlainPassword {
    /// Create a password from text.
    ///
    /// The constructor copies the text into zeroed memory.
    ///
    /// # Examples
    ///
    /// ```
    /// use argonaut::hashing::PlainPassword;
    ///
    /// let password = PlainPassword::new("correct horse battery staple");
    /// assert_eq!(password.len(), 28);
    /// ```
    #[must_use]
    pub fn new(text: &str) -> Self {
        // Copy the text into the zeroed wrapper.
        Self::from_bytes(text.as_bytes().to_vec())
    }

    /// Create a password from raw bytes.
    ///
    /// Use this method for a password that is not UTF-8 text.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        // Store a new zeroing buffer for the bytes.
        Self::from_zeroizing(Zeroizing::new(bytes))
    }

    /// Wrap a byte buffer that already clears on drop.
    ///
    /// The HTTP layer uses this method to keep the same buffer.
    pub(crate) fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Self {
        // Keep the existing zeroing buffer without a copy.
        Self { bytes }
    }

    /// Return the length of the password in bytes.
    ///
    /// The length is safe to log. The value itself is not.
    #[must_use]
    pub fn len(&self) -> usize {
        // Read the length from the zeroed buffer.
        self.bytes.len()
    }

    /// Return true when the password has no bytes.
    ///
    /// The HTTP layer rejects an empty password.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        // Check whether the zeroed buffer has no bytes.
        self.bytes.is_empty()
    }

    /// Return the password bytes for hashing.
    ///
    /// Keep the result inside this crate. Never print it.
    pub(crate) fn expose(&self) -> &[u8] {
        // Borrow the bytes for the hash engine only.
        &self.bytes
    }
}

impl fmt::Debug for PlainPassword {
    /// Print a redacted form of the password.
    ///
    /// The output never contains the password value.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Show that the struct holds a password, but hide the value.
        formatter
            .debug_struct("PlainPassword")
            .field("value", &"[REDACTED]")
            .finish()
    }
}
