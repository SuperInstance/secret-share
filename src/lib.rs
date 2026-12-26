//! A teaching toy that must not protect anything.
//!
//! Shamir (t,n) threshold sharing, additive sharing, Feldman share checks and
//! two-share XOR "visual" sharing, written for learning. Not audited, not
//! constant time, and the Feldman group is far too small to hide anything.
//!
//! The crate has no random number generator. Every function that needs
//! randomness takes bytes from the caller, who should get them from the
//! operating system's generator. Predictable or reused bytes give away the
//! secret, and the crate cannot tell.

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

pub mod additive;
pub mod polynomial;
pub mod reconstruct;
pub mod shamir;
pub mod verify;

pub use additive::AdditiveSharing;
pub use shamir::{ShamirSecretSharing, Share};
pub use verify::{VerifiableSharing, VisualCryptography};

use std::fmt;

/// The most shares (or points) any function will make or accept.
pub const MAX_SHARES: usize = 255;

/// Why an operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Threshold is zero, above the share count, or the count is above [`MAX_SHARES`].
    BadParameters,
    /// The secret is not below [`polynomial::PRIME`].
    SecretTooLarge,
    /// The supplied random bytes ran out.
    NotEnoughRandom,
    /// Too few shares for the operation.
    NotEnoughShares,
    /// More than [`MAX_SHARES`] shares or points.
    TooManyShares,
    /// A share, point or commitment is outside the field or group.
    OutOfRange,
    /// Two shares or points have the same x.
    DuplicateShare,
    /// The shares do not lie on one polynomial of the expected degree.
    Inconsistent,
    /// Two things that must have the same length do not.
    LengthMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::BadParameters => "bad threshold or share count",
            Error::SecretTooLarge => "secret is not below the field prime",
            Error::NotEnoughRandom => "not enough random bytes",
            Error::NotEnoughShares => "not enough shares",
            Error::TooManyShares => "too many shares",
            Error::OutOfRange => "value outside the field or group",
            Error::DuplicateShare => "the same x appears twice",
            Error::Inconsistent => "shares do not fit one polynomial",
            Error::LengthMismatch => "lengths differ",
        })
    }
}

impl std::error::Error for Error {}

/// Takes one uniform field element from `random`, 8 bytes at a time.
/// The top 3 bits are dropped and the single value equal to the prime is skipped.
fn field_element(random: &mut &[u8]) -> Result<u64, Error> {
    while let Some((head, tail)) = random.split_at_checked(8) {
        *random = tail;
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(head);
        let value = u64::from_le_bytes(bytes) & polynomial::PRIME;
        if value != polynomial::PRIME {
            return Ok(value);
        }
    }
    Err(Error::NotEnoughRandom)
}
