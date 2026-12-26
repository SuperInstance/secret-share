//! Additive secret sharing (n-of-n scheme).

use crate::polynomial::{mod_add, mod_sub, PRIME};
use crate::{field_element, Error, MAX_SHARES};

/// Additive secret sharing over a prime field.
pub struct AdditiveSharing;

impl AdditiveSharing {
    /// Split a secret into n additive shares, all of which rebuild it.
    ///
    /// `random` must hold at least `8 * (n - 1)` bytes from a cryptographically
    /// secure source, never used before.
    pub fn split(secret: u64, n: usize, mut random: &[u8]) -> Result<Vec<u64>, Error> {
        if n == 0 || n > MAX_SHARES {
            return Err(Error::BadParameters);
        }
        if secret >= PRIME {
            return Err(Error::SecretTooLarge);
        }
        let mut shares = Vec::with_capacity(n);
        let mut remaining = secret;
        for _ in 1..n {
            let share = field_element(&mut random)?;
            remaining = mod_sub(remaining, share);
            shares.push(share);
        }
        shares.push(remaining);
        Ok(shares)
    }

    /// Sum the shares. A missing or changed share cannot be noticed: the
    /// result is then just a different number.
    pub fn reconstruct(shares: &[u64]) -> Result<u64, Error> {
        if shares.is_empty() {
            return Err(Error::NotEnoughShares);
        }
        if shares.len() > MAX_SHARES {
            return Err(Error::TooManyShares);
        }
        shares.iter().try_fold(0, |acc, &s| {
            if s < PRIME {
                Ok(mod_add(acc, s))
            } else {
                Err(Error::OutOfRange)
            }
        })
    }

    /// Whether the shares sum to the expected secret.
    pub fn verify(shares: &[u64], expected_secret: u64) -> bool {
        Self::reconstruct(shares) == Ok(expected_secret)
    }
}
