//! Share reconstruction utilities.

use crate::polynomial::{lagrange_interpolate, PRIME};
use crate::shamir::{ShamirSecretSharing, Share};
use crate::{Error, MAX_SHARES};

/// Checks share ranges and that no x repeats, and returns them as points.
pub(crate) fn points(shares: &[Share]) -> Result<Vec<(u64, u64)>, Error> {
    if shares.len() > MAX_SHARES {
        return Err(Error::TooManyShares);
    }
    let mut seen = std::collections::HashSet::new();
    shares
        .iter()
        .map(|s| {
            if s.x == 0 || s.x >= PRIME || s.y >= PRIME {
                Err(Error::OutOfRange)
            } else if !seen.insert(s.x) {
                Err(Error::DuplicateShare)
            } else {
                Ok((s.x, s.y))
            }
        })
        .collect()
}

/// Interpolate the value at zero from all the given shares.
///
/// The threshold is not known here: given fewer shares than the threshold, the
/// result is a meaningless number, not an error. Prefer
/// [`ShamirSecretSharing::reconstruct`].
pub fn reconstruct_secret(shares: &[Share]) -> Result<u64, Error> {
    reconstruct_at_point(shares, 0)
}

/// Reconstruct the polynomial value at a specific point (not just x=0).
pub fn reconstruct_at_point(shares: &[Share], x: u64) -> Result<u64, Error> {
    if shares.is_empty() {
        return Err(Error::NotEnoughShares);
    }
    lagrange_interpolate(&points(shares)?, x)
}

/// Whether all shares lie on one polynomial of degree below `threshold`.
///
/// Needs at least `threshold + 1` shares, because any `threshold` shares fit
/// some polynomial.
pub fn check_consistency(shares: &[Share], threshold: usize) -> Result<bool, Error> {
    if shares.len() <= threshold {
        return Err(Error::NotEnoughShares);
    }
    let scheme = ShamirSecretSharing::new(threshold, shares.len())?;
    match scheme.reconstruct(shares) {
        Ok(_) => Ok(true),
        Err(Error::Inconsistent) => Ok(false),
        Err(e) => Err(e),
    }
}
