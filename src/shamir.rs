//! Shamir's (t,n) threshold secret sharing.

use crate::polynomial::{eval_poly, lagrange_interpolate, PRIME};
use crate::verify::VerifiableSharing;
use crate::{field_element, Error, MAX_SHARES};

/// A share in Shamir's secret sharing scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    /// The x-coordinate (evaluator index) of this share.
    pub x: u64,
    /// The y-coordinate (polynomial evaluation at x) of this share.
    pub y: u64,
}

/// Shamir's Secret Sharing implementation.
#[derive(Clone, Copy, Debug)]
pub struct ShamirSecretSharing {
    /// Threshold number of shares needed to reconstruct.
    threshold: usize,
    /// Total number of shares to generate.
    num_shares: usize,
}

impl ShamirSecretSharing {
    /// Create a (t, n) scheme: `threshold` of `num_shares` rebuild the secret.
    /// Needs `1 <= threshold <= num_shares <= MAX_SHARES`.
    pub fn new(threshold: usize, num_shares: usize) -> Result<Self, Error> {
        if threshold == 0 || threshold > num_shares || num_shares > MAX_SHARES {
            return Err(Error::BadParameters);
        }
        Ok(Self {
            threshold,
            num_shares,
        })
    }

    /// How many random bytes [`split`](Self::split) normally uses: `8 * (t - 1)`.
    /// About once in 2^61 draws a value is skipped and 8 more are needed.
    pub fn random_len(&self) -> usize {
        8 * (self.threshold - 1)
    }

    /// Split a secret into shares.
    ///
    /// `random` must hold at least [`random_len`](Self::random_len) bytes from
    /// a cryptographically secure source, never used before.
    pub fn split(&self, secret: u64, random: &[u8]) -> Result<Vec<Share>, Error> {
        let coeffs = self.coefficients(secret, random)?;
        Ok(self.evaluate(&coeffs))
    }

    /// Like [`split`](Self::split), and also returns Feldman commitments that
    /// [`verify_share`](Self::verify_share) checks shares against.
    ///
    /// The commitments give the secret away to anyone who computes a discrete
    /// logarithm in a 67-bit group, which is easy. Toy only.
    pub fn split_verifiable(
        &self,
        secret: u64,
        random: &[u8],
    ) -> Result<(Vec<Share>, Vec<u128>), Error> {
        let coeffs = self.coefficients(secret, random)?;
        let commitments = VerifiableSharing::commit(&coeffs)?;
        Ok((self.evaluate(&coeffs), commitments))
    }

    /// Whether `share` lies on the committed polynomial. Errors if there are not
    /// exactly `threshold` commitments or one of them is not a group element.
    pub fn verify_share(&self, share: &Share, commitments: &[u128]) -> Result<bool, Error> {
        if commitments.len() != self.threshold {
            return Err(Error::LengthMismatch);
        }
        VerifiableSharing::verify_share(share, commitments)
    }

    /// Reconstruct the secret from at least `threshold` shares.
    ///
    /// Every share beyond the first `threshold` is checked against the others.
    /// With exactly `threshold` shares a changed share cannot be noticed.
    pub fn reconstruct(&self, shares: &[Share]) -> Result<u64, Error> {
        if shares.len() < self.threshold {
            return Err(Error::NotEnoughShares);
        }
        let points = crate::reconstruct::points(shares)?;
        let (base, extra) = points.split_at(self.threshold);
        for &(x, y) in extra {
            if lagrange_interpolate(base, x)? != y {
                return Err(Error::Inconsistent);
            }
        }
        lagrange_interpolate(base, 0)
    }

    /// Get the threshold.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Get the number of shares.
    pub fn num_shares(&self) -> usize {
        self.num_shares
    }

    fn coefficients(&self, secret: u64, mut random: &[u8]) -> Result<Vec<u64>, Error> {
        if secret >= PRIME {
            return Err(Error::SecretTooLarge);
        }
        let mut coeffs = vec![secret];
        for _ in 1..self.threshold {
            coeffs.push(field_element(&mut random)?);
        }
        Ok(coeffs)
    }

    fn evaluate(&self, coeffs: &[u64]) -> Vec<Share> {
        (1..=self.num_shares as u64)
            .map(|x| Share {
                x,
                y: eval_poly(coeffs, x),
            })
            .collect()
    }
}
