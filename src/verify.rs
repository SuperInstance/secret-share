//! Feldman share checks and two-share XOR "visual" sharing.

use crate::polynomial::{mod_mul, PRIME};
use crate::shamir::Share;
use crate::{Error, MAX_SHARES};

/// The modulus of the commitment group, `52 * PRIME + 1`, a 67-bit prime.
pub const GROUP_MODULUS: u128 = 52 * PRIME as u128 + 1;

/// `2^52`, which has order [`PRIME`] in the group modulo [`GROUP_MODULUS`].
pub const GENERATOR: u128 = 1 << 52;

/// `a * b mod GROUP_MODULUS` by doubling and adding, for `a, b` below it.
fn group_mul(a: u128, b: u128) -> u128 {
    let mut result = 0;
    for bit in (0..u128::BITS - b.leading_zeros()).rev() {
        result = (result << 1) % GROUP_MODULUS;
        if (b >> bit) & 1 == 1 {
            result = (result + a) % GROUP_MODULUS;
        }
    }
    result
}

fn group_pow(mut base: u128, mut exp: u64) -> u128 {
    let mut result = 1;
    while exp > 0 {
        if exp & 1 == 1 {
            result = group_mul(result, base);
        }
        base = group_mul(base, base);
        exp >>= 1;
    }
    result
}

/// Feldman verifiable sharing: a commitment `g^a` for each coefficient `a`
/// lets a holder check `g^y` against the product of `commitment[i]^(x^i)`.
///
/// Toy only: the 67-bit group is small enough to take discrete logarithms in,
/// so the first commitment gives away the secret.
pub struct VerifiableSharing;

impl VerifiableSharing {
    /// Commit to polynomial coefficients, each below [`PRIME`].
    pub fn commit(coeffs: &[u64]) -> Result<Vec<u128>, Error> {
        if coeffs.is_empty() || coeffs.len() > MAX_SHARES {
            return Err(Error::BadParameters);
        }
        coeffs
            .iter()
            .map(|&c| {
                if c < PRIME {
                    Ok(group_pow(GENERATOR, c))
                } else {
                    Err(Error::OutOfRange)
                }
            })
            .collect()
    }

    /// Whether `share` lies on the committed polynomial.
    ///
    /// A share with x or y out of range is rejected. The number of commitments
    /// is the dealer's threshold: check it, or use
    /// [`ShamirSecretSharing::verify_share`](crate::ShamirSecretSharing::verify_share).
    pub fn verify_share(share: &Share, commitments: &[u128]) -> Result<bool, Error> {
        if commitments.is_empty() || commitments.len() > MAX_SHARES {
            return Err(Error::BadParameters);
        }
        if commitments
            .iter()
            .any(|&c| c == 0 || c >= GROUP_MODULUS || group_pow(c, PRIME) != 1)
        {
            return Err(Error::OutOfRange);
        }
        if share.x == 0 || share.x >= PRIME || share.y >= PRIME {
            return Ok(false);
        }
        let mut product = 1;
        let mut x_power = 1;
        for &c in commitments {
            product = group_mul(product, group_pow(c, x_power));
            x_power = mod_mul(x_power, share.x);
        }
        Ok(group_pow(GENERATOR, share.y) == product)
    }
}

/// XOR sharing of a black-and-white image into two bit strings.
pub struct VisualCryptography;

impl VisualCryptography {
    /// Share one pixel. `rng_bit` must be a fresh secure random bit.
    /// XORed together, the two bits give the pixel.
    pub fn split_pixel(pixel: bool, rng_bit: bool) -> (bool, bool) {
        (rng_bit, rng_bit ^ pixel)
    }

    /// Recover a pixel from two shares (XOR).
    pub fn recover_pixel(share1: bool, share2: bool) -> bool {
        share1 ^ share2
    }

    /// Split an image into two shares, using one bit of `random` per pixel.
    /// `random` needs `image.len().div_ceil(8)` secure bytes, never used before.
    pub fn split_image(image: &[bool], random: &[u8]) -> Result<(Vec<bool>, Vec<bool>), Error> {
        if random.len() < image.len().div_ceil(8) {
            return Err(Error::NotEnoughRandom);
        }
        Ok(image
            .iter()
            .enumerate()
            .map(|(i, &p)| Self::split_pixel(p, (random[i / 8] >> (i % 8)) & 1 == 1))
            .unzip())
    }

    /// Recover an image from two shares of the same length.
    pub fn recover_image(share1: &[bool], share2: &[bool]) -> Result<Vec<bool>, Error> {
        if share1.len() != share2.len() {
            return Err(Error::LengthMismatch);
        }
        Ok(share1.iter().zip(share2).map(|(&a, &b)| a ^ b).collect())
    }
}
