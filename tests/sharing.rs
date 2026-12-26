use secret_share::polynomial::{mod_add, mod_sub, PRIME};
use secret_share::reconstruct::{check_consistency, reconstruct_secret};
use secret_share::verify::{GENERATOR, GROUP_MODULUS};
use secret_share::{AdditiveSharing, Error, ShamirSecretSharing, Share};
use secret_share::{VerifiableSharing, VisualCryptography};

/// Test data only. Real callers use the operating system's generator.
struct Bytes(u64);
impl Bytes {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z ^ (z >> 31)
    }
    fn take(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

/// Plain method: solve the Vandermonde system by Gauss-Jordan using `%` only.
fn solve_constant(points: &[Share]) -> u64 {
    let p = PRIME as u128;
    let pow = |mut b: u128, mut e: u128| {
        let mut r = 1;
        while e > 0 {
            if e & 1 == 1 {
                r = r * b % p;
            }
            b = b * b % p;
            e >>= 1;
        }
        r
    };
    let n = points.len();
    let mut m: Vec<Vec<u128>> = points
        .iter()
        .map(|s| {
            let mut row: Vec<u128> = (0..n).map(|i| pow(s.x as u128, i as u128)).collect();
            row.push(s.y as u128);
            row
        })
        .collect();
    for c in 0..n {
        let r = (c..n).find(|&r| m[r][c] != 0).unwrap();
        m.swap(c, r);
        let inv = pow(m[c][c], p - 2);
        m[c] = m[c].iter().map(|v| v * inv % p).collect();
        let pivot = m[c].clone();
        for (r, row) in m.iter_mut().enumerate() {
            let f = row[c];
            if r != c {
                for (v, q) in row.iter_mut().zip(&pivot) {
                    *v = (*v + (p - f) * q) % p;
                }
            }
        }
    }
    m[0][n] as u64
}

#[test]
fn every_threshold_subset_matches_a_plain_solver() {
    let mut rng = Bytes(1);
    for _ in 0..300 {
        let n = 1 + (rng.next() % 7) as usize;
        let t = 1 + (rng.next() % n as u64) as usize;
        let secret = rng.next() % PRIME;
        let scheme = ShamirSecretSharing::new(t, n).unwrap();
        let shares = scheme
            .split(secret, &rng.take(scheme.random_len()))
            .unwrap();
        for mask in 1u32..(1 << n) {
            let subset: Vec<Share> = (0..n)
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| shares[i].clone())
                .collect();
            if subset.len() >= t {
                assert_eq!(scheme.reconstruct(&subset), Ok(secret));
                assert_eq!(solve_constant(&subset[..t]), secret);
            } else {
                assert_eq!(scheme.reconstruct(&subset), Err(Error::NotEnoughShares));
                assert_eq!(reconstruct_secret(&subset), Ok(solve_constant(&subset)));
            }
        }
    }
}

#[test]
fn shares_come_only_from_the_callers_bytes() {
    let s = ShamirSecretSharing::new(3, 5).unwrap();
    let a = s.split(7, &[1; 16]).unwrap();
    assert_eq!(a, s.split(7, &[1; 16]).unwrap());
    assert_ne!(a, s.split(7, &[2; 16]).unwrap());
    // f(x) = 7 + 2x + 3x^2
    let mut bytes = [0u8; 16];
    bytes[0] = 2;
    bytes[8] = 3;
    let y: Vec<u64> = s.split(7, &bytes).unwrap().iter().map(|s| s.y).collect();
    assert_eq!(y, [12, 23, 40, 63, 92]);
    assert_eq!(s.split(7, &[0; 15]), Err(Error::NotEnoughRandom));
    // The one out-of-field draw is skipped, not reduced to zero.
    let two = ShamirSecretSharing::new(2, 2).unwrap();
    assert_eq!(two.split(7, &[0xff; 8]), Err(Error::NotEnoughRandom));
    let mut retry = [0xff; 16];
    retry[8..].copy_from_slice(&5u64.to_le_bytes());
    assert_eq!(two.split(7, &retry).unwrap()[0].y, 12);
}

#[test]
fn a_two_of_two_share_takes_every_value() {
    // With t = 2 the share at x is secret + a*x, one-to-one in the random a.
    let s = ShamirSecretSharing::new(2, 2).unwrap();
    let ys: std::collections::HashSet<u64> = (0..1000u64)
        .map(|a| s.split(100, &a.to_le_bytes()).unwrap()[1].y)
        .collect();
    assert_eq!(ys.len(), 1000);
}

#[test]
fn honest_shares_verify_and_altered_ones_do_not() {
    let mut rng = Bytes(2);
    for _ in 0..25 {
        let n = 2 + (rng.next() % 5) as usize;
        let t = 2 + (rng.next() % (n as u64 - 1)) as usize;
        let scheme = ShamirSecretSharing::new(t, n).unwrap();
        let secret = rng.next() % PRIME;
        let (shares, com) = scheme
            .split_verifiable(secret, &rng.take(scheme.random_len()))
            .unwrap();
        for s in &shares {
            assert_eq!(scheme.verify_share(s, &com), Ok(true));
            let d = 1 + rng.next() % (PRIME - 1);
            for (x, y) in [
                (s.x, mod_add(s.y, 1)),
                (s.x, mod_add(s.y, d)),
                (s.x, mod_sub(s.y, d)),
                (mod_add(s.x, n as u64), s.y),
                (s.x, s.y + PRIME),
                (0, secret),
            ] {
                assert_eq!(scheme.verify_share(&Share { x, y }, &com), Ok(false));
            }
        }
        let mut wrong = com.clone();
        wrong[1] = VerifiableSharing::commit(&[rng.next() % PRIME]).unwrap()[0];
        assert_eq!(scheme.verify_share(&shares[0], &wrong), Ok(false));
    }
}

#[test]
fn commitments_match_a_plain_power_and_bad_ones_are_errors() {
    // Independent check: repeated multiplication for small exponents.
    let mut expected = 1u128;
    for e in 0..20u64 {
        assert_eq!(VerifiableSharing::commit(&[e]).unwrap(), [expected]);
        let mut next = 0;
        for bit in (0..53).rev() {
            next = next * 2 % GROUP_MODULUS;
            if (GENERATOR >> bit) & 1 == 1 {
                next = (next + expected) % GROUP_MODULUS;
            }
        }
        expected = next;
    }
    let scheme = ShamirSecretSharing::new(2, 3).unwrap();
    let share = Share { x: 1, y: 0 };
    assert_eq!(
        scheme.verify_share(&share, &[1]),
        Err(Error::LengthMismatch)
    );
    for bad in [0, GROUP_MODULUS, GROUP_MODULUS - 1] {
        assert_eq!(
            scheme.verify_share(&share, &[1, bad]),
            Err(Error::OutOfRange)
        );
    }
    assert_eq!(
        VerifiableSharing::verify_share(&share, &[]),
        Err(Error::BadParameters)
    );
    assert_eq!(VerifiableSharing::commit(&[PRIME]), Err(Error::OutOfRange));
}

#[test]
fn bad_shares_are_errors() {
    let s = ShamirSecretSharing::new(2, 3).unwrap();
    let sh = s.split(5, &[9; 8]).unwrap();
    let dup = [sh[0].clone(), sh[0].clone()];
    assert_eq!(s.reconstruct(&dup), Err(Error::DuplicateShare));
    for (x, y) in [(0, 1), (PRIME, 1), (u64::MAX, 1), (2, PRIME)] {
        let bad = [sh[0].clone(), Share { x, y }];
        assert_eq!(s.reconstruct(&bad), Err(Error::OutOfRange));
    }
    let mut altered = sh.clone();
    altered[2].y = mod_add(altered[2].y, 1);
    assert_eq!(s.reconstruct(&altered), Err(Error::Inconsistent));
}

#[test]
fn consistency_needs_a_spare_share_and_never_panics() {
    let s = ShamirSecretSharing::new(3, 5).unwrap();
    let mut sh = s.split(1, &[3; 16]).unwrap();
    assert_eq!(check_consistency(&sh, 3), Ok(true));
    assert_eq!(check_consistency(&sh[..3], 3), Err(Error::NotEnoughShares));
    for i in 0..5 {
        sh[i].y = mod_add(sh[i].y, 1);
        assert_eq!(check_consistency(&sh, 3), Ok(false), "share {i}");
        sh[i].y = mod_sub(sh[i].y, 1);
    }
    assert_eq!(check_consistency(&sh, 0), Err(Error::BadParameters));
    assert_eq!(
        check_consistency(&sh, usize::MAX),
        Err(Error::NotEnoughShares)
    );
}

#[test]
fn parameters_are_bounded() {
    for (t, n) in [(0, 1), (2, 1), (1, 0), (1, 256), (1, usize::MAX)] {
        assert_eq!(
            ShamirSecretSharing::new(t, n).err(),
            Some(Error::BadParameters)
        );
    }
    let s = ShamirSecretSharing::new(1, 1).unwrap();
    assert_eq!(s.split(PRIME, &[]), Err(Error::SecretTooLarge));
}

#[test]
fn additive_sharing() {
    let mut rng = Bytes(3);
    for _ in 0..200 {
        let n = 1 + (rng.next() % 8) as usize;
        let secret = rng.next() % PRIME;
        let sh = AdditiveSharing::split(secret, n, &rng.take(8 * (n - 1))).unwrap();
        let sum: u128 = sh.iter().map(|&v| v as u128).sum();
        assert_eq!((sum % PRIME as u128) as u64, secret);
        assert_eq!(AdditiveSharing::reconstruct(&sh), Ok(secret));
    }
    assert_eq!(
        AdditiveSharing::split(1, 3, &[0; 15]),
        Err(Error::NotEnoughRandom)
    );
    assert_eq!(
        AdditiveSharing::split(1, usize::MAX, &[]),
        Err(Error::BadParameters)
    );
    assert!(!AdditiveSharing::verify(&[], 0));
    assert_eq!(
        AdditiveSharing::reconstruct(&[u64::MAX]),
        Err(Error::OutOfRange)
    );
}

#[test]
fn image_shares_follow_the_callers_bytes() {
    let image = [true, false, true, true, false, false, true, false, true];
    let (a, b) = VisualCryptography::split_image(&image, &[0b0000_0101, 1]).unwrap();
    let want = [true, false, true, false, false, false, false, false, true];
    assert_eq!(a, want);
    assert_eq!(VisualCryptography::recover_image(&a, &b).unwrap(), image);
    assert_eq!(
        VisualCryptography::split_image(&image, &[0]),
        Err(Error::NotEnoughRandom)
    );
    assert_eq!(
        VisualCryptography::recover_image(&a, &b[1..]),
        Err(Error::LengthMismatch)
    );
}
