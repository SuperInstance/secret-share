# secret-share: a teaching toy that must not protect anything

A pure-Rust implementation of secret sharing schemes with no external dependencies.

**Written for learning. Not audited, not constant time. It must not protect anything.**

## Features

- **Shamir's Secret Sharing** — (t,n) threshold scheme using polynomial interpolation over the field of `2^61 - 1`
- **Additive Secret Sharing** — Simple additive sharing with n-of-n reconstruction
- **Polynomial Operations** — Lagrange interpolation, polynomial evaluation
- **Share Reconstruction** — Recover secrets from qualified subsets
- **Share Verification** — Feldman-style commitments, in a toy-sized group
- **Visual cryptography basics** — two-share XOR of a black-and-white image

## Random bytes are yours to supply

The crate has no random number generator. You pass the bytes in, from the
operating system's generator, and never use them twice. Predictable or reused
bytes give away the secret, and the crate cannot tell.

## Install

```sh
cargo add secret-share
```

## Usage

```rust
use secret_share::{Error, ShamirSecretSharing};

/// `random` comes from your secure generator, e.g. the `getrandom` crate.
fn demo(random: &[u8]) -> Result<(), Error> {
    let sss = ShamirSecretSharing::new(3, 5)?; // 3-of-5 threshold
    let (shares, commitments) = sss.split_verifiable(42, random)?;
    assert!(sss.verify_share(&shares[0], &commitments)?);
    assert_eq!(sss.reconstruct(&shares[..3])?, 42);
    Ok(())
}

// Fixed bytes only so that this example runs. Never do this.
demo(&[7; 16]).unwrap();
```

## Limits

- At most 255 shares. Secrets are numbers below `2^61 - 1`.
- Shares are not authenticated. With exactly `t` shares, `reconstruct` cannot
  notice a changed one. Extra shares are checked.
- The commitment group has a 67-bit modulus. Taking discrete logarithms there
  is easy, so the commitments give away the secret.

## Tests

Tests compare every share subset with a plain linear-equation solver, and check
that honest shares verify and altered ones do not.

## Version history

- 0.2.0 — caller-supplied random bytes, working share verification. See CHANGELOG.md and crates.io.
- 0.1.0 — first release.

## License

MIT
