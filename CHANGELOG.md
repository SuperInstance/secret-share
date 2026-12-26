# Changelog

## 0.2.0

The interface changed.

- Splitting and image sharing take random bytes from the caller. The built-in
  fixed-seed generators are gone, so 0.1 shares were predictable: do not rely on them.
- Share verification accepts honest shares. Commitments are now `u128` values in
  a group whose order is the field prime, and `VerifiableSharing` has no generator
  argument.
- Repeated, out-of-range and inconsistent shares are errors. `reconstruct` checks
  every extra share.
- Bad parameters are errors, not panics. At most 255 shares.
- `check_consistency` returns a `Result` and needs more than `threshold` shares.
- `recover_image` refuses shares of different lengths.
- `reconstruct_from` is removed; use `reconstruct::reconstruct_secret`.
- Licence: MIT.
