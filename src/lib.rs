//! Secret sharing library.
//!
//! Provides Shamir's (t,n) threshold secret sharing, additive sharing,
//! polynomial operations, share reconstruction, and verifiable sharing.

pub mod additive;
pub mod polynomial;
pub mod reconstruct;
pub mod shamir;
pub mod verify;

pub use shamir::{ShamirSecretSharing, Share};
pub use additive::AdditiveSharing;
pub use verify::{VerifiableSharing, VisualCryptography};
