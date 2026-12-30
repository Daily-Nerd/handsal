//! ES256 verification with a public key, as a port (SG-06): the signer checks its own signature before it returns
//! it. The platform supplies the implementation, so the core carries no curve code for signatures.

use crate::agree::Point65;

pub trait PublicVerify {
    /// Whether `signature` (raw R||S) is a valid ES256 signature of `message` under `key`. `message` is not hashed
    /// yet. Anything the platform cannot decide is `false`.
    fn verify(&self, key: &Point65, message: &[u8], signature: &[u8; 64]) -> bool;
}
