//! `digest::Digest` adapters backed by OpenSSL, used in place of
//! `sha2::{Sha256, Sha512}` for the `openssl` feature.
//!
//! `HashAlg::digest()`, `Fingerprint::new()` (via `DigestWriter`), and the
//! `AssociatedHashAlg` trait bound on `sign_digest`/`verify_digest` are all
//! written once, generic over (or against) `D: Digest`. Rather than
//! duplicating that code per backend, these adapters let the *type* plugged
//! in for `Sha256`/`Sha512` in algorithm.rs pick the backend. `digest::Digest`
//! is a blanket impl over `Default + Update + FixedOutput + HashMarker`, so
//! only those four need implementing.

use digest::{FixedOutput, HashMarker, Output, OutputSizeUser, Update};
use digest::typenum::consts::{U32, U64};
use openssl::hash::{Hasher, MessageDigest};

macro_rules! openssl_digest {
    ($name:ident, $size:ty, $digest:expr) => {
        pub(crate) struct $name(Hasher);

        impl Default for $name {
            fn default() -> Self {
                $name(
                    Hasher::new($digest)
                        .expect("digest init is infallible with a correctly installed OpenSSL backend"),
                )
            }
        }

        impl HashMarker for $name {}

        impl OutputSizeUser for $name {
            type OutputSize = $size;
        }

        impl Update for $name {
            fn update(&mut self, data: &[u8]) {
                self.0
                    .update(data)
                    .expect("digest update is infallible with a correctly installed OpenSSL backend");
            }
        }

        impl FixedOutput for $name {
            fn finalize_into(mut self, out: &mut Output<Self>) {
                let digest = self
                    .0
                    .finish()
                    .expect("digest finish is infallible with a correctly installed OpenSSL backend");
                out.copy_from_slice(&digest);
            }
        }
    };
}

openssl_digest!(OpenSslSha256, U32, MessageDigest::sha256());
openssl_digest!(OpenSslSha512, U64, MessageDigest::sha512());

#[cfg(test)]
mod tests {
    use digest::{Digest, FixedOutput};

    use super::{OpenSslSha256, OpenSslSha512};

    #[test]
    fn matches_rustcrypto_sha256() {
        let data = b"the quick brown fox jumps over the lazy dog";
        let mut ours = OpenSslSha256::default();
        ours.update(data);
        assert_eq!(
            ours.finalize_fixed().as_slice(),
            sha2::Sha256::digest(data).as_slice(),
        );
    }

    #[test]
    fn matches_rustcrypto_sha512() {
        let data = b"the quick brown fox jumps over the lazy dog";
        let mut ours = OpenSslSha512::default();
        ours.update(data);
        assert_eq!(
            ours.finalize_fixed().as_slice(),
            sha2::Sha512::digest(data).as_slice(),
        );
    }

    #[test]
    fn incremental_update_matches_one_shot() {
        let mut incremental = OpenSslSha256::default();
        incremental.update(b"the quick brown fox ");
        incremental.update(b"jumps over the lazy dog");
        let mut one_shot = OpenSslSha256::default();
        one_shot.update(b"the quick brown fox jumps over the lazy dog");
        assert_eq!(
            incremental.finalize_fixed().as_slice(),
            one_shot.finalize_fixed().as_slice(),
        );
    }
}
