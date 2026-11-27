//! Integration tests for `ssh-cipher`.
// TODO(tarcieri): test vectors for each supported cipher

use ssh_cipher::Cipher;

#[test]
fn round_trip() {
    const MSG: &[u8] = b"Testing 1 2 3...";
    const CIPHERS: &[Cipher] = &[
        #[cfg(feature = "aes")]
        Cipher::Aes128Cbc,
        #[cfg(feature = "aes")]
        Cipher::Aes192Cbc,
        #[cfg(feature = "aes")]
        Cipher::Aes256Cbc,
        #[cfg(feature = "aes")]
        Cipher::Aes128Ctr,
        #[cfg(feature = "aes")]
        Cipher::Aes192Ctr,
        #[cfg(feature = "aes")]
        Cipher::Aes256Ctr,
        // AES-GCM is refused by the `openssl` backend (application-provided
        // IVs are not FIPS-compliant for GCM); only the RustCrypto backend
        // round-trips it.
        #[cfg(all(feature = "aes", not(feature = "openssl")))]
        Cipher::Aes128Gcm,
        #[cfg(all(feature = "aes", not(feature = "openssl")))]
        Cipher::Aes256Gcm,
        #[cfg(feature = "chacha20poly1305")]
        Cipher::ChaCha20Poly1305,
        #[cfg(feature = "tdes")]
        Cipher::TdesCbc,
    ];

    for &cipher in CIPHERS {
        let (key_len, iv_len) = cipher.key_and_iv_size().unwrap();

        // TODO(tarcieri): randomize keys?
        let key = vec![0; key_len];
        let iv = vec![0; iv_len];
        let mut buffer = Vec::from(MSG);

        let tag = cipher.encrypt(&key, &iv, &mut buffer).unwrap();
        assert_ne!(buffer, MSG);

        cipher.decrypt(&key, &iv, &mut buffer, tag).unwrap();
        assert_eq!(buffer, MSG);
    }
}

// The `openssl` backend must refuse AES-GCM rather than accept an
// application-provided IV: FIPS 140-3 requires the GCM IV to be generated
// inside the module's encryption function, and the SSH key-file formats this
// crate serves can only supply KDF-derived IVs (see `openssl_aes`'s module
// docs). Refusal, not silent fallback, is the compliant behavior.
#[cfg(all(feature = "aes", feature = "openssl"))]
#[test]
fn gcm_refused_under_openssl() {
    for &cipher in &[Cipher::Aes128Gcm, Cipher::Aes256Gcm] {
        let (key_len, iv_len) = cipher.key_and_iv_size().unwrap();
        let key = vec![0; key_len];
        let iv = vec![0; iv_len];
        let mut buffer = Vec::from(b"Testing 1 2 3...");

        assert!(matches!(
            cipher.encrypt(&key, &iv, &mut buffer),
            Err(ssh_cipher::Error::UnsupportedCipher(c)) if c == cipher
        ));
        assert!(matches!(
            cipher.decrypt(&key, &iv, &mut buffer, None),
            Err(ssh_cipher::Error::UnsupportedCipher(c)) if c == cipher
        ));
    }
}
