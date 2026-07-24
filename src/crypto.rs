use crate::E2eeError;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

pub const KEY_LENGTH: usize = 32;
pub const NONCE_LENGTH: usize = 24;
pub const AUTH_TAG_LENGTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedPayload {
    pub nonce: [u8; NONCE_LENGTH],
    pub ciphertext: Vec<u8>,
}

pub fn generate_nonce() -> Result<[u8; NONCE_LENGTH], E2eeError> {
    let mut nonce = [0_u8; NONCE_LENGTH];

    getrandom::getrandom(&mut nonce).map_err(|_| E2eeError::RandomGenerationFailed)?;

    Ok(nonce)
}

pub fn encrypt(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<EncryptedPayload, E2eeError> {
    validate_key(key)?;

    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| E2eeError::InvalidKeyLength)?;

    let nonce = generate_nonce()?;

    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| E2eeError::EncryptionFailed)?;

    Ok(EncryptedPayload { nonce, ciphertext })
}

pub fn decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, E2eeError> {
    validate_key(key)?;

    if nonce.len() != NONCE_LENGTH {
        return Err(E2eeError::InvalidEnvelope);
    }

    if ciphertext.len() < AUTH_TAG_LENGTH {
        return Err(E2eeError::InvalidEnvelope);
    }

    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| E2eeError::InvalidKeyLength)?;

    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| E2eeError::InvalidPassphraseOrAuthentication)
}

fn validate_key(key: &[u8]) -> Result<(), E2eeError> {
    if key.len() != KEY_LENGTH {
        return Err(E2eeError::InvalidKeyLength);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY_A: [u8; KEY_LENGTH] = [0x11; KEY_LENGTH];
    const TEST_KEY_B: [u8; KEY_LENGTH] = [0x22; KEY_LENGTH];

    #[test]
    fn valid_roundtrip_succeeds() {
        let plaintext = b"devmas e2ee test payload";
        let aad = b"record:123";

        let encrypted = encrypt(&TEST_KEY_A, plaintext, aad).expect("encryption should succeed");

        let decrypted = decrypt(&TEST_KEY_A, &encrypted.nonce, &encrypted.ciphertext, aad)
            .expect("decryption should succeed");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn empty_plaintext_roundtrip_succeeds() {
        let encrypted =
            encrypt(&TEST_KEY_A, b"", b"").expect("empty plaintext encryption should succeed");

        assert_eq!(encrypted.ciphertext.len(), AUTH_TAG_LENGTH);

        let decrypted = decrypt(&TEST_KEY_A, &encrypted.nonce, &encrypted.ciphertext, b"")
            .expect("empty plaintext decryption should succeed");

        assert!(decrypted.is_empty());
    }

    #[test]
    fn non_empty_aad_roundtrip_succeeds() {
        let plaintext = b"private payload";
        let aad = b"user:42|record:9001";

        let encrypted =
            encrypt(&TEST_KEY_A, plaintext, aad).expect("encryption with AAD should succeed");

        let decrypted = decrypt(&TEST_KEY_A, &encrypted.nonce, &encrypted.ciphertext, aad)
            .expect("decryption with matching AAD should succeed");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let encrypted =
            encrypt(&TEST_KEY_A, b"secret", b"context").expect("encryption should succeed");

        let result = decrypt(
            &TEST_KEY_B,
            &encrypted.nonce,
            &encrypted.ciphertext,
            b"context",
        );

        assert_eq!(result, Err(E2eeError::InvalidPassphraseOrAuthentication));
    }

    #[test]
    fn modified_ciphertext_is_rejected() {
        let mut encrypted = encrypt(&TEST_KEY_A, b"tamper resistant payload", b"context")
            .expect("encryption should succeed");

        encrypted.ciphertext[0] ^= 0x01;

        let result = decrypt(
            &TEST_KEY_A,
            &encrypted.nonce,
            &encrypted.ciphertext,
            b"context",
        );

        assert_eq!(result, Err(E2eeError::InvalidPassphraseOrAuthentication));
    }

    #[test]
    fn modified_authentication_tag_is_rejected() {
        let mut encrypted = encrypt(&TEST_KEY_A, b"authenticated payload", b"context")
            .expect("encryption should succeed");

        let last = encrypted.ciphertext.len() - 1;
        encrypted.ciphertext[last] ^= 0x01;

        let result = decrypt(
            &TEST_KEY_A,
            &encrypted.nonce,
            &encrypted.ciphertext,
            b"context",
        );

        assert_eq!(result, Err(E2eeError::InvalidPassphraseOrAuthentication));
    }

    #[test]
    fn modified_nonce_is_rejected() {
        let encrypted = encrypt(&TEST_KEY_A, b"nonce protected payload", b"context")
            .expect("encryption should succeed");

        let mut modified_nonce = encrypted.nonce;
        modified_nonce[0] ^= 0x01;

        let result = decrypt(
            &TEST_KEY_A,
            &modified_nonce,
            &encrypted.ciphertext,
            b"context",
        );

        assert_eq!(result, Err(E2eeError::InvalidPassphraseOrAuthentication));
    }

    #[test]
    fn incorrect_aad_is_rejected() {
        let encrypted = encrypt(&TEST_KEY_A, b"aad protected payload", b"record:123")
            .expect("encryption should succeed");

        let result = decrypt(
            &TEST_KEY_A,
            &encrypted.nonce,
            &encrypted.ciphertext,
            b"record:124",
        );

        assert_eq!(result, Err(E2eeError::InvalidPassphraseOrAuthentication));
    }

    #[test]
    fn invalid_key_length_is_rejected() {
        let short_key = [0_u8; KEY_LENGTH - 1];

        assert_eq!(
            encrypt(&short_key, b"payload", b""),
            Err(E2eeError::InvalidKeyLength)
        );

        assert_eq!(
            decrypt(
                &short_key,
                &[0_u8; NONCE_LENGTH],
                &[0_u8; AUTH_TAG_LENGTH],
                b"",
            ),
            Err(E2eeError::InvalidKeyLength)
        );
    }

    #[test]
    fn invalid_nonce_length_is_rejected() {
        let result = decrypt(
            &TEST_KEY_A,
            &[0_u8; NONCE_LENGTH - 1],
            &[0_u8; AUTH_TAG_LENGTH],
            b"",
        );

        assert_eq!(result, Err(E2eeError::InvalidEnvelope));
    }

    #[test]
    fn ciphertext_without_authentication_tag_is_rejected() {
        let result = decrypt(
            &TEST_KEY_A,
            &[0_u8; NONCE_LENGTH],
            &[0_u8; AUTH_TAG_LENGTH - 1],
            b"",
        );

        assert_eq!(result, Err(E2eeError::InvalidEnvelope));
    }

    #[test]
    fn repeated_encryptions_use_different_nonces() {
        let first = encrypt(&TEST_KEY_A, b"same plaintext", b"same aad")
            .expect("first encryption should succeed");

        let second = encrypt(&TEST_KEY_A, b"same plaintext", b"same aad")
            .expect("second encryption should succeed");

        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
    }

    #[test]
    fn generated_nonce_has_expected_length() {
        let nonce = generate_nonce().expect("nonce generation should succeed");

        assert_eq!(nonce.len(), NONCE_LENGTH);
    }
}
