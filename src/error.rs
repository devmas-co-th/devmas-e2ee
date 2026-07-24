use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum E2eeError {
    #[error("invalid passphrase or authentication failed")]
    InvalidPassphraseOrAuthentication,

    #[error("invalid key length")]
    InvalidKeyLength,

    #[error("invalid salt")]
    InvalidSalt,

    #[error("invalid KDF parameters")]
    InvalidKdfParameters,

    #[error("invalid envelope")]
    InvalidEnvelope,

    #[error("unsupported envelope version")]
    UnsupportedVersion,

    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,

    #[error("payload exceeds the allowed size")]
    PayloadTooLarge,

    #[error("secure random generation failed")]
    RandomGenerationFailed,

    #[error("encryption failed")]
    EncryptionFailed,

    #[error("decryption failed")]
    DecryptionFailed,
}
